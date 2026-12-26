#!/usr/bin/env bash
# For a server that only your own network can reach: looks after the certificate in the folder "certificate".
# Are your own two files there, server.pem and server.key? Then it only checks them. Is the folder empty? Then it makes
# a certificate. ./setup.sh runs this, with the address of the server.
set -euo pipefail
cd "$(dirname "$0")"
address=$1

problems=0
problem() {
  echo "$1" >&2
  problems=$((problems + 1))
}
stop_on_problems() { [ "$problems" -eq 0 ] || exit 1; }
again="run ./setup.sh again"

command -v openssl >/dev/null || problem "The program \"openssl\" is missing. On Ubuntu and Debian, \"sudo apt install openssl\" gets it."
stop_on_problems

is_ip=no
if [[ $address =~ ^[0-9.]+$ ]]; then is_ip=yes; fi

# Whatever stops this, the key of a new authority goes away. Also the one of an older run that was killed.
trap 'rm -rf certificate.new' EXIT
trap 'exit 1' HUP INT TERM
rm -rf certificate.new

# All your computers will trust the authority that this makes. So it can only sign for websites at this one address, and
# its key is thrown away. Whoever breaks into this server gets no key that opens other websites.
# A certificate that Apple's programs accept may be good for 825 days at most. So there are five, one after the other in
# time, and for almost ten years nobody has to trust a new one.
make() {
  local new=certificate.new dns=$address ip=255.255.255.255 name=DNS i
  if [ $is_ip = yes ]; then dns=nothing.invalid ip=$address name=IP; fi
  umask 077
  mkdir $new $new/later $new/work
  : >$new/work/list
  # Both kinds of limit are always there: a kind that is not named would be free. The common name of the server has no
  # dot, because some programs check one with a dot like an address.
  cat >$new/work/settings <<X
[req]
distinguished_name = empty
prompt = no
[empty]
CN = Besfort
[ca]
default_ca = one
[one]
new_certs_dir = $new/work
database = $new/work/list
rand_serial = yes
default_md = sha256
policy = names
unique_subject = no
[names]
commonName = supplied
[authority]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
nameConstraints = critical,@only
[only]
permitted;DNS.0 = $dns
permitted;IP.0 = $ip/255.255.255.255
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = $name:$address
X
  day() { date -u -d "$1 days" +%Y%m%d%H%M%SZ; }
  key() { openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -config $new/work/settings -subj "/CN=$1" -keyout "$2" -out "$3"; }
  sign() { openssl ca -batch -notext -config $new/work/settings -keyfile $new/work/authority.key "$@"; }
  # They start yesterday, for a computer whose clock is behind. A common name can have 64 letters.
  local title="Besfort $address"
  key "${title:0:64}" $new/work/authority.key $new/work/authority.csr
  sign -selfsign -extensions authority -startdate "$(day -1)" -enddate "$(day +3650)" -in $new/work/authority.csr -out $new/authority.pem
  key Besfort $new/server.key $new/work/server.csr
  for i in 0 1 2 3 4; do
    sign -cert $new/authority.pem -extensions server -startdate "$(day $((i * 700 - 1)))" -enddate "$(day $((i * 700 + 819)))" -in $new/work/server.csr -out $new/later/$((i + 1)).pem
  done
  rm -rf $new/work
  cp $new/later/1.pem $new/server.pem
  # When the disk is full, openssl writes less and says nothing.
  cmp $new/later/1.pem $new/server.pem
  for i in 1 2 3 4 5; do openssl verify -no_check_time -CAfile $new/authority.pem $new/later/$i.pem; done
  openssl pkey -in $new/server.key -noout
  chmod 644 $new/authority.pem
  if [ -d certificate ]; then rmdir certificate; fi
  mv $new certificate
}

if [ -d certificate ] && { [ ! -r certificate ] || [ ! -x certificate ]; }; then
  problem "This account can't read the folder $PWD/certificate. It belongs to \"$(stat -c %U certificate)\"."
  stop_on_problems
fi
if [ ! -d certificate ] || [ -z "$(ls -A certificate)" ]; then
  set +e # otherwise bash would go on after a fault in there
  says=$(set -e; make 2>&1)
  made=$?
  set -e
  if [ $made -ne 0 ]; then
    problem "The certificate could not be made: $(tail -n 3 <<<"$says")"
    stop_on_problems
  fi
  echo "Made a certificate for $address, in $PWD/certificate."
  echo "Every computer that uses Besfort has to trust the file authority.pem there. The guide says how: ../docs/own-network.md"
  echo "Its fingerprint (SHA-256): $(openssl x509 -in certificate/authority.pem -noout -fingerprint -sha256 | cut -d= -f2)"
  if grep -qs '^BESFORT_CERTIFICATE=' .env; then
    echo "With this .env there was another certificate before. Did Besfort move here from another server, and nobody stole the old certificate? Then no computer and no relay trusts this new one: delete the folder $PWD/certificate, copy the one of the old server to this place, and $again."
  fi
fi

for file in server.pem server.key; do
  if [ -L certificate/$file ] && [[ $(readlink -f certificate/$file) != "$(pwd -P)/certificate/"* ]]; then
    problem "$PWD/certificate/$file is a link to a place outside of this folder, and the web server sees only this folder. Copy the file itself."
  elif [ ! -e certificate/$file ]; then
    problem "In $PWD/certificate there is no $file. Put it there, or empty the folder, and $again. Then it makes a certificate of its own."
  elif [ ! -r certificate/$file ]; then
    problem "This account can't read $PWD/certificate/$file. It belongs to \"$(stat -c %U certificate/$file)\"."
  fi
done
stop_on_problems

day_of() { date -d "$(openssl x509 -in "$1" -noout "-${2}date" | cut -d= -f2)" +%s; }
now=$(date +%s)
# Is it one of the five from above? Then the newest that has begun is the right one.
ours=no
for file in certificate/later/*.pem; do
  if cmp -s "$file" certificate/server.pem; then ours=yes; fi
done
if [ $ours = yes ]; then
  best=certificate/server.pem
  for file in certificate/later/*.pem; do
    openssl x509 -in "$file" -noout 2>/dev/null || continue
    if [ "$(day_of "$file" start)" -le "$now" ] && [ "$(day_of "$file" end)" -gt "$(day_of "$best" end)" ]; then best=$file; fi
  done
  if [ "$best" != certificate/server.pem ]; then
    cp "$best" certificate/server.pem.new
    mv certificate/server.pem.new certificate/server.pem
    echo "Took the next certificate. Nobody has to trust a new one."
  fi
fi

if ! openssl x509 -in certificate/server.pem -inform PEM -noout 2>/dev/null; then
  problem "$PWD/certificate/server.pem is no certificate in the PEM format. Such a file begins with \"-----BEGIN CERTIFICATE-----\"."
elif ! key=$(openssl pkey -in certificate/server.key -inform PEM -passin pass: -pubout 2>/dev/null); then
  problem "$PWD/certificate/server.key can't be read. It has to be a private key in the PEM format, without a password. \"openssl pkey -in <your file> -out server.key\" takes the password off."
else
  [ "$key" = "$(openssl x509 -in certificate/server.pem -noout -pubkey)" ] ||
    problem "In $PWD/certificate, server.key does not belong to server.pem. The certificate of this server has to be the first one in server.pem."
  kind=-checkhost
  if [ $is_ip = yes ]; then kind=-checkip; fi
  names=$(openssl x509 -in certificate/server.pem -noout -ext subjectAltName 2>/dev/null | sed 1d | xargs || true)
  if [ -z "$names" ] || [[ $(openssl x509 -in certificate/server.pem -noout $kind "$address") != *"does match"* ]]; then
    if [ $ours = yes ]; then
      problem "The certificate is for another address: ${names:-none}. Delete the folder $PWD/certificate and $again. All computers have to trust the new authority.pem then."
    else
      problem "The certificate in $PWD/certificate/server.pem is not for $address. It is for: ${names:-none}. Ask your authority for one with this address as \"subject alternative name\"."
    fi
  fi
  ends=$(day_of certificate/server.pem end)
  left=$(((ends - now) / 86400))
  if [ "$(day_of certificate/server.pem start)" -gt "$now" ]; then
    problem "The certificate is good only from $(date -d "@$(day_of certificate/server.pem start)" +%F) on. Is the clock of this server right? \"timedatectl\" shows it."
  elif [ "$ends" -le "$now" ] && [ $ours = no ]; then
    problem "The certificate ended on $(date -d "@$ends" +%F). Put a new one into $PWD/certificate and $again."
  elif [ $ours = yes ] && [ $left -lt 100 ]; then # otherwise the next one is there by now
    echo "The last certificate of this authority ends on $(date -d "@$ends" +%F). Before that day, delete the folder $PWD/certificate and $again. All computers have to trust the new authority.pem then." >&2
    [ "$ends" -gt "$now" ] || problems=1
  elif [ "$ends" -gt "$now" ]; then
    # The same question that each relay and each AI client asks.
    trust=()
    [ ! -e certificate/authority.pem ] || trust=(-CAfile certificate/authority.pem)
    if [ "$problems" -eq 0 ] && ! openssl verify "${trust[@]}" -untrusted certificate/server.pem certificate/server.pem >/dev/null 2>&1; then
      problem "The certificate in $PWD/certificate/server.pem does not lead to an authority that this server knows. Put the certificate of your company's authority there as authority.pem. If there is one in between, it belongs into server.pem, below the one of the server."
    fi
  fi
fi
stop_on_problems

# Others on this server have no business with the key.
if [ -O certificate/server.key ]; then chmod 600 certificate/server.key; fi
