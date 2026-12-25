#!/usr/bin/env bash
# Prepares Besfort on your own server: asks for the settings, makes the passwords, writes both
# to .env and checks everything that has to be right before the first start.
# Run it again at any time. It keeps an existing .env and only checks.
set -euo pipefail
set -f # a star in an answer is only a star
cd "$(dirname "$0")"

address_is_right=no behind=no inside=no nightly=no
for option in "$@"; do
  case $option in
    --address-is-right) address_is_right=yes ;;
    --behind) behind=yes ;;
    --inside) inside=yes ;;
    --backup-every-night) nightly=yes ;;
    *)
      echo "Usage: ./setup.sh [--address-is-right] [--behind | --inside] [--backup-every-night]" >&2
      echo "  --address-is-right  don't compare the address with this server, for a server behind NAT" >&2
      echo "  --behind            this server has a web server already, and Besfort goes behind it" >&2
      echo "  --inside            only your own network can reach this server, not the internet" >&2
      echo "  --backup-every-night  make one in the folder \"backups\" and keep the newest seven" >&2
      exit 2
      ;;
  esac
done

problems=0
problem() {
  echo "  - $1" >&2
  problems=$((problems + 1))
}
stop_on_problems() {
  [ "$problems" -eq 0 ] && return
  echo "$1" >&2
  exit 1
}

# Every value is one line in single quotes, so nothing in it has a meaning for the shell or Compose.
setting() { sed -n "s/^$1='\(.*\)'\$/\1/p" .env | tail -n 1; }

guid='^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
host='^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$'
part='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
ipv4="^$part(\\.$part){3}\$"
private='^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|f[cd])'

check_settings() {
  if [[ $inside = yes && $address =~ $ipv4 ]]; then
    [[ $address =~ $private ]] ||
      problem "Address \"$address\": this is no address of a private network, like 192.168.1.20. Enter one of those, or a name."
  elif [[ $address =~ $ipv4 ]]; then
    problem "Address \"$address\": enter a name, like besfort.example.com. An IP address works only for a server that nobody can reach from the internet: ./setup.sh --inside"
  elif [[ $inside = yes && ! $address =~ $host ]]; then
    problem "Address \"$address\": enter only the name, in small letters, like besfort.corp.example.com, or only the IP address. No https:// and no port."
  else
    [[ $address =~ $host ]] ||
      problem "Address \"$address\": enter only the name, in small letters, like besfort.example.com. No https://, no port and no IP address."
  fi
  if [[ $tenants =~ [^,[:space:]][[:space:]]+[^,[:space:]] ]]; then
    problem "Directory (tenant) IDs \"$tenants\": put a comma between them."
  fi
  local id
  for id in ${tenants//,/ }; do
    [[ $id =~ $guid ]] ||
      problem "Directory (tenant) ID \"$id\": it looks like 11111111-2222-3333-4444-555555555555. Copy it from the overview of the app registration."
  done
  [ -n "${tenants//[, ]/}" ] || problem "The directory (tenant) ID is missing. Copy it from the overview of the app registration."
  [[ $client =~ $guid ]] ||
    problem "Application (client) ID \"$client\": it looks like 11111111-2222-3333-4444-555555555555. Copy it from the overview of the app registration."
  if [ -z "$secret" ]; then
    problem "The client secret is missing. Make one under \"Certificates & secrets\"."
  elif [[ $secret =~ $guid ]]; then
    problem "The client secret looks like the ID of the secret. Copy the column \"Value\" instead. Microsoft shows it only once, so you may need a new secret."
  elif [[ $secret == *[[:space:]\'\\]* ]]; then
    problem "The client secret has a space, a quote or a backslash in it, and Microsoft makes none like that. Copy it again."
  fi
}

# Adds a line to the settings. A last line without an end would swallow it.
add() {
  [ -z "$(tail -c 1 .env)" ] || echo >> .env
  echo "$1" >> .env
}

password() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# For lines that Compose reads and somebody may have written by hand. Compose takes the last one, also with "export" or
# blanks in front. Without quotes, a comment needs a blank in front. Variables are not looked at. Compose reads some more
# forms, such as a second setting on a line. "has" finds those too, so that no line of ours takes the place of theirs.
has() { grep -qE "(^|[^[:alnum:]_.\${-])$1[^[:alnum:]_.-]*[=:]" <(grep -av '^[[:space:]]*#' .env); }
as_compose() {
  sed -nE "s/^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*[=:][[:space:]]*//p" .env | tail -n 1 |
    sed -E "s/^'([^']*)'.*/\1/; t; s/^\"([^\"]*)\".*/\1/; t; s/ #.*//; s/[[:space:]]+\$//"
}

if [ "$inside" = yes ] && [ "$behind" = yes ]; then
  echo "Choose one: with --behind, your own web server has the certificate, also in a network of your own." >&2
  exit 2
fi
# Compose reads more files with this line. Without such a line, only compose.yaml.
uses() { [ -f .env ] && [[ $(as_compose COMPOSE_FILE) == *compose.$1.yaml* ]]; }
if uses inside; then inside=yes; fi
if uses behind; then behind=yes; fi
if [ "$inside" = yes ] && [ "$behind" = yes ]; then
  echo "Besfort can't have the certificate itself and stand behind your own web server. The line COMPOSE_FILE in $PWD/.env says which one it is." >&2
  echo "  - Behind your own web server, also in a network of your own: compose.behind.yaml, and no compose.inside.yaml" >&2
  echo "  - Without another web server, only for your own network: compose.inside.yaml, and no compose.behind.yaml" >&2
  echo "Nothing was changed. Correct that line if you need to, and run ./setup.sh without --inside and --behind." >&2
  exit 1
fi

if [ -f .env ]; then
  echo "Checking the settings in $PWD/.env"
  chmod 600 .env
  address=$(setting BESFORT_ADDRESS)
  tenants=$(setting BESFORT_ALLOWED_TENANT_IDS)
  client=$(setting BESFORT_ENTRA_CLIENT_ID)
  secret=$(setting BESFORT_ENTRA_CLIENT_SECRET)
  check_settings
  for name in BESFORT_DB_PASSWORD BESFORT_DB_ADMIN_PASSWORD; do
    [ -n "$(setting $name)" ] || problem "$name is missing. Put it back from your copy of .env. The database knows only the old one."
  done
  stop_on_problems "Correct this in $PWD/.env and run ./setup.sh again. Every value stands in single quotes."
  if [ -z "$(setting BESFORT_DB_APP_PASSWORD)" ]; then # an older version did not have it
    add "BESFORT_DB_APP_PASSWORD='$(password)'"
    echo "Added the password of a new database role to $PWD/.env. Keep a new copy of the file."
  fi
else
  if [ "$inside" = no ] && [ "$behind" = no ]; then
    read -rp "Who can reach this server, the internet or only your own network? (internet/network) " answer
    case $answer in
      i | I | internet | Internet) ;;
      n | N | network | Network) inside=yes ;;
      *)
        echo "Type \"internet\" or \"network\". Nothing was written. Run ./setup.sh again." >&2
        exit 1
        ;;
    esac
  fi
  if [ "$inside" = yes ]; then
    read -rp "Address of this server, like besfort.corp.example.com or 192.168.1.20: " address
  else
    read -rp "Address of this server, like besfort.example.com: " address
  fi
  read -rp "Directory (tenant) ID: " tenants
  read -rp "Application (client) ID: " client
  read -rsp "Client secret (it stays invisible): " secret
  echo
  if [ "$nightly" = no ] && read -rp "Make a backup every night, here on this server? (yes/no) " answer; then
    case $answer in y | Y | yes | Yes | YES) nightly=yes ;; esac
  fi
  check_settings
  stop_on_problems "Nothing was written. Run ./setup.sh again."
  umask 077
  cat > .env.new <<SETTINGS
BESFORT_ADDRESS='$address'
BESFORT_ALLOWED_TENANT_IDS='$tenants'
BESFORT_ENTRA_CLIENT_ID='$client'
BESFORT_ENTRA_CLIENT_SECRET='$secret'
BESFORT_DB_PASSWORD='$(password)'
BESFORT_DB_APP_PASSWORD='$(password)'
BESFORT_DB_ADMIN_PASSWORD='$(password)'
SETTINGS
  mv .env.new .env
  echo "Wrote $PWD/.env. Only you can read it. Keep a copy in a safe place."
fi

every_night() { as_compose COMPOSE_PROFILES | grep -E '(^|,)[[:space:]]*(backup|\*)[[:space:]]*(,|$)' >/dev/null; }
if [ "$nightly" = yes ] && ! every_night; then
  if has COMPOSE_PROFILES; then
    problem "In $PWD/.env there is a COMPOSE_PROFILES of your own."
    stop_on_problems "Add ,backup at its end and run ./setup.sh again. Is it there already? Then write it once more, as a new last line of the file: COMPOSE_PROFILES='…'"
  fi
  add "COMPOSE_PROFILES='backup'"
  echo "Added COMPOSE_PROFILES to $PWD/.env, for a backup every night. They come into $PWD/backups."
fi
if every_night; then
  # Without the folder, Docker would make one that belongs to root.
  mkdir -p backups && chmod 700 backups && [ -w backups ] || problem "This account can't write into the folder $PWD/backups."
  # Whoever has the folder writes the backups. After a move to another server that can be somebody else.
  owner=$(stat -Lc %u:%g backups) # it can be a link to another disk
  if [ -z "$(setting BESFORT_BACKUP_USER)" ]; then
    add "BESFORT_BACKUP_USER='$owner'"
  elif [ "$(setting BESFORT_BACKUP_USER)" != "$owner" ]; then
    sed -i "s/^BESFORT_BACKUP_USER=.*/BESFORT_BACKUP_USER='$owner'/" .env
    echo "Changed BESFORT_BACKUP_USER in $PWD/.env to $owner, whose folder $PWD/backups is."
  fi
fi

# With this line, Compose reads the second file too.
second_file() { # $1 is its name, $2 says what for
  if uses "$1"; then return; fi
  if has COMPOSE_FILE; then
    problem "In $PWD/.env there is a COMPOSE_FILE of your own."
    stop_on_problems "Add :compose.$1.yaml at its end and run ./setup.sh again. Is it there already? Then write it once more, as a new last line of the file: COMPOSE_FILE='…'"
  fi
  add "COMPOSE_FILE='compose.yaml:compose.$1.yaml'"
  echo "Added COMPOSE_FILE to $PWD/.env, for $2. Keep a new copy of the file."
}
if [ "$behind" = yes ]; then second_file behind "a web server in front"; fi
if [ "$inside" = yes ]; then
  second_file inside "a server that only your own network can reach"
  ./certificate.sh "$address" || problem "The certificate needs you, see above."
  stop_on_problems "Correct this and run ./setup.sh again. Your settings are kept."
  # Only the account that has the key may read it, so the web server runs as that one. And with another certificate it
  # has to start again.
  for line in "BESFORT_WEB_USER='$(stat -Lc %u:%g certificate/server.key)'" "BESFORT_CERTIFICATE='$(sha256sum <certificate/server.pem | cut -c 1-16)'"; do
    if grep -qxF "$line" .env; then continue; fi
    sed -i "/^${line%%=*}=/d" .env
    add "$line"
  done
fi
ports="80 443"
if [ "$behind" = yes ]; then
  ports=$(as_compose BESFORT_PORT)
  [[ $ports =~ ^[0-9]+ ]] && ports=${BASH_REMATCH[0]} || ports=8080
fi

# The containers read these files as other users. They hold no secrets.
chmod a+r Caddyfile Caddyfile.behind Caddyfile.inside database.sh

echo "Checking this server"
if ! docker compose version >/dev/null 2>&1; then
  problem "Docker with Compose is missing. Install it from https://docs.docker.com/engine/install/"
elif ! docker_says=$(docker version 2>&1 >/dev/null) && [[ $docker_says == *"permission denied"* ]]; then
  problem "Your account may not use Docker yet. Run \"sudo usermod -aG docker $(id -un)\", sign out of the server and in again."
elif ! docker version >/dev/null 2>&1; then # this one asks the service
  problem "Docker is installed, but does not answer. Start it with \"sudo systemctl start docker\"."
elif [ -z "$(docker compose ps -q web 2>/dev/null)" ]; then # otherwise Besfort itself has the ports
  for port in $ports; do
    [ -z "$(ss -Hltn "sport = :$port")" ] ||
      if [ "$inside" = yes ]; then
        problem "Port $port is in use. \"ss -ltnp 'sport = :$port'\" shows by what. Stop that web server. Or let Besfort go behind it: write compose.behind.yaml instead of compose.inside.yaml into the line COMPOSE_FILE in $PWD/.env."
      elif [ "$ports" = "80 443" ]; then
        problem "Port $port is in use. \"ss -ltnp 'sport = :$port'\" shows by what. Stop that web server, or let Besfort go behind it: ./setup.sh --behind"
      else
        problem "Port $port is in use. \"ss -ltnp 'sport = :$port'\" shows by what. Choose another one for Besfort with a line like BESFORT_PORT='8081' in .env."
      fi
  done
fi
if [ "$behind" = yes ]; then
  version=$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)
  if [[ $version =~ ^([0-9]+)\. ]] && [ "${BASH_REMATCH[1]}" -lt 28 ]; then
    problem "Docker here is version $version. Before version 28, computers in the same network can reach a port that is only meant for this server, and tell Besfort a wrong address of the visitor. Update Docker."
  fi
fi
found=$(getent ahosts "$address" | awk '{print $1}' | sort -u || true)
# An answer from this server's own files says nothing about DNS.
local_only=$(getent -s files ahosts "$address" | awk '{print $1}' | sort -u || true)
if [[ $address =~ $ipv4 ]]; then found=$address local_only=; fi # there is nothing to ask
own=$(ip -o addr show scope global | awk '{sub("/.*", "", $4); print $4}')
# A server behind NAT knows only addresses like these, and its record can still be right.
public=$(grep -vE "$private" <<<"$own" || true)
# In your own network, a private address is the right one. Those of Docker are not.
seen=$public
if [ "$inside" = yes ]; then
  seen=$(ip -o addr show scope global | awk '$2 !~ /^(docker|br-|veth)/ {sub("/.*", "", $4); print $4}')
fi
# Somebody's "it is right" counts for this name with these addresses, on this server. A copy of the folder on another
# server asks again. An answer from the server's own files is never kept, because it would hide each change in DNS. And
# without an id nobody knows which server this is.
note=$(git rev-parse --git-path besfort-address 2>/dev/null || true)
id=$(cat /etc/machine-id 2>/dev/null || true)
if [ -z "$found" ] || [ -n "$local_only" ] || [ -z "$id" ] || grep -qE '^(127\.|::1$)' <<<"$found"; then
  note=
fi
leads="$address ${found//$'\n'/ } on $id ${public//$'\n'/ }"
if [[ $address =~ $ipv4 ]] && grep -qxF "$address" <<<"$own"; then
  : # this server has it
elif [ "$address_is_right" = yes ]; then
  [ -z "$note" ] || echo "$leads" 2>/dev/null >"$note" || true
elif [ -n "$note" ] && [ "$(cat "$note" 2>/dev/null)" = "$leads" ]; then
  echo "$address leads to ${found//$'\n'/, }. You said that this is right."
elif [[ $address =~ $ipv4 ]]; then
  problem "This server does not have the address $address. It has ${seen//$'\n'/, }. Correct BESFORT_ADDRESS in $PWD/.env. If $address is right all the same, run ./setup.sh --address-is-right"
else
  [ -n "$found" ] || problem "$address has no address in DNS. Add an A record that points to this server$([ "$inside" = no ] || echo ", in the DNS of your own network"). A new record can take a few minutes."
  for ip in $found; do
    if [[ $ip == 127.* || $ip == ::1 ]] || grep -qxF "$ip" <<<"$local_only"; then
      problem "On this server, $address leads to $ip because of its own settings, usually a line in the file /etc/hosts. So its DNS record cannot be checked here. Take the name out of that file. Or compare the DNS record with the address of this server yourself and run ./setup.sh --address-is-right"
      continue
    fi
    grep -qxF "$ip" <<<"$own" && continue
    if [ -z "$seen" ]; then
      problem "$address points to $ip. This server knows only its private address, as most cloud servers do, so compare yourself: look up its public address at your provider. If that is $ip, run ./setup.sh --address-is-right. If not, correct the DNS record."
    else
      problem "$address points to $ip, and this server has ${seen//$'\n'/, }. Correct the DNS record. If $ip is right all the same, run ./setup.sh --address-is-right"
    fi
  done
fi
stop_on_problems "Correct this and run ./setup.sh again. Your settings are kept."
echo "Everything is ready. Start Besfort with: docker compose up -d --build"
