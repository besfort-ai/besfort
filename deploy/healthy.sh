#!/usr/bin/env bash
# Says whether this Besfort server is healthy, in plain sentences. It only looks and changes nothing.
# It ends with 0 when all is well, and with 1 when something needs you.
set -uo pipefail
cd "$(dirname "$0")" || exit 2
[ $# -eq 0 ] || { echo "Usage: ./healthy.sh" >&2; exit 2; }

bad=0
good() { echo "  ok       $1"; }
wrong() { echo "  look at  $1"; bad=$((bad + 1)); }
stop() { echo "$1" >&2; exit 1; }
# Nothing here may wait forever: a monitoring needs an answer most when something hangs.
within() { timeout -k 5 "$@"; }
# A setting on one line: in single quotes, in double quotes or in none. A variable in it stays as it is.
setting() {
  sed -nE "s/^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*[=:][[:space:]]*//p" .env | tail -n 1 |
    sed -E "s/^'([^']*)'.*/\1/; t; s/^\"([^\"]*)\".*/\1/; t; s/ #.*//; s/[[:space:]]+\$//"
}
# Only this script's own fixed questions, read as the database's administrator.
ask() { within 20 docker compose exec -T db psql -U postgres -qAtX besfort -c "$1" </dev/null 2>/dev/null; }

owner=$(stat -c %U .)
[ -e .env ] || stop "There is no $PWD/.env. Run ./setup.sh first."
[ -r .env ] || stop "This account can't read $PWD/.env. Run this as \"$(stat -c %U .env)\"."
address=$(setting BESFORT_ADDRESS)
[ -n "$address" ] || stop "There is no address in $PWD/.env. Run ./setup.sh first."
within 20 docker version >/dev/null 2>&1 </dev/null || stop "Docker does not answer. Is it running, and may your account use it?"
within 20 docker compose ps -q >/dev/null 2>&1 </dev/null ||
  stop "Docker runs, but Compose stops at the settings. After an update, ./setup.sh adds what is missing. \"docker compose config -q\" says what it is."
echo "Besfort at https://$address"
# With another web server in front, the certificate is that one's business.
behind=no
[[ $(setting COMPOSE_FILE) != *compose.behind.yaml* ]] || behind=yes
# Only the own network reaches it, with a certificate from the folder "certificate", perhaps from an own authority.
inside=no
[[ $(setting COMPOSE_FILE) != *compose.inside.yaml* ]] || inside=yes
trust=()
[ $inside = no ] || [ ! -r certificate/authority.pem ] || trust=(--cacert certificate/authority.pem)
# A ready-made image is mostly a little older than the files, and compose.image.yaml names its version.
ready_made=no
[[ $(setting COMPOSE_FILE) != *compose.image.yaml* ]] || ready_made=yes
image_version() { sed -n 's/^# version: \([0-9a-f]\{40\}\)$/\1/p'; }

# What runs can be older than the files in this folder, when an update stopped before its end.
files=$(git rev-parse HEAD 2>/dev/null)
fits=$files
[ -z "$files" ] || [ $ready_made = no ] || fits=$(image_version <compose.image.yaml)
fits=${fits:-$files}
runs=$(within 20 docker compose exec -T app /besfort-server version </dev/null 2>/dev/null)
# This asks GitHub for the releases, and writes nothing down here. A line has a commit and the number of its release.
answered=yes
releases=$(within 20 git ls-remote --tags origin 'v*' 2>/dev/null </dev/null) || answered=no
# A tag with a text of its own has two lines, and the second one, with ^{}, names the commit.
releases=$(sed -nE 's#^([0-9a-f]+)[[:space:]]+refs/tags/(v[0-9]+\.[0-9]+\.[0-9]+)(\^\{\})?$#\1 \2 \3#p' <<<"$releases" | sort -k2,2V -k3,3)
newest=$(tail -n 1 <<<"$releases" | cut -d ' ' -f 1) number=$(tail -n 1 <<<"$releases" | cut -d ' ' -f 2)
name=$(sed -n "s/^${files:-none} \\(v[^ ]*\\).*/\\1/p" <<<"$releases" | tail -n 1)
name=${name:-$runs}
if [ -z "$files" ]; then
  why="Was it made with \"git clone\"?"
  [ "$owner" = "$(id -un)" ] || why="Run this as \"$owner\", the account that the folder belongs to."
  wrong "Git can't read which version is in this folder. $why"
elif [ -z "$runs" ]; then
  wrong "The app does not say which version it is. The files in this folder are ${fits:0:12}."
elif [ "$runs" = dev ]; then
  wrong "The app does not know its version, so it can be older than the files in this folder. \"docker compose up -d --build\" builds it again."
elif [ "${fits#"$runs"}" = "$fits" ]; then
  wrong "Version $runs runs, but the files in this folder are ${fits:0:12}. An update probably stopped before its end. ./update.sh goes on with it."
elif from=$(head -n 1 "$(git rev-parse --git-path besfort-update 2>/dev/null)" 2>/dev/null) && [ "$from" != "$files" ]; then
  # When the version from before runs again, somebody went back on purpose.
  wrong "Version $runs runs, but the last update did not come to its end. ./update.sh goes on with it."
elif [ $answered = no ]; then
  wrong "Version $runs runs. GitHub did not say whether there is a newer one."
elif [ -z "$newest" ]; then
  good "Version $runs runs. There is no release yet where this folder comes from."
elif [ "$newest" = "$files" ]; then
  good "Version $name runs. It is the newest."
elif git merge-base --is-ancestor "$newest" "$files" 2>/dev/null; then
  good "Version $name runs. It is a little newer than the newest release, $number."
elif [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = true ]; then
  good "Version $name runs. This folder does not have the whole history of Besfort, so nobody can say whether $number is newer. \"git fetch --unshallow\" gets it."
else
  good "Version $name runs. There is a newer one, $number: ./update.sh shows what is new."
fi

up=yes
nightly=no
! setting COMPOSE_PROFILES | grep -E '(^|,)[[:space:]]*(backup|\*)[[:space:]]*(,|$)' >/dev/null || nightly=yes
for name in app db web $([ $nightly = no ] || echo backup); do
  state=$(within 20 docker compose ps -a --format '{{.State}} {{.Health}}' "$name" 2>/dev/null </dev/null) || state=unknown
  state=${state% }
  logs=$name
  [ $name != app ] || logs="app roles migrate" # the app only starts when the other two have done their work
  case $name,$state in
    db,running) # it always says how it is. After a full disk, Docker can call one running that is not.
      up=no; wrong "\"db\" does not work, although Docker says that it runs. Try \"docker compose restart db\"." ;;
    *,running | *,"running healthy") ;;
    *,unknown) up=no; wrong "Docker did not say how \"$name\" is. It answers too slowly or not at all." ;;
    *,"running starting") up=no; wrong "\"$name\" is still starting. Try again in a minute." ;;
    *) up=no; wrong "\"$name\" is ${state:-not there}. \"docker compose logs --tail 50 $logs\" shows why. If somebody stopped it, \"docker compose up -d\" starts it." ;;
  esac
done
if [ $up = yes ] && [ $nightly = yes ]; then
  good "All four parts are running: the app, the database, the web server and the backup every night."
elif [ $up = yes ]; then
  good "All three parts are running: the app, the database and the web server."
fi

says=$(curl -sS --max-time 10 "${trust[@]}" "https://$address/readyz" 2>&1 | head -n 1)
if [ "$says" = ready ]; then
  good "The address answers, and the app reaches its database."
elif [ $inside = yes ]; then
  wrong "The address does not answer as it should: $(head -c 200 <<<"${says:-no answer}")"
else
  says=${says:-no answer}
  wrong "From this server, the address does not answer as it should: ${says:0:200}. Try it from another computer too, because some networks only let it be reached from outside."
fi

ends=$(within 15 openssl s_client -connect "$address:443" -servername "$address" </dev/null 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
if [ -z "$ends" ] || ! ends=$(date -d "$ends" +%s 2>/dev/null); then
  if [ $behind = yes ]; then
    wrong "The certificate could not be looked at from this server. Your own web server has it: look there."
  else
    wrong "The certificate could not be looked at from this server. \"docker compose logs --tail 50 web\" can say more."
  fi
else
  left=$((ends - $(date +%s)))
  ours=no # the certificate can also be one of the company, and the older ones still be there
  for file in certificate/later/*.pem; do
    if cmp -s "$file" certificate/server.pem; then ours=yes; fi
  done
  days=$((left / 86400))
  # Caddy renews it when a third of its life is left, 30 days with Let's Encrypt.
  if [ $behind = yes ] && [ $days -lt 14 ]; then
    wrong "The certificate ends on $(date -d "@$ends" +%F). Your own web server has it: renew it there."
  elif [ $behind = yes ]; then
    good "The certificate is good for $days more days. Your own web server has to renew it."
  elif [ $inside = yes ] && [ ! -r certificate/server.pem ]; then
    wrong "The folder \"certificate\" can't be read. Run this as \"$owner\"."
  elif [ $inside = yes ] && [ $ours = yes ] && [ $days -lt 100 ]; then # the next one has begun long ago
    wrong "The certificate ends in $days days. \"./setup.sh && docker compose up -d\" takes the next one, or says what to do after the last."
  elif [ $inside = yes ] && [ $ours = yes ]; then
    good "The certificate is good for $days more days. An update takes the next one in time, and \"./setup.sh && docker compose up -d\" does it too."
  elif [ $inside = yes ] && [ $days -lt 30 ]; then
    wrong "The certificate ends on $(date -d "@$ends" +%F). Put a new one into the folder \"certificate\", then \"./setup.sh && docker compose up -d\"."
  elif [ $inside = yes ]; then
    good "The certificate is good for $days more days. After that you need a new one."
  elif [ $left -le 0 ]; then
    wrong "The certificate ended on $(date -d "@$ends" +%F). \"docker compose logs web\" says why there is no new one."
  elif [ $days -lt 15 ]; then # like the page "Home"
    wrong "The certificate ends in $days days and should have been renewed by now. \"docker compose logs web\" says why not."
  else
    good "The certificate is good for $days more days and renews itself."
  fi
fi

# Docker can have a disk of its own, so both are measured: this folder's and the database's.
need=3
old=' "docker builder prune" deletes what is left of old updates.'
[ $ready_made = no ] || { need=1; old=; }
disk() { # what df says, and where that is
  local free part
  read -r free part < <(awk 'NR == 2 && $4 ~ /^[0-9]+$/ {print int($4 / 1048576), $5}' <<<"$1")
  if [ -z "${free:-}" ]; then
    wrong "The free disk space $2 could not be measured."
  elif [ "$free" -lt $need ]; then
    wrong "Only $free GB of disk space are free $2 ($part are used).$old"
  else
    good "$free GB of disk space are free $2."
  fi
}
disk "$(within 20 df -Pk . 2>/dev/null)" "in this folder"
disk "$(within 20 docker compose exec -T db df -Pk /var/lib/postgresql </dev/null 2>/dev/null)" "for the database"

size=$(ask "SELECT pg_size_pretty(pg_database_size('besfort'))")
[ -z "$size" ] || good "The database has $size."

# Those made by hand or by an update lie here, those of every night in "backups".
backup=$(find . backups/ -maxdepth 1 -name 'besfort-*.dump' -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -n 1 | cut -d' ' -f2-)
backup=${backup#./}
if [ -d backups ] && [ ! -r backups ]; then
  wrong "This account can't look into the folder \"backups\". Run this as \"$(stat -c %U backups)\"."
elif [ -z "$backup" ] && [ $nightly = yes ]; then
  wrong "There is no backup yet, although one should come every night. \"docker compose logs --tail 20 backup\" says why. On the first day that is normal: the first one comes at most two hours after somebody signed in for the first time."
elif [ -z "$backup" ]; then
  wrong "There is no backup in this folder. If you keep them elsewhere, look there. If not, see \"Back up\" in the guide."
elif [ ! -r "$backup" ] || { [ -e "$backup.sha256" ] && [ ! -r "$backup.sha256" ]; }; then
  wrong "This account can't read the newest backup, $backup, or its checksum. Run this as \"$(stat -c %U "$backup")\"."
elif [ -z "$size" ]; then
  wrong "Without the database, nobody can say whether the newest backup, $backup, can be read."
elif ! echo "$(cut -c 1-64 "$backup.sha256" 2>/dev/null)  $backup" | sha256sum --status -c 2>/dev/null; then # the file can have a new name
  wrong "The newest backup, $backup, is not what it was, or its checksum is missing. Make a new one."
else
  # The date of the file is that of the last copy. The backup itself says when it was made.
  made=$(within 60 docker compose exec -T db pg_restore -l <"$backup" 2>/dev/null | sed -n 's/^; *Archive created at //p' | head -n 1)
  made=$([ -z "$made" ] || date -d "$made" +%s 2>/dev/null)
  within 300 docker compose exec -T db pg_restore -f /dev/null <"$backup" >/dev/null 2>&1
  read=$?
  age=$((($(date +%s) - ${made:-0}) / 86400))
  if [ $read -eq 124 ] || [ $read -eq 137 ]; then
    wrong "Reading the newest backup, $backup, takes longer than 5 minutes, so it was not checked to the end."
  elif [ $read -ne 0 ]; then
    wrong "The newest backup, $backup, can't be read to the end. Make a new one."
  elif [ -z "$made" ]; then
    wrong "The newest backup, $backup, does not say when it was made."
  elif [ "$made" -gt $(($(date +%s) + 600)) ]; then
    wrong "The newest backup, $backup, says that it was made on $(date -u -d "@$made" '+%F at %H:%M') UTC, and that is still to come. The clock was wrong then, or is wrong now."
  elif [ $nightly = yes ] && [ $age -ge 2 ]; then
    wrong "The newest backup, $backup, was made $age days ago, although one should come every night. \"docker compose logs --tail 20 backup\" says why."
  elif [ $age -gt 7 ]; then
    wrong "The newest backup here, $backup, was made $age days ago."
  elif [ $age -gt 0 ]; then
    good "The newest backup, $backup, was made $age days ago and can be read."
  else
    good "The newest backup, $backup, was made in the last 24 hours and can be read."
  fi
fi

relays=$(ask "SELECT count(*), count(*) FILTER (WHERE connection IS NOT NULL AND last_seen_at > now() - interval '90 seconds') FROM relays")
case $relays in
  "") wrong "The database did not say whether a relay is connected." ;;
  "0|0") good "No relay is set up yet." ;;
  "1|1") good "The relay is connected." ;;
  "1|0") wrong "The relay is not connected. Look at the computer it runs on." ;;
  *) if [ "${relays%|*}" = "${relays#*|}" ]; then
      good "All ${relays%|*} relays are connected."
    else
      wrong "Only ${relays#*|} of ${relays%|*} relays are connected. The page \"Relay\" of each organization says which one is not."
    fi ;;
esac

# Both answer this for everybody. Whether the client secret is still good, only a sign-in shows.
asked=no
clock=
signin() {
  local head date age proxy code=0
  asked=yes
  head=$(curl -sf --max-time 10 --suppress-connect-headers -o /dev/null -D - -w '\nproxy=%{http_connect}\n' "$2") || code=$?
  # What a proxy on the way says to the wish for a connection. Nothing or 000 without one.
  proxy=$(sed -n 's/^proxy=\([0-9]*\)$/\1/p' <<<"$head" | tail -n 1)
  if [ $code -eq 0 ]; then
    good "The sign-in service of $1 answers. Whether your client secret still works, only a sign-in shows."
    # An answer from a cache says how old it is.
    date=$(tr -d '\r' <<<"$head" | sed -n 's/^[Dd]ate: *//p' | tail -n 1)
    age=$(tr -d '\r' <<<"$head" | sed -nE 's/^[Aa]ge: *([0-9]{1,9})$/\1/p' | tail -n 1)
    [ -z "$date" ] || ! date=$(date -d "$date" +%s 2>/dev/null) || clock=${clock:-$(($(date +%s) - date - 10#${age:-0}))}
  elif [ "$proxy" = 407 ]; then
    wrong "The proxy that this server uses wants a user name and a password (answer 407), so nothing gets to the sign-in service of $1."
  elif [[ $proxy == 5* ]]; then # it lets the name through, but its own way there is down
    wrong "The proxy that this server uses could not reach the sign-in service of $1 (answer $proxy). Mostly that is over in a few minutes. If it stays, ask whoever looks after the proxy."
  elif [[ $proxy == [34]* ]]; then
    wrong "The proxy that this server uses refuses the way to the sign-in service of $1 (answer $proxy). Allow $(cut -d/ -f3 <<<"$2") there."
  elif [ $code -eq 60 ]; then # to a clock that is weeks off, a good certificate looks too old or too new
    wrong "This server does not accept the certificate of the sign-in service of $1. Is its clock far off? \"timedatectl\" shows it. If the clock is right, a firewall or proxy may open encrypted connections: make an exception there."
  elif [ $code -eq 22 ]; then
    wrong "The sign-in service of $1 can be reached, but it answers with an error. Mostly that is over in a few minutes. If it stays, look whether a firewall or proxy answers in its place."
  elif [ $code -eq 77 ]; then
    wrong "This server can't read its own list of trusted certificates, so the sign-in service of $1 was not checked. On Ubuntu and Debian, \"sudo apt install --reinstall ca-certificates\" repairs it."
  else
    wrong "The sign-in service of $1 does not answer from this server. Is outgoing HTTPS allowed?"
  fi
}
[ -z "$(setting BESFORT_ENTRA_CLIENT_ID)" ] || signin Microsoft https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration
[ -z "$(setting BESFORT_GOOGLE_CLIENT_ID)" ] || signin Google https://accounts.google.com/.well-known/openid-configuration
# Nobody can ask Microsoft for this day. It is what the person who made the secret wrote down.
if [ -n "$(setting BESFORT_ENTRA_CLIENT_ID)" ] && [ -n "$(setting BESFORT_ENTRA_CLIENT_SECRET)" ]; then
  last=$(setting BESFORT_ENTRA_SECRET_ENDS | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
  today=$(date +%F)
  if [ -z "$last" ]; then
    good "The client secret for Microsoft ends one day. With its last day behind BESFORT_ENTRA_SECRET_ENDS in .env, you are warned 30 days before."
  elif ! [[ $last =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || ! day=$(date -u -d "$last" +%s 2>/dev/null); then # with -u, because in some time zones a day in spring has no midnight
    wrong "BESFORT_ENTRA_SECRET_ENDS in .env is no day like 2028-12-24."
  elif [[ $last < $today ]]; then
    wrong "The client secret for Microsoft ended on $last, as .env says. Without a new one, nobody can sign in with Microsoft. \"Renew the secret\" in the guide says how. Is there a new one already? Then write its last day into .env."
  elif days=$(((day - $(date -u -d "$today" +%s)) / 86400)) && [ $days -le 30 ]; then
    wrong "The client secret for Microsoft ends on $last. From then on, nobody can sign in with Microsoft. \"Renew the secret\" in the guide says how to get a new one."
  else
    good "The client secret for Microsoft is good for $days more days, as .env says."
  fi
fi
[ $asked = yes ] || wrong "There is no client ID of Microsoft or Google in .env, so the sign-in was not checked. Run ./setup.sh."

# The app deletes no old records while the clock is off by more than 10 minutes, and a sign-in can fail.
if [ -z "$clock" ]; then
  wrong "Nobody said what time it is, so the clock of this server was not checked."
elif [ "${clock#-}" -gt 600 ]; then
  side=ahead
  [ "$clock" -gt 0 ] || side=behind
  wrong "The clock of this server is $((${clock#-} / 60)) minutes $side. Sign-in can fail, and no old records are deleted. \"timedatectl\" shows the clock."
else
  good "The clock of this server is right to within 10 minutes."
fi

echo
if [ $bad -eq 0 ]; then
  echo "All is well."
else
  echo "Not all is well: see \"look at\" above. The guide \"When something does not work\" helps: ../docs/problems.md"
  exit 1
fi
