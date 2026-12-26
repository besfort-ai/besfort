#!/usr/bin/env bash
# Prepares Besfort on your own server: asks for the settings, makes the passwords, writes both
# to .env and checks everything that has to be right before the first start.
# Run it again at any time. It keeps an existing .env and only checks.
set -euo pipefail
set -f # a star in an answer is only a star
cd "$(dirname "$0")"

options=("$@")
address_is_right=no behind=no inside=no nightly=no ready_made=no new=no
for option in "$@"; do
  case $option in
    --address-is-right) address_is_right=yes ;;
    --behind) behind=yes ;;
    --inside) inside=yes ;;
    --backup-every-night) nightly=yes ;;
    --ready-made) ready_made=yes ;;
    *)
      echo "Usage: ./setup.sh [--address-is-right] [--behind | --inside] [--backup-every-night] [--ready-made]" >&2
      echo "  --address-is-right  don't compare the address with this server, for a server behind NAT" >&2
      echo "  --behind            this server has a web server already, and Besfort goes behind it" >&2
      echo "  --inside            only your own network can reach this server, not the internet" >&2
      echo "  --backup-every-night  make one in the folder \"backups\" and keep the newest seven" >&2
      echo "  --ready-made        load Besfort instead of building it here" >&2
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

# The line that says which files Compose reads. It takes the last one, also with a blank or "export" in front.
compose_line() { grep -E '^[[:space:]]*(export[[:space:]]+)?COMPOSE_FILE[[:space:]]*[=:]' .env | tail -n 1; }

# Docker stops at a COMPOSE_FILE without a value. So it goes away, unless the file names another one: then only the
# person knows which files are right.
empty="^[[:space:]]*(export[[:space:]]+)?COMPOSE_FILE[[:space:]]*[=:][[:space:]]*(''|\"\")?([[:space:]]#.*|[[:space:]]*)\$"
if [ -f .env ] && grep -qE "$empty" <<<"$(compose_line)"; then
  if grep -qE "(^|[^[:alnum:]_.\${-])COMPOSE_FILE[^[:alnum:]_.-]*[=:]" <(grep -avE "$empty|^[[:space:]]*#" .env); then
    echo "In $PWD/.env, the last COMPOSE_FILE is empty, and Docker stops at it. There is another one too. Nothing was changed. Delete the empty line, or the other one too if it is not needed any more, and run ./setup.sh again." >&2
    exit 1
  fi
  sed -i -E "/$empty/d" .env
  echo "Removed the empty COMPOSE_FILE from $PWD/.env, because Docker stops at it."
fi

# The number of the last change of the database that the version $1 makes.
last_change() { git ls-tree --full-tree --name-only "$1:migrations" | sed -n 's/^0*\([0-9][0-9]*\).*\.sql$/\1/p' | sort -n | tail -n 1; }
# Whether this server has no database yet. That is only sure when Docker knows none under the name that the guide gives
# it, and when nothing here gives it another name or another place. 2 is for a Docker that does not answer.
no_database() {
  local volumes own=
  if ! volumes=$(docker volume ls -q 2>&1); then
    echo "$volumes" >&2
    return 2
  fi
  [ ! -f .env ] || own=$(grep -E '^[[:space:]]*(export[[:space:]]+)?COMPOSE_(FILE|PROJECT_NAME)[[:space:]]*[=:]' .env | grep -vxE "$our_files" || true)
  [ -z "$own${COMPOSE_PROJECT_NAME:-}${COMPOSE_FILE:-}$(override)" ] && ! grep -qx besfort-server_database <<<"$volumes"
}
# A Compose file that somebody added. Compose reads it by itself, but not any more with a line COMPOSE_FILE in .env.
override() {
  local file
  for file in compose.override.yaml compose.override.yml docker-compose.override.yaml docker-compose.override.yml; do
    [ ! -e "$file" ] || { echo "$file"; return; }
  done
}
# An image that is older than the database would not start any more. Without a database here, every image is right.
# With "running" as $2, a database that is silent is no reason to stop: this server has the image already.
image_fits_database() {
  local says is none=0
  says=$(timeout -k 5 20 docker compose exec -T db psql -U postgres -d besfort -Atc "SELECT max(version_id) FROM goose_db_version" </dev/null 2>&1 || true)
  # A first start that did not get far.
  [[ $says != *'relation "goose_db_version" does not exist'* && $says != *'database "besfort" does not exist'* ]] || return 0
  is=$(grep -xE '[0-9]+' <<<"$says" || true)
  if [ -n "$is" ]; then
    [ "$is" -gt "$(last_change "$1")" ] || return 0
    echo "The database of this server is newer than the newest ready-made image in this folder, so Besfort would not start with it. Nothing was changed. \"git pull\" gets the newest one. If this comes again after that, build it here until there is a newer image: $build_here." >&2
    return 1
  fi
  [ "${2:-}" != running ] || return 0
  no_database || none=$?
  [ $none -ne 0 ] || return 0
  if [ $none -eq 2 ]; then
    echo "Docker does not answer, so nobody can say whether the ready-made image fits the database of this server. Nothing was changed. The line above says why." >&2
  else
    [ -z "$says" ] || tail -n 2 <<<"$says" >&2
    echo "The database of this server does not answer, so nobody can say whether the ready-made image fits it. Nothing was changed. Start it with \"docker compose up -d db\" and try again." >&2
  fi
  return 1
}

# A fresh "git clone" has the newest commit, and a server belongs on a release. So before anything is set up, the files here
# go back to the newest one. A folder that somebody changed or chose a version for stays, and so does one whose server has
# a database, because that can be too new for the release.
to_newest_release() {
  local release none=0
  [ ! -e .env ] && [ "$(git symbolic-ref -q --short HEAD)" = main ] && [ -z "$(git status --short --untracked-files=no)" ] || return 1
  release=$(git tag --merged origin/main --sort=-version:refname | grep -xE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n 1) || return 1
  [ "$(git rev-parse "$release^{commit}")" != "$(git rev-parse HEAD)" ] && git merge-base --is-ancestor "$release" HEAD &&
    git merge-base --is-ancestor HEAD origin/main || return 1
  no_database || none=$?
  [ $none -ne 1 ] || return 1 # without an answer from Docker it goes on: mostly nothing is here yet, and an older app does not start with a newer database
  git reset -q --keep "$release" || return 1
  echo "This folder is on $release now, the newest release that it knows. ./update.sh gets newer ones."
}

# With a ready-made image, the files here have to be of the time of that image. When they are newer, they go back to it,
# but only when that costs nothing: no own commits, and no database that a newer version has changed.
uses_image=no our_files="COMPOSE_FILE='compose\.yaml(:compose\.(behind|inside|image)\.yaml)?'"
if [ -f .env ] && grep -q '^COMPOSE_FILE=.*compose\.image\.yaml' .env; then uses_image=yes; fi
if to_newest_release 2>/dev/null; then exec ./setup.sh "${options[@]}"; fi
if [ "$ready_made" = yes ] || [ $uses_image = yes ]; then
  build_here="run ./setup.sh without --ready-made"
  [ $uses_image = no ] || build_here="take \":compose.image.yaml\" out of COMPOSE_FILE in $PWD/.env"
  if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" != false ]; then
    echo "This folder does not have the whole history of Besfort, so nobody can say which files belong to the ready-made image. \"git fetch --unshallow\" gets it. Nothing was changed." >&2
    exit 1
  fi
  made=$(git log -1 --format=%H -- compose.image.yaml)
  if [ -z "$made" ] || grep -q '^# version: 0*$' compose.image.yaml; then
    echo "There is no ready-made image for the version in this folder. Nothing was changed. \"git pull\" gets the newest version, maybe that one has an image. To build it here, $build_here." >&2
    exit 1
  fi
  if ! git diff --quiet "$(sed -n 's/^# version: //p' compose.image.yaml)" "$made" -- . ../migrations ':!compose.image.yaml' ':!*_test.go'; then
    echo "The ready-made image does not fit the files that came with it. That is our mistake, please tell us: https://github.com/besfort-ai/besfort/issues. Nothing was changed. To build it here, $build_here." >&2
    exit 1
  fi
  if [ -f .env ]; then
    if ! services=$(docker compose config --no-interpolate --services 2>&1); then
      echo "$services
Docker can't say which parts this server has. Nothing was changed. The line above says why." >&2
      exit 1
    elif ! grep -qx db <<<"$services"; then
      echo "This server has its own PostgreSQL, and there the ready-made image is not possible: ./setup.sh can't see whether it fits that database. Nothing was changed. To build it here, $build_here." >&2
      exit 1
    elif [ $uses_image = no ] && own=$(compose_line) && ! grep -qxE "$our_files" <<<"$own"; then
      echo "In $PWD/.env there is a COMPOSE_FILE of your own. Nothing was changed. Add :compose.image.yaml at its end and run ./setup.sh again." >&2
      exit 1
    fi
  fi
  if [ $uses_image = no ] && [ -n "$(override)" ] && ! { [ -f .env ] && grep -q '^COMPOSE_FILE=' .env; }; then
    echo "This server has $(override), and with the ready-made image Docker would not read it any more by itself. Nothing was changed. Write this line into $PWD/.env and run ./setup.sh again: COMPOSE_FILE='compose.yaml:$(override):compose.image.yaml'" >&2
    exit 1
  fi
  if ! git diff --quiet "$made" HEAD -- . ../migrations ':!*_test.go'; then
    if ! git merge-base --is-ancestor HEAD origin/main; then
      echo "This folder has changes of its own that GitHub does not have, and it would have to go back to the files of the ready-made image. Nothing was changed. These are the changes:" >&2
      git log --format='  %h %s' origin/main.. >&2
      exit 1
    fi
    image_fits_database "$made" || exit 1
    # This stops at a file that somebody changed, and says which one.
    git reset -q --keep "$made" && exec ./setup.sh "${options[@]}" || exit 1
  fi
  image_fits_database "$made" "$([ $uses_image = no ] || echo running)" || exit 1
fi

guid='^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
host='^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$'
part='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
ipv4="^$part(\\.$part){3}\$"
private='^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|f[cd])'

# The answer in a message. Not at a terminal: there it stands right above, and it can be the secret, when somebody
# pasted several lines at once.
asking=no
typed() { [ "$asking" = yes ] || printf ' "%s"' "$1"; }
check_address() {
  if [[ $inside = yes && $address =~ $ipv4 ]]; then
    [[ $address =~ $private ]] ||
      problem "Address$(typed "$address"): this is no address of a private network, like 192.168.1.20. Enter one of those, or a name."
  elif [[ $address =~ $ipv4 ]]; then
    problem "Address$(typed "$address"): enter a name, like besfort.example.com. An IP address works only for a server that nobody can reach from the internet: ./setup.sh --inside"
  elif [[ $inside = yes && ! $address =~ $host ]]; then
    problem "Address$(typed "$address"): enter only the name, in small letters, like besfort.corp.example.com, or only the IP address. No https:// and no port."
  else
    [[ $address =~ $host ]] ||
      problem "Address$(typed "$address"): enter only the name, in small letters, like besfort.example.com. No https://, no port and no IP address."
  fi
}
check_tenants() {
  if [[ $tenants =~ [^,[:space:]][[:space:]]+[^,[:space:]] ]]; then
    problem "Directory (tenant) IDs$(typed "$tenants"): put a comma between them."
  fi
  local id
  for id in ${tenants//,/ }; do
    [[ ! $id =~ $guid ]] || continue
    if [ "$asking" = yes ] && [ "${tenants//[,[:space:]]/}" != "$id" ]; then
      problem "One of the directory (tenant) IDs: each looks like 11111111-2222-3333-4444-555555555555. Copy it from the overview of the app registration."
      break
    fi
    problem "Directory (tenant) ID$(typed "$id"): it looks like 11111111-2222-3333-4444-555555555555. Copy it from the overview of the app registration."
  done
  [ -n "${tenants//[, ]/}" ] || problem "The directory (tenant) ID is missing. Copy it from the overview of the app registration."
}
check_client() {
  [[ $client =~ $guid ]] ||
    problem "Application (client) ID$(typed "$client"): it looks like 11111111-2222-3333-4444-555555555555. Copy it from the overview of the app registration."
}
check_ids() { # only for new answers. A server can work with such a list, when the right directory is in it too
  if [[ $client =~ $guid ]] && grep -qixF -- "$client" <<<"${tenants//[,[:space:]]/$'\n'}"; then
    problem "The directory (tenant) ID and the application (client) ID are the same here, and that can't be right. Both stand in the overview of the app registration."
  fi
}
check_secret() {
  if [ -z "$secret" ]; then
    problem "The client secret is missing. Make one under \"Certificates & secrets\"."
  elif [[ $secret =~ $guid ]]; then
    problem "The client secret looks like the ID of the secret. Copy the column \"Value\" instead. Microsoft shows it only once, so you may need a new secret."
  elif [[ $secret == *[[:space:]\'\\]* ]]; then
    problem "The client secret has a space, a quote or a backslash in it, and Microsoft makes none like that. Copy it again."
  fi
}
check_settings() {
  check_address
  check_tenants
  check_client
  check_secret
}

# Asks until the answer can be right, so that one typing mistake costs only one answer. Answers from a file or another
# program can't be given again: check_settings looks at them at the end, all together.
# What waits already was meant for later questions, for example after pasting several lines at once. So it goes away. Without
# -n, read doesn't see a last line without an end, and that would become the beginning of the next answer.
ask_again() { while read -rsn 1000 -t 0.1 _; do :; done; }
ask() { # $1 is the setting, $2 the question, $3 is -s for an answer that stays invisible
  while :; do
    read -r ${3:+"$3"} -p "$2" "$1"
    [ -z "${3:-}" ] || echo
    [ -t 0 ] || return 0
    problems=0 asking=yes
    "check_$1"
    asking=no
    [ "$problems" -ne 0 ] || return 0
    ask_again
  done
}

# With -u, because in some time zones a day in spring has no midnight, and date refuses it.
is_day() { [[ $1 =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}$ ]] && date -u -d "$1" >/dev/null 2>&1; }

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
  ends=$(as_compose BESFORT_ENTRA_SECRET_ENDS | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
  if [ -n "$ends" ] && ! is_day "$ends"; then
    problem "BESFORT_ENTRA_SECRET_ENDS is no day: write the last day of the client secret like 2028-12-24, or delete the line." # without the value, which can be the secret in the wrong line
  elif [ -n "$ends" ] && [[ $ends < $(date +%F) ]]; then
    echo "BESFORT_ENTRA_SECRET_ENDS says that the client secret ended on $ends. Did you put in a new one? Then write its last day there. If not, nobody can sign in with Microsoft: see \"Renew the secret\" in the guide."
  fi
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
    while :; do
      read -rp "Who can reach this server, the internet or only your own network? (internet/network) " answer
      case $answer in
        i | I | internet | Internet) break ;;
        n | N | network | Network) inside=yes && break ;;
      esac
      if [ ! -t 0 ]; then
        echo "Type \"internet\" or \"network\". Nothing was written. Run ./setup.sh again." >&2
        exit 1
      fi
      echo "Type \"internet\" or \"network\"." >&2
      ask_again
    done
  fi
  if [ "$inside" = yes ]; then
    ask address "Address of this server, like besfort.corp.example.com or 192.168.1.20: "
  else
    ask address "Address of this server, like besfort.example.com: "
  fi
  while :; do
    ask tenants "Directory (tenant) ID: "
    ask client "Application (client) ID: "
    [ -t 0 ] || break
    problems=0
    check_ids # nobody knows which of the two is wrong, so both get asked again
    [ "$problems" -ne 0 ] || break
    ask_again
  done
  ask secret "Client secret (it stays invisible): " -s
  if [ "$nightly" = no ] && read -rp "Make a backup every night, here on this server? (yes/no) " answer; then
    case $answer in y | Y | yes | Yes | YES) nightly=yes ;; esac
  fi
  ends=
  while read -rp "Last day of the client secret, like 2028-12-24, to be warned in time (only Enter: no warning): " ends; do
    if [ -z "$ends" ] || { is_day "$ends" && [[ $ends > $(date +%F) ]]; }; then break; fi
    echo "Type a day that is still to come, with the year first, or only press Enter."
    ends=
  done
  { is_day "$ends" && [[ $ends > $(date +%F) ]]; } || ends= # the answers ended in the middle
  check_settings
  check_ids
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
  [ -z "$ends" ] || echo "BESFORT_ENTRA_SECRET_ENDS='$ends'" >>.env.new
  mv .env.new .env
  new=yes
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

# With this line, Compose reads more files.
second_file() { # $1 is its name, $2 says what for
  if uses "$1"; then return; fi
  if grep -qxE "$our_files" <<<"$(compose_line)"; then # one of ours
    sed -i -E "s/^$our_files\$/COMPOSE_FILE='compose.yaml\1:compose.$1.yaml'/" .env
    echo "Added compose.$1.yaml to COMPOSE_FILE in $PWD/.env, for $2. Keep a new copy of the file."
    return
  fi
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
if [ "$ready_made" = yes ]; then second_file image "the ready-made image"; fi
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
if [ "$new" = yes ]; then
  echo "Does the app registration ask for the claims amr and acct (step 1 of the guide, point 4)? Without amr nobody can sign in. Without acct nobody can become the first admin."
fi
echo "Everything is ready. Start Besfort with: docker compose up -d --build"
