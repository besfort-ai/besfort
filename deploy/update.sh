#!/usr/bin/env bash
# Updates Besfort on your own server to the newest release. It says what is new and asks once. Then it makes a backup, builds or
# loads the new version, starts it, and checks it. Before you say yes, it changes nothing that runs.
set -uo pipefail

stop() { echo "$1" >&2; exit 1; }
within() { timeout -k 5 "$@"; }
# How much space there is, in GB. Empty when nobody can say.
free() { awk 'NR == 2 && $4 ~ /^[0-9]+$/ {print int($4 / 1048576)}'; }
# A line of .env as Compose reads it, see setup.sh.
as_compose() {
  sed -nE "s/^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*[=:][[:space:]]*//p" .env | tail -n 1 |
    sed -E "s/^'([^']*)'.*/\1/; t; s/^\"([^\"]*)\".*/\1/; t; s/ #.*//; s/[[:space:]]+\$//"
}
runs() { within 20 docker compose exec -T app /besfort-server version </dev/null 2>/dev/null; }
# Whether the app that runs is a ready-made image, with its name of today or the one it had at first.
# The version does not say it: it can also be built here.
loaded() { [[ $(within 20 docker compose ps --format '{{.Image}}' app </dev/null 2>/dev/null) =~ ^ghcr\.io/besfort-ai/besfort(-server)?@ ]]; }
# The number of the last change of the database, as the database says it, and as a version has it.
database() {
  within 20 docker compose exec -T db psql -U postgres -d besfort -Atc "SELECT max(version_id) FROM goose_db_version" </dev/null 2>/dev/null | grep -xE '[0-9]+'
}
last_change() { git ls-tree --full-tree --name-only "$1:migrations" | sed -n 's/^0*\([0-9][0-9]*\).*\.sql$/\1/p' | sort -n | tail -n 1; }
# The releases are tags on GitHub. They are kept in a place of their own, so a tag that somebody made here never
# counts, and neither does one that is not on the line of main.
releases() { git for-each-ref --sort=-version:refname --format='%(refname:lstrip=2)' "$@" refs/besfort | grep -xE 'v[0-9]+\.[0-9]+\.[0-9]+'; }
# The number of the release that the commit $1 is. Empty for every other one.
number_of() { releases --points-at "$1" | head -n 1; }
# With a ready-made image, a release is a commit that names the image. The version that runs is then an older
# commit, the one that the image was made from.
image=compose.image.yaml
version_of() {
  local v=
  [ "$ready_made" = no ] || v=$(git show "$1:./$image" 2>/dev/null | sed -n 's/^# version: \([0-9a-f]\{40\}\)$/\1/p')
  echo "${v:-$1}"
}
# The commit whose files belong to the version $1 that runs.
files_of() {
  local c
  if [ "$ready_made" = yes ]; then
    while read -r c; do
      [[ $(version_of "$c") != "$1"* ]] || { echo "$c"; return; }
    done < <(git log --format=%H origin/main -- $image)
  fi
  git rev-parse -q --verify "$1^{commit}" 2>/dev/null
}
# Sets which commit is here, and which one an update goes to: the newest release, or what is already here when
# that is newer or when there is no release. So these files never go back. Whether the version that runs is newer than
# them is asked later.
versions() {
  old=$(git rev-parse HEAD) release=$(releases --merged origin/main | head -n 1)
  new=$old
  [ -z "$release" ] || git merge-base --is-ancestor "refs/besfort/$release" "$old" || new=$(git rev-parse "refs/besfort/$release^{commit}")
}
# Whether the database with the number $1 is still one that the version $2 knows.
knows() { [ -n "$1" ] && [ "$1" -le "$(last_change "$2")" ] 2>/dev/null; }
# What this server itself answers, so without looking at the certificate and without a proxy. Behind another
# web server, that one may listen elsewhere, so this asks Besfort's own.
ready() {
  local own=(--connect-to "$address:443:127.0.0.1:443" "https://$address/readyz")
  [ -z "$port" ] || own=(-H "X-Real-IP: 127.0.0.1" "http://127.0.0.1:$port/readyz")
  [ "$(curl -sk --noproxy '*' --max-time 5 "${own[@]}" 2>/dev/null)" = ready ]
}

make_backup() {
  backup=besfort-$(date +%F-%H%M).dump
  [ ! -e "$backup" ] || backup=besfort-$(date +%F-%H%M%S).dump
  # When this ends in the middle, half a backup must not look like a good one.
  local part=unfinished-besfort.dump
  rm -f "$part"
  if (umask 077; docker compose exec -T db pg_dump -U postgres -Fc besfort </dev/null >"$part") &&
    docker compose exec -T db pg_restore -f /dev/null <"$part" &&
    mv "$part" "$backup" && sha256sum "$backup" >"$backup.sha256"; then
    echo "The backup $PWD/$backup is ready."
    return
  fi
  rm -f "$part" "$backup" "$backup.sha256"
  stop "There is no backup, so nothing was changed. The line above says why."
}

# An update that has begun leaves a note until it is done: the version from before, the one it goes to, and
# the backup that fits the one from before. Without it, a second try could name a version that never worked.
read_note() {
  note_from="" note_to="" note_backup="" note_image=""
  [ -r "$note" ] || return
  { read -r note_from; read -r note_to; read -r note_backup; read -r note_image; } <"$note"
}
write_note() { printf '%s\n' "$1" "$2" "$3" "$4" >"$note.new" && mv "$note.new" "$note"; }

# Which version answers, and whether it works. Only one that is ready counts as one that works. One that
# merely runs can be a failed update.
look() {
  now=$(runs) works=""
  if [[ $now =~ ^[0-9a-f]{12}$ ]] && { ready || { sleep 3 && ready; }; }; then
    works=$(files_of "$now")
  fi
  read_note
  # Another version works by now, so what the note says is over. That is also so when the version it goes to
  # got ready later, unless that one is still the newest: then its update only has to be finished.
  if [ -n "$works" ] && [ "$works" != "$note_from" ] && { [ "$works" != "$note_to" ] || [ "$works" != "$new" ]; }; then
    rm -f "$note"
    read_note
  fi
}

is_newest() {
  [ ! -e "$note" ] && [ -n "$now" ] && [[ $(version_of "$new") == "$now"* ]] || return
  # It can have been built here. Then the files still name an older image, and that one must not start.
  [ "$ready_made" = no ] || [[ $(version_of "$old") == "$now"* ]] || return
  if [ -n "$(number_of "$new")" ]; then
    echo "You have the newest version, $(number_of "$new")."
  elif [ -n "$release" ] && [[ $(version_of "$(git rev-parse "refs/besfort/$release^{commit}")") == "$now"* ]]; then
    echo "You have the newest version, $release. The files in this folder are newer, and the next release will bring both together."
  elif [ -n "$release" ]; then
    echo "This server has $now, a version from after $release and before the next release. So there is nothing to do now, and the next release will update it."
  elif [ -n "$(releases)" ] && [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = true ]; then
    stop "You have version $now. This folder does not have the whole history of Besfort, so nobody can say whether a release is newer. \"git fetch --unshallow\" gets it. Then run ./update.sh again."
  else
    echo "You have version $now. There is no release yet where this folder comes from, so there is nothing to update to."
  fi
  exit 0
}

# Bash reads all of this before it starts, so it does not matter that the update replaces this file.
main() {
  cd "$(dirname "$0")" || exit 2
  case "$*" in
    "" | --address-is-right) ;;
    *)
      echo "Usage: ./update.sh [--address-is-right]" >&2
      echo "  --address-is-right  if you need it for ./setup.sh too" >&2
      exit 2
      ;;
  esac
  [ -r .env ] || stop "There is no $PWD/.env that this account can read. Run this as the account that set Besfort up."
  git rev-parse HEAD >/dev/null || stop "Git can't read this folder. The line above says why."
  [ "$(git symbolic-ref -q --short HEAD)" = main ] ||
    stop "This folder is not on the newest line of Besfort, for example because you went back to an older version. \"git switch main\" returns to it. Then run ./update.sh again."
  local note note_from note_to note_backup note_image
  note=$(git rev-parse --git-path besfort-update)
  command -v flock >/dev/null || stop "The program \"flock\" is missing. It is part of the package util-linux."
  exec 9>"$note.lock" || stop "This account can't write to $note.lock. It belongs to \"$(stat -c %U "$note.lock" 2>/dev/null || stat -c %U .)\". Run this as the account that set Besfort up."
  flock -n 9 || stop "Another ./update.sh is open for this folder, maybe in another window. Nothing was changed."
  local changed says
  changed=$(git status --short --untracked-files=no) || stop "Git can't read this folder. The line above says why."
  [ -z "$changed" ] || stop "Somebody changed files of Besfort here, and an update would stop at them:
$changed
\"git diff HEAD\" shows the changes. Keep a copy of what you need, take them back with \"git checkout HEAD -- <file>\" (a new one with \"git rm --cached <file>\"), and run ./update.sh again."
  says=$(within 60 git fetch -q --no-tags --prune origin main '+refs/tags/v*:refs/besfort/v*' </dev/null 2>&1) || stop "${says:-There was no answer for 60 seconds.}
The new version could not be fetched from GitHub, so nothing was changed."

  local old new release now works address ready_made=no
  ! grep -q '^COMPOSE_FILE=.*compose\.image\.yaml' .env || ready_made=yes
  versions
  address=$(sed -n "s/^BESFORT_ADDRESS=[\"']\{0,1\}\([^\"' ]*\).*/\1/p" .env | tail -n 1)
  port= # only behind another web server
  if [[ $(as_compose COMPOSE_FILE) == *compose.behind.yaml* ]]; then
    port=$(as_compose BESFORT_PORT)
    [[ $port =~ ^[0-9]+ ]] && port=${BASH_REMATCH[0]} || port=8080
  fi
  git merge-base --is-ancestor "$old" origin/main ||
    stop "This folder has changes of its own that GitHub does not have, so there is no simple update. \"git log origin/main..\" shows them."
  look
  is_newest
  # The settings come first, because without them Docker answers nothing. The new files get the same check later.
  says=$(./setup.sh "$@" </dev/null 2>&1) || stop "$says
Nothing was changed. The lines above are from ./setup.sh. When they are settled, run ./update.sh$([ $# -gt 0 ] || echo ", or ./update.sh --address-is-right if they ask for that")."
  sed -nE '/^(Added|Removed) /p' <<<"$says"
  if [ -z "$now" ] || [ "$(git rev-parse HEAD)" != "$old" ]; then
    versions
    look
    is_newest
  fi
  # What runs can be newer than the files here, for example after a "git reset". When it has changed the database, the
  # older version would not start with that.
  local goes_to
  goes_to=$(version_of "$new")
  if [ -n "$now" ] && git merge-base --is-ancestor "$goes_to" "$now" 2>/dev/null && ! git diff --quiet "$goes_to" "$now" -- ../migrations; then
    stop "Version $now runs here. It is newer than ${goes_to:0:12} and has changed the database, so this would lead back. Nothing that runs was changed. \"git merge --ff-only $(git rev-parse --short=12 "$(files_of "$now")")\" brings the files of the version that runs."
  fi
  local is
  is=$(database)
  [ -n "$is" ] || stop "The database did not answer, so there can be no backup, and nothing was changed. ./healthy.sh says more."
  # When the app does not run, only the database says that it belongs to a newer version.
  if [ -z "$now" ] && ! knows "$is" "$goes_to" && knows "$is" "$(version_of origin/main)"; then
    stop "The app does not run, and the database is newer than ${goes_to:0:12}, so that version would not start. Nothing that runs was changed. \"git merge --ff-only origin/main\" brings the newest files. Then run ./update.sh again."
  fi

  # The version from before is the last one that worked. The note keeps it, also when it is not known.
  local from=$note_from from_image=$note_image
  if [ -e "$note" ]; then
    echo "The last update did not come to its end. This one goes on with it."
  else
    from=$works from_image=no
    if [ "$ready_made" = no ] || [ -z "$from" ]; then
      :
    elif loaded; then
      from_image=yes
    else # built here, so the files of that version itself belong to it, and not those that name its image
      from=$(git rev-parse -q --verify "$now^{commit}")
    fi
  fi
  # What is new goes from version to version, not to the commit that names the image of one.
  local since=${from:-$old} to n number what="The files here are"
  [ "$from_image" != yes ] || since=$(version_of "$from")
  to=$(version_of "$new") number=$(number_of "$new")
  [ -z "$number" ] || what="The newest is"
  what+=" ${number:-${to:0:12}} from $(git log -1 --format=%cs "$to")."
  if [ -n "$from" ]; then
    n=$(number_of "$from")
    echo "The version from before is ${n:-${since:0:12}} from $(git log -1 --format=%cs "$since"). $what"
  else
    n=$(number_of "$old")
    echo "The app does not name a version that works, so only you know which one worked last. The files here are ${n:-${old:0:12}} from $(git log -1 --format=%cs "$old"). $what"
  fi
  n=$(git rev-list --count "$since..$to")
  if [ "$n" -gt 0 ]; then
    echo "What is new ($n):"
    git log --format='  - %s' -n 40 "$since..$to" | LC_ALL=C tr -d '\000-\010\013-\037\177'
    [ "$n" -le 40 ] || echo "  and $((n - 40)) more, see \"git log ${since:0:12}..${to:0:12}\""
    local at
    at=$(git config --get remote.origin.url | sed -nE 's#^(https://|git@|ssh://git@)github\.com[:/]([^/]+/[^/]+)$#\2#p')
    [ -z "$number" ] || [ -z "$at" ] || echo "Is there something that you have to do for it? Each release says so first: https://github.com/${at%.git}/releases"
  fi
  if ! git diff --quiet "$since" "$to" -- ../migrations; then
    echo "It changes the database. So you can go back only together with the backup, and lose what happened after it."
  fi
  local space
  local need=3
  [ "$ready_made" = no ] || need=1
  for space in "$(df -Pk . | free)" "$(within 20 docker compose exec -T db df -Pk /var/lib/postgresql </dev/null 2>/dev/null | free)"; do
    [ -z "$space" ] || [ "$space" -ge "$need" ] ||
      stop "Only $space GB of disk space are free, and an update needs $need. Nothing was changed. The guide says how to make space: ../docs/problems.md"
  done
  echo "Besfort is away for some seconds at the end. Nobody has to sign in again."
  local answer=
  read -rp "Make a backup and update now? (yes/no) " answer
  case $answer in
    y | Y | yes | Yes | YES) ;;
    *) stop "Nothing that runs was changed." ;;
  esac

  # A backup fits the version from before only while the database is still as that version made it.
  local backup fits=$note_backup
  is=$(database)
  [ -n "$is" ] || stop "The database did not answer any more, so there is no backup, and nothing was changed. ./healthy.sh says more."
  make_backup
  if [ -n "$from" ] && knows "$is" "$from"; then
    fits=$backup
  fi
  local again="Correct it and run ./update.sh again."
  write_note "$from" "$new" "$fits" "$from_image" || stop "Nothing was changed, because this folder can't be written to. The line above says why."
  git merge -q --ff-only "$new" || stop "The new files could not be put here, so what ran before still runs. The line above says why. $again"
  ./setup.sh "$@" | sed '/^Everything is ready/d' || stop "What ran before still runs. $again"
  if [ "$ready_made" = yes ]; then echo "Loading the new version."; else echo "Building the new version. This takes a few minutes."; fi
  docker compose up -d --build || stop "The new version did not start. ./healthy.sh says what runs now. $again
$(back "$from" "$fits" "$backup" "$is")"
  docker compose restart web || stop "The new version runs, but the web server did not start again. $again"

  local i
  for i in $(seq 45); do
    ! ready || break
    [ "$i" -lt 45 ] || stop "The new version was started, but it is not ready yet. ./healthy.sh says more. If it does not come, run ./update.sh again.
$(back "$from" "$fits" "$backup" "$is")"
    sleep 2
  done
  now=$(runs)
  [ -n "$now" ] && [[ $(version_of "$new") == "$now"* ]] || stop "Besfort answers, but not with the new version. ./healthy.sh says more. $again"
  rm -f "$note"
  echo
  echo "The update to ${number:-$now} is done."
  back "$from" "$fits" "$backup" "$is"
  echo
  ./healthy.sh || echo "The update itself worked. What stands behind \"look at\" needs you."
}

# How to go back to the version $1. The backup $2 fits it, $3 is the one made just now, and $4 is the number
# of the last change that the database had then.
back() {
  if [ -z "$1" ]; then
    echo "Only you know which version worked before, so only you know where to go back to. The backup from before this update is $3."
    return
  fi
  local is file go="git checkout ${1:0:12}" readable='' number
  number=$(number_of "$1")
  number="To go back${number:+ to $number}"
  # When the version from before was built here, the image must not start in its place.
  [ "$ready_made" = no ] || [ "$from_image" = yes ] || go="sed -i 's/:compose.image.yaml//' .env && $go"
  is=$(database)
  # Docker reads these as another account, and Git gives them the rights that this account likes.
  for file in Caddyfile Caddyfile.behind Caddyfile.inside database.sh; do
    ! git cat-file -e "$1:./$file" 2>/dev/null || readable+=" $file"
  done
  go+="${readable:+ && chmod a+r$readable}"
  local start="docker compose up -d --build && docker compose restart web"
  # Changes only get more. So one that was too many before the update is too many now, also for a database
  # that is silent. Otherwise a silent one cannot have more than the newest version has.
  [ -n "$is" ] || knows "$4" "$1" || is=$4
  if knows "${is:-$(last_change HEAD)}" "$1"; then
    echo "$number: \"$go && $start\". The database fits both versions, so nothing is lost."
  elif [ -z "$is" ]; then
    echo "The database does not answer right now, so nobody can say whether it was changed. ./healthy.sh says more. When it answers, this shows its last change:"
    echo "  docker compose exec -T db psql -U postgres -d besfort -Atc \"SELECT max(version_id) FROM goose_db_version\""
    echo "Up to $(last_change "$1"), go back with: \"$go && $start\". Nothing is lost then."
    echo "Above that, \"$go\" and restore ${2:-a backup from before the change} as in the guide of that version, ../docs/setup.md, \"Restore\". What happened after that backup is lost then."
  elif [ -n "$2" ]; then
    echo "$number: \"$go\", then restore $2 as in the guide of that version, ../docs/setup.md, \"Restore\". What happened after that backup is lost then."
    [ -e "$2" ] || echo "$2 is not in this folder any more, so you need your own copy of it."
    [ "$2" = "$3" ] || echo "The backup from today, $3, has the database as it was just before this update. It is too new for ${1:0:12}."
  else
    echo "To go back to ${1:0:12} you need a backup from before the database was changed. The one from today, $3, is too new for that version."
  fi
}

main "$@"
exit
