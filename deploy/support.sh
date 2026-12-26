#!/usr/bin/env bash
# Writes one text file about this Besfort server that you can send to somebody who helps you. It sends nothing itself and
# changes nothing. What it writes comes from lists of what may be in it: texts of Besfort's own files, numbers, days and a
# few known words. Whatever is on no list is left out and counted, so a new secret or name can't slip through.
# shellcheck disable=SC2016,SC2329 # the signs in health are searched for, and section calls the functions
set -uo pipefail
cd "$(dirname "$0")" || exit 2
[ $# -eq 0 ] || { echo "Usage: ./support.sh" >&2; exit 2; }
export LC_ALL=C
umask 077

# No text goes through <<< or <<, because Bash can need a file for that, and the disk may be full.
quiet() { local limit=$1; shift; timeout -k 5 "$limit" "$@" </dev/null 2>/dev/null; }
no() { echo "could not be read: $1"; }
# The part of a text that fits the pattern in brackets, or a reason. Nothing else of the text gets out.
only() { if [[ $2 =~ $1 ]]; then echo "${BASH_REMATCH[1]}"; else no "${3:-no usual answer}"; fi; }
number='^([0-9]{1,15})$' versions='^v?([0-9]{1,5}(\.[0-9]{1,5}){1,2})'
parts=(web app migrate roles db backup)

# The settings by name. Any other line of .env is only counted: half a secret can stand where a name should be.
names=(BESFORT_ADDRESS BESFORT_ENTRA_CLIENT_ID BESFORT_ENTRA_CLIENT_SECRET BESFORT_ENTRA_SECRET_ENDS BESFORT_ALLOWED_TENANT_IDS
  BESFORT_GOOGLE_CLIENT_ID BESFORT_GOOGLE_CLIENT_SECRET BESFORT_GOOGLE_DOMAINS BESFORT_DB_ADMIN_PASSWORD BESFORT_DB_PASSWORD
  BESFORT_DB_APP_PASSWORD BESFORT_DB_CONNECTIONS BESFORT_SHOW_VERSION BESFORT_CERTIFICATE BESFORT_CERTIFICATE_FROM BESFORT_WEB_USER
  BESFORT_BACKUP_USER BESFORT_PORT COMPOSE_FILE COMPOSE_PROFILES COMPOSE_PROJECT_NAME HTTP_PROXY HTTPS_PROXY NO_PROXY)
env_lines=() env_why=
if [ ! -e .env ]; then env_why="there is no .env"
elif [ ! -f .env ] || [ ! -r .env ]; then env_why="this account can't read .env"
else mapfile -t env_lines < <(tr -d '\0\r' <.env); fi
setting() { # the last one counts, as with Compose
  local line value=
  for line in "${env_lines[@]}"; do
    [[ $line =~ ^[[:space:]]*(export[[:space:]]+)?"$1"[[:space:]]*[=:][[:space:]]*(.*)$ ]] || continue
    value=${BASH_REMATCH[2]}
    if [[ $value =~ ^\'([^\']*)\' || $value =~ ^\"([^\"]*)\" ]]; then value=${BASH_REMATCH[1]}
    else value=${value%% #*}; value=${value%"${value##*[![:space:]]}"}; fi
  done
  printf %s "$value"
}
files=$(setting COMPOSE_FILE)
uses() { [[ :$files: == *":$1:"* ]] && echo yes || echo no; }

settings() {
  local name value line odd=0
  [ -z "$env_why" ] || { no "$env_why"; return; }
  for line in "${env_lines[@]}"; do
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ $line =~ ^[[:space:]]*(export[[:space:]]+)?([A-Z_]+)[[:space:]]*[=:] ]]; then
      [[ " ${names[*]} " != *" ${BASH_REMATCH[2]} "* ]] || continue
    fi
    odd=$((odd + 1))
  done
  for name in "${names[@]}"; do
    value=$(setting "$name")
    case $name in
      BESFORT_DB_CONNECTIONS | BESFORT_PORT) [[ $value =~ ^[0-9]{1,5}$ ]] || value=${value:+set, but no number} ;;
      BESFORT_ENTRA_SECRET_ENDS) [[ $value =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || value=${value:+set, but no day} ;;
      BESFORT_SHOW_VERSION | COMPOSE_PROFILES) [[ $value =~ ^(yes|backup)$ ]] || value=${value:+set} ;;
      *) value=${value:+set} ;;
    esac
    echo "$name: ${value:-not set}"
  done
  [ "$odd" = 0 ] || echo "Other lines left out: $odd"
}

setup() {
  local file own=0 list=()
  [ -z "$env_why" ] || { no "$env_why"; return; }
  IFS=: read -ra list < <(printf '%s\n' "${files:-compose.yaml}")
  for file in "${list[@]}"; do
    case $file in
      compose.yaml | compose.behind.yaml | compose.image.yaml | compose.inside.yaml | compose.override.yaml) echo "Compose file: $file" ;;
      *) own=$((own + 1)) ;;
    esac
  done
  [ "$own" = 0 ] || echo "Compose files of your own: $own"
  [ -n "$files" ] || [ ! -e compose.override.yaml ] || echo "Compose file: compose.override.yaml"
  echo "Behind another web server: $(uses compose.behind.yaml)"
  echo "Only for the own network: $(uses compose.inside.yaml)"
  echo "App: $([ "$(uses compose.image.yaml)" = yes ] && echo "ready-made image" || echo "built on this server")"
}

# The containers of Besfort, asked once, also when Compose stops at the settings. ids_why says why nobody knows them.
declare -A ids=()
containers() {
  local project=${COMPOSE_PROJECT_NAME:-$(setting COMPOSE_PROJECT_NAME)} list line
  list=$(quiet 20 docker ps -a --no-trunc --filter "label=com.docker.compose.project=${project:-besfort-server}" \
    --filter label=com.docker.compose.oneoff=False --format '{{.Label "com.docker.compose.service"}} {{.ID}}') || { ids_why="Docker did not answer"; return; }
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [[ $line =~ ^([^\ ]+)\ ([0-9a-f]{12,64})$ ]] || { ids_why="Docker gave no usual answer"; return; }
    ids[${BASH_REMATCH[1]}]=${ids[${BASH_REMATCH[1]}]:-${BASH_REMATCH[2]}}
  done < <(printf '%s\n' "$list")
}
# Why nobody can ask in a part: prints nothing when it runs.
off() { # part, and what to call it
  [ -z "$ids_why" ] || { echo "$ids_why"; return; }
  [ -n "${ids[$1]:-}" ] || { echo "$2 is not there"; return; }
  case $(quiet 20 docker inspect -f '{{.State.Running}}' "${ids[$1]}") in
    true) ;;
    false) echo "$2 does not run" ;;
    *) echo "Docker did not answer" ;;
  esac
}

system() {
  local os about
  os=$(quiet 5 sed -n 's/^ID="\{0,1\}\([a-z-]*\)"\{0,1\}$/\1/p' /etc/os-release)
  [[ $os =~ ^(ubuntu|debian|raspbian|rhel|centos|rocky|almalinux|fedora|amzn|ol|sles|opensuse-leap|arch|alpine)$ ]] || os="another Linux"
  about=$(quiet 5 sed -n 's/^VERSION_ID="\{0,1\}\([0-9.]*\)"\{0,1\}$/\1/p' /etc/os-release)
  echo "Linux: $os, version $(only '^([0-9]+(\.[0-9]+)*)$' "$about"), kernel $(only "$versions" "$(quiet 5 uname -r)")"
  echo "Processors: $(only "$number" "$(quiet 5 nproc)"), $(only '^(x86_64|aarch64|armv[67]l|riscv64|ppc64le|s390x)$' "$(quiet 5 uname -m)" "another kind")"
  for about in MemTotal MemAvailable SwapTotal; do
    echo "$about: $(only "$number" "$(quiet 5 awk -v n="$about:" '$1 == n {print int($2 / 1024)}' /proc/meminfo)") MB"
  done
  echo "Free disk space in this folder: $(space "$(quiet 20 df -Pk .)")"
  echo "Free disk space for the database: $(if [ -z "$db_why" ]; then space "$(quiet 20 docker exec "${ids[db]}" df -Pk /var/lib/postgresql)"; else no "$db_why"; fi)"
  echo "Docker: $(if [ -n "$docker_why" ]; then no "$docker_why"; else only '==v?([0-9]{1,5}(\.[0-9]{1,5}){1,2})' "$docker"; fi)"
  echo "Docker Compose: $(only "$versions" "$(quiet 20 docker compose version --short)")"
  echo "The clock is set by itself: $(only '^(yes|no)$' "$(quiet 10 timedatectl show -p NTPSynchronized --value)")"
}
space() { only '^([0-9]+ MB, [0-9]+% used)$' "$(printf '%s\n' "$1" | awk 'NR == 2 && $4 ~ /^[0-9]+$/ {print int($4 / 1024) " MB, " $5 " used"}')"; }

state() {
  local part said
  for part in "${parts[@]}"; do
    [ -z "$ids_why" ] || { echo "$part: $(no "$ids_why")"; continue; }
    [ -n "${ids[$part]:-}" ] || { echo "$part: not there"; continue; }
    said=$(quiet 20 docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}} {{.State.StartedAt}} {{.RestartCount}} {{.State.ExitCode}} {{.State.OOMKilled}}' "${ids[$part]}") || { echo "$part: $(no "Docker did not answer")"; continue; }
    if [[ $said =~ ^(created|running|paused|restarting|removing|exited|dead)\ (healthy|unhealthy|starting|-)\ ([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}:[0-9]{2})[^\ ]*\ ([0-9]{1,9})\ ([0-9]{1,3})\ (true|false)$ ]]; then
      local m=("${BASH_REMATCH[@]}") more=
      [ "${m[2]}" = - ] || more=" (${m[2]})"
      [ "${m[1]}" = running ] || more+=", ended with ${m[6]}"
      [ "${m[7]}" = false ] || more+=", because the memory was full"
      [ "${m[1]}" != created ] || { echo "$part: never started"; continue; }
      echo "$part: ${m[1]}$more, last start ${m[3]} ${m[4]} UTC, restarts by Docker: ${m[5]}"
    else
      echo "$part: $(no "Docker gave no usual answer")"
    fi
  done
}

# What healthy.sh says, put together from its own sentences. What it filled in stays only when it is a number, a day or one
# of a few words: there can stand an address, an account, a folder or the text of an error.
health() {
  local gap=$'\x1f' line rest text depth sentences=() patterns=() left=0 i n m said ended=no
  while IFS= read -r line; do
    [[ $line =~ (^|[[:space:]])(good|wrong|stop)\ \"(.*)$ ]] || continue
    rest=${BASH_REMATCH[3]} text=
    while [ -n "$rest" ] && [ "${rest:0:1}" != '"' ]; do
      case $rest in
        \\*) text+=${rest:1:1} rest=${rest:2} ;;
        '$('*)
          rest=${rest:2} depth=1
          while [ "$depth" -gt 0 ] && [ -n "$rest" ]; do
            case $rest in \(*) depth=$((depth + 1)) ;; \)*) depth=$((depth - 1)) ;; esac
            rest=${rest:1}
          done
          text+=$gap ;;
        '${'*) rest=${rest#*\}} text+=$gap ;;
        '$'*) rest=${rest:1}; rest=${rest#"${rest%%[!A-Za-z0-9_]*}"} text+=$gap ;;
        *) text+=${rest%%[\"\\\$]*} rest=${rest#"${rest%%[\"\\\$]*}"} ;;
      esac
    done
    sentences+=("$text")
  done <healthy.sh
  mapfile -t patterns < <(printf '%s\n' "${sentences[@]}" | sed -e 's/[][\.*^$+?(){}|]/\\&/g' -e "s/$gap/(.*)/g")
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [[ $line =~ ^end\ (0|1)$ ]] && ended=yes
    [[ $line =~ ^end\ [0-9]+$ ]] && continue
    said=
    [[ $line =~ ^(\ \ ok\ \ \ \ \ \ \ |\ \ look\ at\ \ )(.*)$ ]] && said=${BASH_REMATCH[1]} line=${BASH_REMATCH[2]}
    for i in "${!patterns[@]}"; do
      [[ $line =~ ^${patterns[i]}$ ]] || continue
      m=("${BASH_REMATCH[@]}") rest=${sentences[i]} n=0
      while [[ $rest == *"$gap"* ]]; do
        n=$((n + 1)) said+=${rest%%"$gap"*} rest=${rest#*"$gap"}
        if [[ ${m[n]} =~ ^([0-9]{1,6}|[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]+\ (bytes|kB|MB|GB)|v[0-9]+\.[0-9]+\.[0-9]+|Microsoft|Google|ahead|behind|[0-9]{1,3}%|web|app|db|backup|app\ roles\ migrate|starting|database\ not\ reachable|in\ this\ folder|for\ the\ database|(running|exited|created|restarting|paused|dead)(\ (healthy|unhealthy|starting))?|)$ ]]; then
          said+=${m[n]}
        elif [[ ${m[n]} =~ ^curl:\ \(([0-9]{1,2})\) ]]; then
          said+="[curl error ${BASH_REMATCH[1]}]"
        else
          said+="[...]"
        fi
      done
      echo "$said$rest"
      continue 2
    done
    left=$((left + 1))
  done < <(timeout -k 5 420 ./healthy.sh </dev/null 2>&1; code=$?; echo; echo "end $code")
  [ "$ended" = yes ] || echo "It did not come to its end."
  echo "Other lines left out: $left"
}

# The log of a part: only lines whose message is a fixed text. Each message is one line in the file, so nobody who opens the
# address can push another one out. What an error says more comes only from a field that Besfort or Caddy fills itself, and
# only for messages whose error can't hold a text of a visitor, of the sign-in service or of a relay.
log() {
  local part=$1 kind count at level message word waits status err more key left=0 normal=0 ended=no rank
  local -A times=() last=() details=()
  [ -z "$ids_why" ] || { no "$ids_why"; return; }
  [ -n "${ids[$part]:-}" ] || { echo "not there"; return; }
  while IFS=$'\x1f' read -r kind count at level message word waits status err; do
    [ "$kind" != end ] || { normal=$((normal + count)) left=$((left + at)); [ "$level" != 0 ] || ended=yes; continue; }
    key='' more=''
    case $part in
      app | migrate)
        if [ -n "$message" ] && [ -n "${messages[$message]:-}" ]; then
          key="$level $message"
          app_details
        fi ;;
      web)
        if [[ $word == http.log.error* ]]; then
          key="$level a request ended with ${status:-an error}"
          [[ $message != "dial tcp"* ]] || phrases "$message"
        else
          for word in "${caddy[@]}"; do [ "$message" != "$word" ] || key="$level $word"; done
          case $message in
            "could not get certificate from issuer" | "will retry" | "final attempt; giving up" | "job failed" | "renewing managed certificates")
              # Behind the first type can stand what another server answered.
              if [[ $err =~ HTTP\ [0-9]{3}\ urn:ietf:params:acme:error:([A-Za-z]+) ]]; then
                [[ ! ${BASH_REMATCH[1]} =~ ^(connection|dns|unauthorized|rateLimited|caa|tls)$ ]] || more=", acme:error:${BASH_REMATCH[1]}"
              elif [[ $err != *urn:* ]]; then phrases "$err"; fi ;;
          esac
        fi ;;
      *) # A text of PostgreSQL can quote data, so only how bad it was.
        if [[ $err =~ ^([0-9-]+\ [0-9:.]+\ [A-Z]+\ \[[0-9]+\]\ |psql:.*)?(ERROR|FATAL|PANIC):\  ]]; then key="${BASH_REMATCH[2]} of the database"
        elif [[ $err =~ ^[0-9-]+\ [0-9:.]+\ [A-Z]+\ \[[0-9]+\]\ LOG:\  ]]; then normal=$((normal + count)); continue
        elif [[ $part = backup && $err == *" There is no new backup"* ]]; then key="There is no new backup"; fi ;;
    esac
    [ -n "$key" ] || { left=$((left + count)); continue; }
    times[$key]=$((${times[$key]:-0} + count))
    [[ ! $at > ${last[$key]:-} ]] || last[$key]=$at
    [ -z "$more" ] || details[$key$'\t'${more#, }]=$((${details[$key$'\t'${more#, }]:-0} + count))
  done < <({ timeout -k 5 60 docker logs -t --tail 200000 "${ids[$part]}" </dev/null 2>&1; echo "end $?"; } | fields)
  for rank in '[!W]*' 'WARN *'; do # errors first
    for key in "${!times[@]}"; do
      # shellcheck disable=SC2053 # a pattern
      [[ $key == $rank ]] || continue
      more=$(for word in "${!details[@]}"; do [[ $word != "$key"$'\t'* ]] || echo "${details[$word]} ${word#*$'\t'}"; done | sort -rn | awk 'NR < 4 {sub(/^[0-9]+ /, ""); printf "%s%s", (NR > 1 ? "; " : ""), $0} NR == 4 {printf "; and others"}')
      echo "${last[$key]} UTC, ${times[$key]}x: $key${more:+ ($more)}"
    done | sort -r
  done
  [ "$ended" = yes ] || no "Docker gave no log, or not all of it"
  echo "Lines without a problem: $normal. Other lines left out: $left."
}
# Takes the lines apart, and counts the normal ones and equal ones, because there are many. Without what is escaped in JSON,
# a quotation mark is always the begin or the end of a text, so no text can look like a field.
fields() {
  awk -v s=$'\x1f' '
    function field(name, a) {
      if (!match($0, ",\"" name "\":\"[^\"]*\"")) return ""
      a = substr($0, RSTART, RLENGTH); sub(/^,"[^"]*":"/, "", a); sub(/"$/, "", a); return a
    }
    /^end [0-9]+$/ {code = $2; next}
    !/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9][0-9.]*Z / {left++; next}
    /^[^ ]+ \{("time":"[^"]*",)?"level":"(INFO|info)"/ {normal++; next}
    {
      at = substr($0, 1, 10) " " substr($0, 12, 8); sub(/^[^ ]+ /, ""); level = ""
      if (/^\{"time":"[^"]*","level":"(WARN|ERROR)","msg":"/ || /^\{"level":"(warn|error)","ts":/) {
        gsub(/\\\\/, ""); gsub(/\\"/, "")
        level = /"level":"(WARN|warn)"/ ? "WARN" : "ERROR"
        status = match($0, /"status":50[0-4][,}]/) ? substr($0, RSTART + 9, 3) : ""
        rest = level s field("msg") s field("logger") s field("waiting_for") s status s field(/^\{"time"/ ? "err" : "error")
      } else if (/^\{/) {left++; next}
      else rest = s s s s s $0
      times[rest]++; last[rest] = at
    }
    END {
      for (rest in times) print "line" s times[rest] s last[rest] s rest
      print "end" s normal + 0 s left + 0 s code
    }'
}
phrases() { local word; for word in "${known[@]}"; do [[ $1 != *"$word"* ]] || more+=", $word"; done; }
app_details() { # fills more from err
  local word own=no asks=no
  case $message in
    "not ready yet")
      [[ ! $waits =~ ^(database\ and\ migrations|microsoft\ sign-in|google\ sign-in)$ ]] || more=", $waits"
      # Of the sign-in service only that nobody got through to it. What it answers can be any text.
      if [ "$more" = ", database and migrations" ] || [[ $err =~ ^auth:\ (entra|google)\ discovery:\ Get\ https://[a-z./0-9-]+:\ dial\ tcp ]]; then own=yes; fi ;;
    stopped | "database not ready" | "clean-up of sessions failed" | "audit clean-up did not run" | "audit clean-up failed" | "cannot look for a newer copy of the app" | \
      "the end of this copy of the app could not be written down" | "the number of refused calls was not recorded"*) own=yes ;;
    "session lookup failed" | "save login state failed" | "read login state failed" | "save user failed" | "create session failed" | "access token check failed" | \
      "looking for a connection failed" | "looking for a relay failed" | "looking for a pause failed" | "a call was not recorded, so its answer is held back" | \
      "reading the audit trail failed" | "the relay page failed") asks=yes ;;
    "sign-in failed") # Microsoft's own number, and only those that say what is wrong with the setup
      [[ ! $err =~ ^auth:\ code\ exchange:\ oauth2:\ [a-z_]+\ (AADSTS(7000222|7000215|7000218|700016)): ]] || more=", ${BASH_REMATCH[1]}" ;;
  esac
  # The code stands at the very end, behind all that the database quotes.
  if [ "$own$asks" != nono ] && [[ $err == *[RLC]": "* && ${err: -16} =~ ^\(SQLSTATE\ ([0-9FHPX][0-9A-Z][0-9P][0-9A-Z]{2})\)$ ]]; then more+=", SQLSTATE ${BASH_REMATCH[1]}"
  elif [ "$own" = yes ]; then phrases "$err"; fi
  # The names of the settings, when the app stops because one is wrong.
  [ "$message" != stopped ] || for word in "${names[@]}"; do [[ ! $err =~ (^|[^A-Z_])$word([^A-Z_]|$) ]] || more+=", $word"; done
}
# The fixed texts of the app, as they stand in its source beside this folder. A text that is put together never fits.
declare -A messages=()
while IFS= read -r line; do messages[$line]=yes; done < <(quiet 20 grep -rhoE --include='*.go' --exclude='*_test.go' \
  '(\blog\.(Log|Warn|Error)[A-Za-z]*|logRefusal)\(([^",]+, )*"[^"\\]+"' ../cmd ../internal | sed -E 's/^[^"]*"([^"]+)"$/\1/')
caddy=("admin endpoint disabled" "HTTP/2 skipped because it requires TLS" "HTTP/3 skipped because it requires TLS" "could not get certificate from issuer" "will retry" "final attempt; giving up" "job failed" "stapling OCSP" "updating ARI"
  "renewing managed certificates" "tls-alpn challenge" "certificate is in emergency renewal window; expiration imminent")
# What an error can say without a name. Only these words themselves get into the file.
known=("connection refused" "no such host" "i/o timeout" "context deadline exceeded" "no route to host" "network is unreachable" "connection reset by peer"
  "no space left on device" "password authentication failed" "certificate has expired" "certificate signed by unknown authority"
  "a newer version of Besfort has already changed this database")

ask() { # only these fixed questions, for numbers. healthy.sh asks the same way.
  [ -z "$db_why" ] || { no "$db_why"; return; }
  only "$1" "$(quiet 20 docker exec -e PGOPTIONS="-c statement_timeout=15000 -c default_transaction_read_only=on" "${ids[db]}" psql -U postgres -qAtX besfort -c "$2")" "the database gave no answer"
}

backup() {
  local newest about
  [ ! -d backups ] || [ -r backups ] || { no "this account can't look into the folder backups"; return; }
  about=$(quiet 20 find . backups/ -maxdepth 1 -name 'besfort-*.dump' -printf '%T@ %s\n' | sort -n)
  [ -n "$about" ] || { echo "There is none in this folder."; return; }
  newest=${about##*$'\n'}
  echo "The newest is of $(only '^([0-9]{4}-[0-9]{2}-[0-9]{2})$' "$(date -u -d "@${newest%% *}" +%F)") and has $(only "$number" "$((${newest##* } / 1024))") kB. Backups here: $(printf '%s\n' "$about" | wc -l)"
}

version() {
  local changed why
  echo "Commit of the files: $(only '^([0-9a-f]{40})$' "$(quiet 20 git rev-parse HEAD)" "Git gave no answer")"
  echo "Release of the files: $(only '^(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9]+-g[0-9a-f]+)?)$' "$(quiet 20 git describe --tags --match 'v[0-9]*')" "Git knows no release")"
  # Without this option, Git would write down here what it saw.
  if changed=$(quiet 20 git --no-optional-locks status --porcelain -uno); then echo "Changed files of Besfort: $(printf %s "${changed:+$changed$'\n'}" | wc -l)"; fi
  why=$(off app "the app")
  echo "Commit of the app that runs: $(if [ -n "$why" ]; then no "$why"; else only '^([0-9a-f]{12,40}|dev)$' "$(quiet 20 docker exec "${ids[app]}" /besfort-server version)" "the app did not answer"; fi)"
}

echo "This looks at everything once and can take some minutes."
docker_why=
docker=$(timeout -k 5 20 docker version --format '=={{.Server.Version}}' </dev/null 2>&1) # a warning can stand beside it
case $?,$docker in
  0,*) ;;
  127,* | 126,*) docker_why="there is no program docker here" ;;
  124,* | 137,*) docker_why="Docker did not answer in time" ;;
  *"permission denied"*) docker_why="this account may not use Docker" ;;
  *) docker_why="Docker does not run" ;;
esac
ids_why=$docker_why
[ -n "$ids_why" ] || containers
db_why=$(off db "the database")

section() { printf '\n== %s ==\n' "$1"; "${@:2}"; }
numbers() {
  echo "Version of PostgreSQL: $(ask '^([0-9]+(\.[0-9]+)?)' 'SHOW server_version')"
  echo "Size in MB: $(ask "$number" "SELECT pg_database_size('besfort') / 1048576")"
  echo "Number of its last change by Besfort: $(ask "$number" 'SELECT max(version_id) FROM goose_db_version')"
  echo "Organizations: $(ask "$number" 'SELECT count(*) FROM tenants')"
  echo "People: $(ask "$number" 'SELECT count(*) FROM users WHERE removed_at IS NULL')"
  echo "Relays: $(ask "$number" 'SELECT count(*) FROM relays')"
  echo "Devices: not known here, because Besfort does not keep a list of them in the database"
}
text=$(
  echo "About a Besfort server, written on $(date -u '+%F %H:%M') UTC by ./support.sh"
  echo
  echo "Not in this file: passwords and other secrets, names of people, organizations and devices, mail addresses, IP addresses,"
  echo "host names, the address of the server, IDs, texts from devices and the audit trail. [...] stands for something left out."
  echo "Please read it before you send it to anybody."
  section "Version" version
  section "How it is set up" setup
  section "System" system
  section "Parts" state
  section "What ./healthy.sh says" health
  section "Settings in .env" settings
  section "Backup" backup
  section "Database" numbers
  for part in "${parts[@]}"; do section "Warnings and errors in the log of $part" log "$part"; done
)
# On a full disk, /dev/shm still has space: it is in the memory.
for folder in "$PWD" /dev/shm /tmp; do
  file=$(mktemp "$folder/besfort-help-$(date -u +%F-%H%M)-XXXXXX.txt" 2>/dev/null) || continue
  if printf '%s\n' "$text" 2>/dev/null >"$file"; then
    printf '\nThe file is %s\nRead it before you send it to anybody. It was sent to nobody.\n' "$file"
    [ "$folder" = "$PWD" ] || echo "The folder of this script has no space or belongs to somebody else. Copy the file before a restart deletes it."
    exit 0
  fi
  rm -f "$file"
done
echo "The file could not be written, not in this folder, /dev/shm or /tmp." >&2
exit 1
