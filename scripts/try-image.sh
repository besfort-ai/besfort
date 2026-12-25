#!/usr/bin/env bash
# Sets up a whole server with an image, as a customer does, and asks it whether it is ready. It works in a copy of the
# files and takes everything away again. It needs Docker and port 8080 on this computer.
# Usage: scripts/try-image.sh <image>
set -euo pipefail
cd "$(dirname "$0")/.."
image=$1
fail() { echo "$1" >&2; exit 1; }

want=$(git rev-parse --short=12 HEAD)
says=$(docker run --rm "$image" version)
[ "$says" = "$want" ] || fail "The image says that its version is \"$says\", not $want."

# A name of its own: a server on this computer has the name from compose.yaml, and its database has to stay.
export COMPOSE_PROJECT_NAME="besfort-try-$$"
unset COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROFILES
place=$(mktemp -d)
done_with_it() {
  (cd "$place/deploy" && docker compose logs --tail 30 app migrate; docker compose down --volumes) 2>&1 | tail -n 60
  rm -rf "$place"
}
trap done_with_it EXIT
cp -R deploy migrations "$place"
cd "$place/deploy"
# Made-up values. Nobody signs in here.
printf '%s\n' besfort.example.com 11111111-2222-3333-4444-555555555555 aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee made-up-value-for-this-try no |
  ./setup.sh --behind --address-is-right
cat > try.yaml <<X
services:
  app: &image
    build: !reset null
    image: $image
    pull_policy: never
  migrate: *image
X
sed -i "s/^COMPOSE_FILE='\(.*\)'/COMPOSE_FILE='\1:try.yaml'/" .env
docker compose up --detach
for _ in $(seq 60); do
  says=$(curl -sS --max-time 5 --header 'Host: besfort.example.com' --header 'X-Forwarded-Proto: https' --header 'X-Real-IP: 192.0.2.1' http://127.0.0.1:8080/readyz 2>&1 || true)
  if [ "$says" = ready ]; then
    [ "$(docker compose exec -T app /besfort-server version)" = "$want" ] || fail "Another version runs."
    echo "Version $want is ready, with its database."
    exit
  fi
  sleep 2
done
fail "It is not ready after two minutes: $says"
