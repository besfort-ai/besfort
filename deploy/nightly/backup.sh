#!/bin/sh
# Makes the backup of today if there is none yet, and keeps the newest seven. The part "backup" of
# compose.yaml runs it every few minutes. It is in the network of the database, and writes only into the
# folder "backups".
set -u
umask 077
cd /backups || exit 1

say() { echo "$(date -u '+%F %T') $1"; }

# From 1 o'clock UTC on, there has to be one of today. After a missed night, or when this is switched on
# during the day, it comes soon.
today=besfort-nightly-$(date -u +%F).dump
if [ -e "$today" ] || [ "$(date -u +%H)" -lt 1 ]; then
  exit 0
fi

# After a restart of the server, all parts start at the same time, and after a power cut the database first
# repairs itself. So it gets 60 tries, about 5 minutes when it answers and up to 8 when it
# doesn't. The account here has no name, so pg_isready needs one.
tries=60
until pg_isready -q -U postgres || [ $tries -eq 0 ]; do
  tries=$((tries - 1))
  sleep 5
done

# When a backup ends in the middle, half of it must not look like a good one, or take the space of the next.
part=unfinished-nightly.dump
rm -f "$part"

# A database without an organization is not set up yet, or it lost everything. A backup of it would be no
# good, and after seven of them the last good one would be gone.
if ! about=$(psql -U postgres -qAtX -F ' ' -d besfort -c "SELECT (SELECT count(*) FROM tenants), pg_database_size('besfort') / 1048576"); then
  say "There is no new backup. The line above says why."
  exit 1
fi
if [ "${about% *}" = 0 ]; then
  say "There is no new backup: the database has no organization. It gets one when somebody signs in for the first time."
  exit 1
fi

# An update needs 3 GB, and a database without space stops. So a backup leaves that much, also when it gets
# as large as the database. It is packed, so usually it is much smaller.
need=$((3072 + ${about#* }))
free=$(df -Pk . | awk 'NR == 2 {print int($4 / 1024)}')
if [ "${free:-0}" -lt "$need" ]; then
  say "There is no new backup: only ${free:-0} MB of disk space are free, and it needs $need MB."
  exit 1
fi

if ! { pg_dump -U postgres -Fc besfort > "$part" && pg_restore -f /dev/null "$part" &&
  sync && sum=$(sha256sum < "$part") && echo "${sum%% *}  $today" > "$today.sha256" && mv "$part" "$today"; }; then
  rm -f "$part" "$today.sha256"
  say "There is no new backup. The line above says why."
  exit 1
fi
say "The backup $today is ready."

# Only a good new backup removes an old one. So the last good ones stay when something is wrong.
ls | grep -xE 'besfort-nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}\.dump' | sort -r | tail -n +8 | while read -r old; do
  rm -f "$old" "$old.sha256"
done
