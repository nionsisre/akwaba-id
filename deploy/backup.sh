#!/bin/sh
# Daily backup of the Akwaba ID database, while the server runs, keeping 14 copies.
# Run from a systemd timer or cron as the user that owns the state directory:
#   deploy/backup.sh /var/lib/akwaba-id/akwaba-id.sqlite /var/backups/akwaba-id
# Copy the signing key (sealed) and the vault elsewhere once; they do not change daily.
set -eu
db=$1
dir=$2
keep=${3:-14}
umask 077
mkdir -p "$dir"
out="$dir/akwaba-id-$(date -u +%Y%m%dT%H%M%SZ).sqlite"
akwaba-id backup "$db" "$out"
ls -1 "$dir"/akwaba-id-*.sqlite | sort \
  | awk -v k="$keep" '{ a[NR] = $0 } END { for (i = 1; i <= NR - k; i++) print a[i] }' \
  | while read -r old; do rm -- "$old"; done
