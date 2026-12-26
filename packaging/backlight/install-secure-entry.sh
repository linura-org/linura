#!/usr/bin/bash
# Offline package transaction only. The package must independently authenticate
# both binaries and the single-line worker SHA-256 before this fixed operation.
# No user input, runtime installer, host activation or login-service override.
set -euo pipefail
[[ "$EUID" = 0 && "$#" = 0 ]] || exit 78
export LC_ALL=C
readonly worker=/usr/lib/linura/linura-backlight-worker
readonly launcher=/usr/lib/linura/linura-backlight-probe
readonly manifest=/usr/lib/linura/linura-backlight-worker.sha256
for directory in / /etc /usr /usr/bin /usr/lib /usr/lib/linura; do
    [[ -d "$directory" && ! -L "$directory" ]] || exit 78
    read -r owner mode < <(/usr/bin/stat -c '%u %a' -- "$directory")
    [[ "$owner" = 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || exit 78
    (((8#$mode & 0022) == 0)) || exit 78
done
# Only a newly staged plain root-owned file may acquire the entry group.
for file in "$launcher" "$worker" "$manifest"; do
    [[ -f "$file" && ! -L "$file" ]] || exit 78
    read -r owner gid links mode size < <(/usr/bin/stat -c '%u %g %h %a %s' -- "$file")
    [[ "$owner" = 0 && "$gid" = 0 && "$links" = 1 ]] || exit 78
    if [[ "$file" = "$manifest" ]]; then
        [[ "$mode" = 644 && "$size" = 65 ]] || exit 78
    else
        [[ "$mode" = 755 ]] && ((size > 0 && size <= 134217728)) || exit 78
        capabilities=$(/usr/bin/getcap -n "$file") || exit 78
        [[ -z "$capabilities" ]] || exit 78
    fi
done
IFS= read -r expected <"$manifest"
[[ "$expected" =~ ^[0-9a-f]{64}$ && ! "$expected" =~ ^0+$ ]] || exit 78
verify_worker() {
    local actual
    actual=$(/usr/bin/sha256sum -- "$worker") || exit 78
    [[ "$actual" = "$expected  $worker" ]] || exit 78
}
verify_worker
/usr/bin/systemd-sysusers - <<<'g linura-backlight-entry - -'
for database in /etc/group /etc/passwd; do
    [[ -f "$database" && ! -L "$database" ]] || exit 78
    read -r owner links mode size < <(/usr/bin/stat -c '%u %h %a %s' -- "$database")
    [[ "$owner" = 0 && "$links" = 1 && "$mode" =~ ^[0-7]{3,4}$ ]] || exit 78
    (((8#$mode & 0022) == 0 && size <= 262144)) || exit 78
done
entry_gid=$(/usr/bin/awk -F: '
    /^#/ || /^$/ { next }
    NF != 4 || $3 !~ /^(0|[1-9][0-9]*)$/ || length($3) > 10 || $3 >= 4294967295 { bad=1; exit 78 }
    { count[$3]++ }
    $1 == "linura-backlight-entry" { selected++; gid=$3; if ($4 != "" || $3 == 0) { bad=1; exit 78 } }
    END { if (bad || selected != 1 || count[gid] != 1) exit 78; print gid }
' /etc/group)
/usr/bin/awk -F: -v entry_gid="$entry_gid" '
    /^#/ || /^$/ { next }
    NF != 7 || $4 !~ /^(0|[1-9][0-9]*)$/ || length($4) > 10 || $4 >= 4294967295 || $4 == entry_gid { exit 78 }
' /etc/passwd
/usr/bin/chgrp -- "+$entry_gid" "$worker"
read -r owner gid links mode < <(/usr/bin/stat -c '%u %g %h %a' -- "$worker")
[[ "$owner" = 0 && "$gid" = "$entry_gid" && "$links" = 1 && "$mode" = 755 ]] || exit 78
verify_worker
/usr/bin/chmod 2755 -- "$worker"
if ! read -r owner gid links mode < <(/usr/bin/stat -c '%u %g %h %a' -- "$worker") ||
    [[ "$owner" != 0 || "$gid" != "$entry_gid" || "$links" != 1 || "$mode" != 2755 ]]; then
    /usr/bin/chmod 0755 -- "$worker"
    exit 78
fi
