#!/bin/sh
set -eu
NEW_USER=""
die() { echo "ERROR: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
    case "$1" in
        --user) NEW_USER="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[ -n "$NEW_USER" ] || die "--user is required"
if [ -z "${REPRO_LOGGING:-}" ]; then
    REPRO_LOGGING=1; export REPRO_LOGGING
    RC_FILE=$(mktemp)
    echo "DEBUG parent: about to re-exec with \$#=$# args=[$*]" >&2
    { "$0" "$@" 2>&1; echo $? > "$RC_FILE"; } | tee -a /dev/null
    echo "DEBUG parent: RC_FILE contents=[$(cat "$RC_FILE")]" >&2
    RC=$(cat "$RC_FILE"); rm -f "$RC_FILE"
    exit "$RC"
fi
echo "child ran fine as user=$NEW_USER"
