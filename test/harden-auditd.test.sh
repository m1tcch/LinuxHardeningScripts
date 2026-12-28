#!/usr/bin/env bash
#
# Self-check for harden-auditd.sh. Runs it against stub auditctl/augenrules
# binaries in a temp tree, so it touches neither the kernel nor /etc.
#
#   ./test/harden-auditd.test.sh      # from the repo root, no root needed
#
# What it pins down (the failure that broke a host at the NEXT boot, not during
# the run): a load that stops partway must exit non-zero, and the ruleset must
# never contain a duplicate rule, because the kernel refuses duplicates and
# aborts everything after one.

set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."

W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/rules.d"

# Point the script at the temp tree and drop the root/container preconditions.
sed -e 's|^if systemd-detect-virt.*|if false; then|' \
    -e 's|^\[\[ \$EUID -eq 0 \]\].*|true|' \
    -e "s|/etc/audit/rules.d|$W/rules.d|g" \
    -e "s|^RULES_FILE=.*|RULES_FILE=$W/rules.d/hardening.rules|" \
    -e "s|^AUDITD_CONF=.*|AUDITD_CONF=$W/auditd.conf|" \
    -e "s|^LOG_FILE=.*|LOG_FILE=$W/log|" \
    -e 's|install -m 640 -o root -g root|install -m 640|' \
    harden-auditd.sh > "$W/h.sh"

cat > "$W/bin/auditctl" <<'EOF'
#!/bin/sh
case "$1" in
  -v) echo "auditctl version 3.1.2 (stub)" ;;
  -s) printf 'enabled 1\nfailure 1\nbacklog_limit 16384\nlost 0\n' ;;
  -l) cat "$STUB_LOADED" 2>/dev/null || echo "No rules" ;;
esac
exit 0
EOF
# Emulates the kernel: "loads" the rule lines of every file in rules.d, and with
# FAKE_LOAD_N stops after N of them, the way it stops at a rule it refuses.
cat > "$W/bin/augenrules" <<'EOF'
#!/bin/sh
cat "$STUB_RULES_D"/*.rules 2>/dev/null | grep -E '^[[:space:]]*-[wa][[:space:]]' \
  | head -"${FAKE_LOAD_N:-100000}" > "$STUB_LOADED"
exit "${FAKE_AUGEN_RC:-0}"
EOF
printf '#!/bin/sh\nexit 0\n' > "$W/bin/systemctl"
printf '#!/bin/sh\nexit 0\n' > "$W/bin/pkill"
chmod +x "$W/bin"/*
export PATH="$W/bin:$PATH" STUB_LOADED="$W/loaded" STUB_RULES_D="$W/rules.d"
touch "$W/auditd.conf"

FAILED=0
check() {  # check <description> <expected rc> <command...>
    local desc="$1" want="$2"; shift 2
    local out; out=$("$@" </dev/null 2>&1); local got=$?
    if [[ "$got" == "$want" ]]; then
        printf 'ok    %s\n' "$desc"
    else
        FAILED=1
        printf 'FAIL  %s (expected exit %s, got %s)\n%s\n' "$desc" "$want" "$got" "$out"
    fi
}

check "dry run writes nothing"            0 bash "$W/h.sh" --dry-run
[[ -e "$W/rules.d/hardening.rules" ]] && { echo "FAIL  --dry-run wrote the rules file"; FAILED=1; }
check "full load succeeds"                0 bash "$W/h.sh"
check "re-run is idempotent"              0 bash "$W/h.sh"
check "partial load fails"                1 env FAKE_LOAD_N=10 bash "$W/h.sh"
check "augenrules failure fails"          1 env FAKE_AUGEN_RC=1 bash "$W/h.sh"
check "quiet-rules variant loads"         0 bash "$W/h.sh" --quiet-rules
check "revert succeeds"                   0 bash "$W/h.sh" --revert

# A duplicate rule is refused by the kernel and aborts the rest of the file.
bash "$W/h.sh" >/dev/null 2>&1
RULES=$(grep -E '^[[:space:]]*-[wa][[:space:]]' "$W/rules.d/hardening.rules")
DUPES=$(sort <<<"$RULES" | uniq -d)
if [[ -n "$DUPES" ]]; then
    FAILED=1
    printf 'FAIL  ruleset contains duplicate rules:\n%s\n' "$DUPES"
else
    printf 'ok    ruleset has no duplicate rules (%s rules)\n' "$(wc -l <<<"$RULES")"
fi

# A second file with its own rules must be reported, not silently merged.
printf -- '-D\n-w /etc/passwd -p wa -k identity\n' > "$W/rules.d/99-other.rules"
# Note the here-string: 'cmd | grep -q' would SIGPIPE cmd, and pipefail then
# turns that into a failure — the same trap this change removed from the scripts.
if grep -q 'other files in .* also define rules' <<<"$(bash "$W/h.sh" 2>&1)"; then
    printf 'ok    warns about a conflicting file in rules.d\n'
else
    FAILED=1; printf 'FAIL  no warning for a conflicting file in rules.d\n'
fi

(( FAILED )) && { echo "FAILED"; exit 1; }
echo "all checks passed"
