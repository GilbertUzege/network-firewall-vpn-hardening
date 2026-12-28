#!/usr/bin/env bash
# segmentation-test.sh - prove the firewall policy by testing it, not by reading the rules.
#
# Reads tests/expected-matrix.csv and, for every row of the zone you're in, attempts the
# connection and compares the result with the expected ALLOW/BLOCK.
#
# Usage:
#   ./segmentation-test.sh mgmt            # on bastion
#   ./segmentation-test.sh servers         # on srv01
#   ./segmentation-test.sh vpn             # on kali with the tunnel UP
#   WAN_IP=10.0.2.4 ./segmentation-test.sh wan   # on kali with the tunnel DOWN
# (users/guest are tested from Windows with Test-Segmentation.ps1)
#
# Output: a PASS/FAIL table on screen, plus tests/results/<zone>-<timestamp>.md for the repo.
set -uo pipefail

ZONE=${1:-}
DIR=$(cd "$(dirname "$0")" && pwd)
MATRIX=${MATRIX:-$DIR/expected-matrix.csv}
TIMEOUT=${TIMEOUT:-3}
[[ -n $ZONE ]] || { sed -n '2,13p' "$0"; exit 1; }
command -v nc >/dev/null || { echo "Install netcat first: sudo apt install netcat-openbsd" >&2; exit 1; }

mkdir -p "$DIR/results"
OUT="$DIR/results/$ZONE-$(date +%Y%m%d-%H%M%S).md"
pass=0; fail=0; skip=0

{
    echo "# Segmentation test: zone \`$ZONE\`"
    echo
    echo "Host: \`$(hostname)\` / $(ip -4 -br addr 2>/dev/null | awk '$1!="lo"{print $1" "$3}' | paste -sd ';' -) / $(date -Is)"
    echo
    echo "| Target | Host | Port | Expected | Observed | Result |"
    echo "|---|---|---|---|---|---|"
} > "$OUT"

printf '%-28s %-20s %-8s %-8s %-8s %s\n' TARGET HOST PORT EXPECT OBSERVED RESULT
while IFS=, read -r from target host proto port expect _why; do
    [[ $from == "$ZONE" ]] || continue
    host=$(eval echo "$host" 2>/dev/null)   # expands ${WAN_IP} etc.
    if [[ -z $host || $host == *'${'* ]]; then
        printf '%-28s %-20s %-8s %-8s %-8s %s\n' "$target" "(unset)" "$port" "$expect" "-" "SKIP"
        skip=$((skip+1)); continue
    fi
    case $proto in
        tcp)  nc -z -w "$TIMEOUT" "$host" "$port" >/dev/null 2>&1 && observed=ALLOW || observed=BLOCK ;;
        icmp) ping -c 2 -W "$TIMEOUT" "$host" >/dev/null 2>&1 && observed=ALLOW || observed=BLOCK ;;
        *)    observed="?" ;;
    esac
    if [[ $observed == "$expect" ]]; then result=PASS; pass=$((pass+1)); color=32
    else result=FAIL; fail=$((fail+1)); color=31; fi
    printf '%-28s %-20s %-8s %-8s %-8s \033[%sm%s\033[0m\n' "$target" "$host" "$proto/$port" "$expect" "$observed" "$color" "$result"
    echo "| $target | $host | $proto/$port | $expect | $observed | $result |" >> "$OUT"
done < <(tail -n +2 "$MATRIX")

summary="**$pass passed, $fail failed, $skip skipped**"
printf '\n%s passed, %s failed, %s skipped -> %s\n' "$pass" "$fail" "$skip" "$OUT"
printf '\n%s\n' "$summary" >> "$OUT"
[[ $fail -eq 0 ]]
