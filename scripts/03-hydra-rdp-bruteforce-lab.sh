#!/usr/bin/env bash
# Controlled TechBiz lab reproduction. Fixed authorized target; no general scanning.
set -euo pipefail

if [[ "${1:-}" != "--i-own-this-lab" ]]; then
  echo "Usage: bash scripts/03-hydra-rdp-bruteforce-lab.sh --i-own-this-lab" >&2
  echo "Only run against the isolated Windows 10 VM at 192.168.224.130." >&2
  exit 2
fi

command -v hydra >/dev/null || { echo "Hydra is not installed" >&2; exit 1; }
TARGET="192.168.224.130"
USERNAME="SOC-Lab-Invalid"  # purposely nonexistent lab account
WORDLIST="$(mktemp)"
trap 'rm -f "$WORDLIST"' EXIT
chmod 600 "$WORDLIST"

# Dummy passwords for a nonexistent username. No real credentials.
printf '%s\n' 'LabWrong01!' 'LabWrong02!' 'LabWrong03!' \
  'LabWrong04!' 'LabWrong05!' 'LabWrong06!' > "$WORDLIST"

echo "Authorized test only: $TARGET:3389 / account $USERNAME"
echo "Afterwards, verify Windows Security Event 4625 and Wazuh rule 100104."
hydra -l "$USERNAME" -P "$WORDLIST" -t 1 -V "rdp://$TARGET"
