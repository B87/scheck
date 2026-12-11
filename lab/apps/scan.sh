#!/usr/bin/env bash
# Run scheck against one pilot app bound to this machine's private address.
#   lab/apps/scan.sh ledgerly 192.168.1.20 [out-dir]
# Writes report.json and the run directory under out-dir (default: a new
# temporary directory), never into the repository.
set -euo pipefail
app=${1:?app: ledgerly or tallybook}
ip=${2:?the private address the app listens on}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
[[ -f "$here/$app/engagement.template.yaml" ]] || { echo "no app $app" >&2; exit 3; }
[[ $ip =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.]+$ ]] || { echo "$ip is not an RFC 1918 address" >&2; exit 3; }
out=${3:-$(mktemp -d)}
mkdir -p "$out"
sed "s/LAB_IP/$ip/g" "$here/$app/engagement.template.yaml" > "$out/engagement.yaml"
scheck=${SCHECK:-$repo/bin/scheck}
"$scheck" run "$out/engagement.yaml" --stop-after intake >/dev/null
set +e
"$scheck" run "$out/engagement.yaml" --format json --state-dir "$out/state" > "$out/report.json"
code=$?
set -e
echo "exit $code; report: $out/report.json"
