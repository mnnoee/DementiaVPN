#!/usr/bin/env bash
# run_dpi_audit.sh - run every available DPI audit layer on one capture.
#
# Usage: run_dpi_audit.sh <capture.pcap> [baseline.pcap ...]
# Layers (skipped gracefully when a tool is missing):
#   1. tshark      - RFC validation, Malformed Packet count
#   2. ndpiReader  - protocol names, Unknown share, Flow Risks (6.x preferred)
#   3. zeek        - behavioural analysis of port hopping
#   4. pcap_stats_audit.py - entropy, KS distance, periodicity
set -uo pipefail
PCAP=${1:?usage: run_dpi_audit.sh <capture.pcap> [baseline.pcap ...]}
shift
BASELINE=("$@")
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-/tmp/dpi_audit_report.txt}
: >"$OUT"

section() { echo "" | tee -a "$OUT"; echo "===== $* =====" | tee -a "$OUT"; }
row() { printf '  %-10s %s\n' "$1" "$2" | tee -a "$OUT"; }

section "1. tshark (RFC validation)"
if command -v tshark >/dev/null; then
  MALFORMED=$(tshark -r "$PCAP" -Y '_ws.malformed' -T fields -e frame.number 2>/dev/null | wc -l)
  row "malformed" "$MALFORMED"
  [ "$MALFORMED" -eq 0 ] && row "verdict" "PASS" || row "verdict" "FAIL"
else
  row "tshark" "SKIP (not installed)"
fi

section "2. nDPI"
NDPI=$(command -v ndpiReader6 || command -v ndpiReader || true)
if [ -n "$NDPI" ]; then
  "$NDPI" -i "$PCAP" -v 2 >/tmp/dpi_ndpi.txt 2>&1 || true
  grep -E "Detected protocols" -A 20 /tmp/dpi_ndpi.txt | sed -n '/Detected protocols/,/Protocol statistics/p' | tee -a "$OUT"
  if grep -qi "WireGuard" /tmp/dpi_ndpi.txt; then row "wireguard" "FAIL (detected)"; else row "wireguard" "PASS (absent)"; fi
  UNKNOWN=$(grep -c "proto: 0/Unknown" /tmp/dpi_ndpi.txt || true)
  FLOWS=$(grep -cE "\[proto: [0-9]+/" /tmp/dpi_ndpi.txt || true)
  row "unknown-flows" "$UNKNOWN / $FLOWS"
  row "flow-risks" "$(grep -c "Risk:" /tmp/dpi_ndpi.txt || true) flows with risks"
else
  row "nDPI" "SKIP (not installed)"
fi

section "3. Zeek (behaviour)"
if command -v zeek >/dev/null || [ -x /opt/zeek/bin/zeek ]; then
  ZEEK=$(command -v zeek || echo /opt/zeek/bin/zeek)
  ZDIR=$(mktemp -d)
  (cd "$ZDIR" && "$ZEEK" -C -r "$PCAP" LogAscii::use_json=T >/dev/null 2>&1) || true
  if [ -f "$ZDIR/conn.log" ]; then
    python3 - "$ZDIR" <<'PY' | tee -a "$OUT"
import json, sys, collections
d = sys.argv[1]
flows = []
for line in open(f"{d}/conn.log"):
    if line.startswith("#") or not line.strip():
        continue
    try:
        flows.append(json.loads(line))
    except json.JSONDecodeError:
        pass
udp = [f for f in flows if f.get("proto") == "udp"]
pairs = collections.Counter((f.get("id.orig_h"), f.get("id.resp_h")) for f in udp)
states = collections.Counter(f.get("conn_state") for f in udp)
dur = [f.get("duration", 0) or 0 for f in udp]
bytes_ = [(f.get("orig_ip_bytes", 0) or 0) + (f.get("resp_ip_bytes", 0) or 0) for f in udp]
print(f"  udp-flows  {len(udp)}")
for (src, dst), n in pairs.most_common(3):
    print(f"  {src} -> {dst}: {n} new 5-tuples")
print(f"  states     {dict(states)}")
if dur:
    print(f"  duration   mean={sum(dur)/len(dur):.2f}s max={max(dur):.2f}s")
if bytes_:
    print(f"  bytes/flow mean={sum(bytes_)/len(bytes_):.0f} max={max(bytes_)}")
bad = states.get("S0", 0) + states.get("SHR", 0)
print(f"  one-way/broken S0+SHR: {bad} ({100*bad/max(len(udp),1):.1f}%)")
weird = f"{d}/weird.log"
if __import__("os").path.exists(weird):
    lines = [l for l in open(weird) if l.strip() and not l.startswith("#")]
    print(f"  weird.log  {len(lines)} entries")
    for l in lines[:5]:
        print("   ", l.strip()[:160])
PY
  else
    row "zeek" "SKIP (no logs produced)"
  fi
  rm -rf "$ZDIR"
else
  row "zeek" "SKIP (not installed)"
fi

section "4. Statistical / entropy audit"
if [ ${#BASELINE[@]} -gt 0 ]; then
  python3 "$HERE/pcap_stats_audit.py" --tunnel "$PCAP" --baseline "${BASELINE[@]}" | tee -a "$OUT"
else
  python3 "$HERE/pcap_stats_audit.py" --tunnel "$PCAP" --baseline "$PCAP" | tee -a "$OUT"
fi

echo ""
echo "report written to $OUT"
