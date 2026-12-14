#!/usr/bin/env python3
"""
pcap_stats_audit.py - statistical and entropy audit of a DTL tunnel capture
against baseline captures of real traffic (QUIC, WebRTC, ...).

Only the Python standard library is used. Kolmogorov-Smirnov is implemented
here, so scipy is not required.

Usage:
  python3 pcap_stats_audit.py --tunnel tunnel.pcap --baseline youtube.pcap webrtc.pcap
"""

import argparse
import math
import struct
from collections import Counter

LINK_ETH, LINK_SLL, LINK_RAW = 1, 113, 101


def parse_pcap(path):
    """Return [(ts, src, sport, dst, dport, payload)] for UDP packets."""
    packets = []
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return packets
        magic = struct.unpack("<I", gh[:4])[0]
        if magic == 0xA1B2C3D4:
            endian = "<"
        elif magic == 0xD4C3B2A1:
            endian = ">"
        else:
            raise SystemExit(f"{path}: not a classic pcap (use tcpdump -w)")
        _, _, _, _, _, _, network = struct.unpack(endian + "IHHiIII", gh)
        l2 = {LINK_ETH: 14, LINK_SLL: 16, LINK_RAW: 0}.get(network)
        if l2 is None:
            raise SystemExit(f"{path}: unsupported linktype {network}")
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            ts_sec, ts_usec, incl, _ = struct.unpack(endian + "IIII", ph)
            raw = f.read(incl)
            if len(raw) < l2 + 28:
                continue
            ip = l2
            if raw[ip] >> 4 != 4:
                continue
            ihl = (raw[ip] & 0x0F) * 4
            if raw[ip + 9] != 17:
                continue
            udp = ip + ihl
            if len(raw) < udp + 8:
                continue
            sport, dport, ulen, _ = struct.unpack("!HHHH", raw[udp:udp + 8])
            payload = raw[udp + 8:udp + ulen]
            src = ".".join(str(b) for b in raw[ip + 12:ip + 16])
            dst = ".".join(str(b) for b in raw[ip + 16:ip + 20])
            packets.append((ts_sec + ts_usec / 1e6, src, sport, dst, dport, payload))
    return packets


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def quantile(sorted_values, q):
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int(math.floor(q * len(sorted_values)))))
    return sorted_values[idx]


def summarize(values):
    s = sorted(values)
    return {
        "mean": sum(s) / len(s) if s else 0.0,
        "p50": quantile(s, 0.5),
        "p95": quantile(s, 0.95),
    }


def ks_2samp(a, b):
    """Two-sample Kolmogorov-Smirnov D statistic, pure Python."""
    if not a or not b:
        return 0.0
    a, b = sorted(a), sorted(b)
    i = j = 0
    d = 0.0
    while i < len(a) and j < len(b):
        if a[i] <= b[j]:
            i += 1
        else:
            j += 1
        d = max(d, abs(i / len(a) - j / len(b)))
    return d


def autocorr_lag1(values):
    if len(values) < 3:
        return 0.0
    mean = sum(values) / len(values)
    num = sum((values[i] - mean) * (values[i - 1] - mean) for i in range(1, len(values)))
    den = sum((v - mean) ** 2 for v in values)
    return num / den if den else 0.0


def flow_stats(packets):
    """Per-5-tuple first packet size and duration."""
    flows = {}
    for ts, src, sport, dst, dport, payload in packets:
        key = (src, sport, dst, dport)
        entry = flows.setdefault(key, {"first": len(payload), "ts": ts, "pkts": 0, "bytes": 0})
        entry["pkts"] += 1
        entry["bytes"] += len(payload)
        entry["last"] = ts
    out = []
    for key, e in flows.items():
        out.append({"key": key, "first": e["first"], "pkts": e["pkts"],
                    "bytes": e["bytes"], "dur": max(0.0, e.get("last", e["ts"]) - e["ts"])})
    return out


def iat_list(packets):
    by_flow = {}
    iats = []
    for ts, src, sport, dst, dport, _ in packets:
        key = (src, sport, dst, dport)
        if key in by_flow:
            dt = (ts - by_flow[key]) * 1000.0
            if 0 <= dt <= 5000:
                iats.append(dt)
        by_flow[key] = ts
    return iats


def analyze(packets, prefix_len):
    vals = []
    for _, _, _, _, _, payload in packets:
        if prefix_len is not None:
            if len(payload) < prefix_len:
                continue
            payload = payload[:prefix_len]
        vals.append(shannon_entropy(payload))
    return vals


def main():
    ap = argparse.ArgumentParser(description="Entropy/statistics audit of a DTL tunnel capture")
    ap.add_argument("--tunnel", required=True, help="capture of Dementia traffic")
    ap.add_argument("--baseline", nargs="+", required=True, help="real-traffic captures")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    tunnel = parse_pcap(args.tunnel)
    baseline = []
    for path in args.baseline:
        baseline.extend(parse_pcap(path))
    if not tunnel:
        raise SystemExit("no UDP packets in the tunnel capture")

    verdicts = []
    report = {"tunnel": args.tunnel, "baseline": args.baseline,
              "tunnel_packets": len(tunnel), "baseline_packets": len(baseline)}

    ent = {}
    for name, n in (("16", 16), ("32", 32), ("64", 64), ("full", None)):
        t = summarize(analyze(tunnel, n))
        b = summarize(analyze(baseline, n))
        ent[name] = {"tunnel": t, "baseline": b}
    report["entropy"] = ent
    if ent["32"]["tunnel"]["mean"] > 7.5 and ent["32"]["baseline"]["mean"] < 7.0:
        verdicts.append(("entropy(first-32)", "WARN",
                         "tunnel prefix looks like white noise while baseline is structured"))

    tlen = [len(p[5]) for p in tunnel]
    blen = [len(p[5]) for p in baseline]
    length_q = {"tunnel": {q: quantile(sorted(tlen), q) for q in (0.1, 0.25, 0.5, 0.75, 0.9, 0.98)},
                "baseline": {q: quantile(sorted(blen), q) for q in (0.1, 0.25, 0.5, 0.75, 0.9, 0.98)}}
    ks_len = ks_2samp(tlen, blen)
    report["lengths"] = {"quantiles": length_q, "ks_d": ks_len}
    if ks_len > 0.5:
        verdicts.append(("length-distribution", "WARN", f"KS D={ks_len:.3f} > 0.5"))

    ti = iat_list(tunnel)
    bi = iat_list(baseline)
    ks_iat = ks_2samp(ti, bi)
    ac = autocorr_lag1(ti)
    hist = Counter(round(v) for v in ti)
    top_share = max(hist.values()) / len(ti) if ti else 0.0
    report["iat"] = {"ks_d": ks_iat, "autocorr_lag1": ac, "top_bin_share": top_share,
                     "quantiles": {q: quantile(sorted(ti), q) for q in (0.1, 0.25, 0.5, 0.75, 0.9, 0.98)}}
    if abs(ac) > 0.9:
        verdicts.append(("iat-autocorrelation", "WARN", f"lag-1 autocorrelation {ac:.3f}"))
    if top_share > 0.3:
        verdicts.append(("iat-periodicity", "WARN", f"one IAT bin holds {top_share:.0%} of packets"))
    if ks_iat > 0.5:
        verdicts.append(("iat-distribution", "WARN", f"KS D={ks_iat:.3f} > 0.5"))

    server = Counter(p[3] for p in tunnel).most_common(1)[0][0]
    tx = sum(len(p[5]) for p in tunnel if p[3] == server)
    rx = sum(len(p[5]) for p in tunnel if p[1] == server)
    ratio = tx / rx if rx else float("inf")
    report["direction"] = {"tx": tx, "rx": rx, "ratio": ratio}
    if ratio < 0.1 or ratio > 10:
        verdicts.append(("direction-balance", "WARN", f"tx/rx={ratio:.2f}"))

    flows = flow_stats(tunnel)
    first_sizes = [f["first"] for f in flows]
    short_oneway = sum(1 for f in flows if f["pkts"] <= 2)
    report["flows"] = {
        "count": len(flows),
        "first_packet_size": summarize(first_sizes),
        "short_flows": short_oneway,
        "short_flow_share": short_oneway / len(flows) if flows else 0.0,
    }
    if flows and short_oneway / len(flows) > 0.5:
        verdicts.append(("short-flows", "WARN", f"{short_oneway}/{len(flows)} flows have <= 2 packets"))

    report["verdicts"] = [{"check": c, "verdict": v, "detail": d} for c, v, d in verdicts]

    if args.json:
        print(json_dumps(report))
        return

    print(f"tunnel  : {args.tunnel} ({len(tunnel)} UDP packets)")
    print(f"baseline: {', '.join(args.baseline)} ({len(baseline)} UDP packets)")
    print("\nEntropy (bits/byte)      tunnel mean/P50/P95      baseline mean/P50/P95")
    for name in ("16", "32", "64", "full"):
        t, b = ent[name]["tunnel"], ent[name]["baseline"]
        print(f"  first {name:<4}            {t['mean']:.2f}/{t['p50']:.2f}/{t['p95']:.2f}        {b['mean']:.2f}/{b['p50']:.2f}/{b['p95']:.2f}")
    print("\nPacket lengths (bytes):")
    for side in ("tunnel", "baseline"):
        print(f"  {side:<9} " + " ".join(f"P{int(q*100)}={length_q[side][q]:.0f}" for q in length_q[side]))
    print(f"  KS D = {ks_len:.3f}")
    print("\nIAT (ms):")
    print("  " + " ".join(f"P{int(q*100)}={report['iat']['quantiles'][q]:.1f}" for q in report["iat"]["quantiles"]))
    print(f"  KS D = {ks_iat:.3f}  lag-1 autocorr = {ac:.3f}  top bin share = {top_share:.1%}")
    print(f"\nDirection: tx={tx} rx={rx} ratio={ratio:.2f}")
    print(f"Flows: {len(flows)}  short(<=2 pkts): {short_oneway} ({report['flows']['short_flow_share']:.0%})")
    print("\nVerdicts:")
    if not verdicts:
        print("  PASS - no suspicious statistics")
    for check, verdict, detail in verdicts:
        print(f"  {verdict:<4} {check}: {detail}")


def json_dumps(obj):
    import json
    return json.dumps(obj, indent=2, default=str)


if __name__ == "__main__":
    main()
