#!/usr/bin/env python3
"""Per-IP correlation audit for DPI captures.

Reads a PCAP with tshark and answers two questions a full-IP observer cares
about:

  1. Visibility: how much of a client's traffic is visible on any single
     server IP (max share). With one server IP it is 1.0; splitting the
     tunnel over several IPs lowers it, which is the point of multi-IP.
  2. Temporal correlation: concurrent flows from the same client to the same
     server IP with different protocol labels (STUN/QUIC/RTP/TLS...) form a
     correlated "tunnel" signal. Flows split across different server IPs are
     invisible to a per-IP observer, so they are counted separately.

Only the outer traffic is considered: labels are what tshark dissects, i.e.
exactly what a DPI on the path would see.

Usage:
    ip_correlation.py capture.pcap --server-ip 10.20.2.10 --server-ip 10.20.2.11
"""
import argparse
import collections
import subprocess
import sys


def read_tshark(path):
    fields = [
        "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
        "udp.srcport", "udp.dstport", "tcp.srcport", "tcp.dstport",
        "frame.len", "_ws.col.Protocol",
    ]
    cmd = ["tshark", "-r", path, "-T", "fields"] + [x for f in fields for x in ("-e", f)]
    cmd += ["-E", "separator=/t"]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) != len(fields):
            continue
        ts, ip4s, ip4d, ip6s, ip6d, usp, udp, tsp, tdp, length, proto = parts
        src = ip4s or ip6s
        dst = ip4d or ip6d
        if not src or not dst:
            continue
        try:
            ts, length = float(ts), int(length)
        except ValueError:
            continue
        if udp:
            transport, sport, dport = "UDP", usp or "0", udp or "0"
        elif tsp:
            transport, sport, dport = "TCP", tsp or "0", tdp or "0"
        else:
            continue
        yield {"ts": ts, "src": src, "dst": dst, "proto": transport,
               "sport": sport, "dport": dport, "len": length,
               "label": proto or transport}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--server-ip", action="append", required=True,
                    help="server address (repeat for multi-IP)")
    args = ap.parse_args()
    servers = set(args.server_ip)

    flows = {}
    for p in read_tshark(args.pcap):
        server_side = p["dst"] in servers or p["src"] in servers
        if not server_side:
            continue
        if p["dst"] in servers:
            client, cport, sip, sport = p["src"], p["sport"], p["dst"], p["dport"]
        else:
            client, cport, sip, sport = p["dst"], p["dport"], p["src"], p["sport"]
        key = (p["proto"], client, cport, sip, sport)
        f = flows.setdefault(key, {
            "start": p["ts"], "end": p["ts"], "bytes": 0, "packets": 0,
            "labels": collections.Counter(), "client": client, "server": sip,
        })
        f["start"] = min(f["start"], p["ts"])
        f["end"] = max(f["end"], p["ts"])
        f["bytes"] += p["len"]
        f["packets"] += 1
        f["labels"][p["label"]] += 1

    if not flows:
        print("no flows to/from the given server IPs")
        return 1
    for f in flows.values():
        f["label"] = f["labels"].most_common(1)[0][0]

    print(f"flows: {len(flows)}  server IPs: {len(servers)}")

    # --- visibility per server IP -----------------------------------------
    per_ip = collections.defaultdict(lambda: {"bytes": 0, "flows": 0,
                                              "clients": set(),
                                              "labels": collections.Counter()})
    for f in flows.values():
        e = per_ip[f["server"]]
        e["bytes"] += f["bytes"]
        e["flows"] += 1
        e["clients"].add(f["client"])
        e["labels"][f["label"]] += f["packets"]
    print("\n== per server IP")
    for ip in sorted(per_ip, key=lambda i: -per_ip[i]["bytes"]):
        e = per_ip[ip]
        labels = ", ".join(f"{k}:{v}" for k, v in e["labels"].most_common(5))
        print(f"  {ip:15s} bytes={e['bytes']:>10d} flows={e['flows']:>4d} "
              f"clients={len(e['clients'])} labels=[{labels}]")

    # --- cross-IP visibility per client ------------------------------------
    per_client = collections.defaultdict(collections.Counter)
    for f in flows.values():
        per_client[f["client"]][f["server"]] += f["bytes"]
    print("\n== visibility per client")
    shares = []
    for client in sorted(per_client, key=lambda c: -sum(per_client[c].values())):
        tot = sum(per_client[client].values())
        best_ip, best = per_client[client].most_common(1)[0]
        share = best / tot if tot else 0
        shares.append(share)
        detail = ", ".join(f"{ip}:{100.0 * b / tot:.0f}%"
                          for ip, b in per_client[client].most_common())
        print(f"  {client:15s} max_share={share:.2f} ({detail})")
    mean_share = sum(shares) / len(shares) if shares else 0
    print(f"  mean max share: {mean_share:.2f}  (1.00 = one IP sees everything)")

    # --- temporal correlation ---------------------------------------------
    # A per-IP observer can join consecutive flows of one client when the
    # next flow starts soon after the previous one ended, even if protocols
    # differ (STUN -> QUIC -> RTP -> TLS). Splitting flows over several IPs
    # removes exactly these joins.
    horizon = 1.0  # seconds
    by_ip = collections.defaultdict(list)
    for f in flows.values():
        by_ip[f["server"]].append(f)

    def transitions(items, cross_ip=False):
        per_client = collections.defaultdict(list)
        for f in items:
            per_client[f["client"]].append(f)
        n = 0
        for fs in per_client.values():
            fs.sort(key=lambda f: f["start"])
            for a, b in zip(fs, fs[1:]):
                if b["start"] - a["end"] > horizon:
                    continue
                if a["label"] == b["label"]:
                    continue
                if cross_ip and a["server"] == b["server"]:
                    continue
                n += 1
        return n

    print(f"\n== temporal correlation (same client, label switch within {horizon:.0f}s)")
    for ip, items in sorted(by_ip.items()):
        print(f"  {ip:15s} visible transitions on this IP: {transitions(items)}")
    print(f"  transitions split across server IPs (invisible per IP): "
          f"{transitions(list(flows.values()), cross_ip=True)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
