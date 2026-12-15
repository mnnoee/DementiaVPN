#!/usr/bin/env python3
"""
dementia_gen.py - build the DTL profile database and configs from PCAP dumps.

Reads standard .pcap files (tcpdump -w ...), classifies every UDP packet into
one of the protocols of the Dementia zoo, extracts statistical profiles
(packet sizes, inter-arrival times) and real header prefixes for
confabulations, then writes client/server JSON configs.

Only the Python standard library is used.
"""

import argparse
import glob
import json
import math
import os
import secrets
import struct
from pathlib import Path

# Port ranges of the zoo. The first match wins; more specific entries first.
PORT_HINTS = [
    (53, 53, "dns"),
    (69, 69, "tftp"),
    (123, 123, "ntp"),
    (161, 161, "snmp"),
    (514, 514, "syslog"),
    (1812, 1812, "radius"),
    (3478, 3478, "stun"),
    (5004, 5004, "rtp"),
    (5060, 5060, "sip"),
    (5683, 5683, "coap"),
    (6081, 6081, "geneve"),
    (4789, 4789, "vxlan"),
    (443, 443, "quic"),
    (80, 80, "quic"),
    (16384, 32767, "rtp"),
    (19132, 19133, "raknet"),
    (6881, 6881, "utp"),
]


def classify(src_port, dst_port, payload):
    """Guess the protocol family from payload magic and well-known ports."""
    if len(payload) >= 20 and payload[4:8] == b"\x21\x12\xa4\x42":
        return "stun"
    # Prefer well-known port mapping before broad short-header magic guesses:
    # random QUIC short-header first bytes overlap the CoAP heuristic.
    for lo, hi, name in PORT_HINTS:
        for port in (dst_port, src_port):
            if lo <= port <= hi:
                return name
    if len(payload) >= 5 and payload[1:5] == b"\x00\x00\x00\x01" and payload[0] & 0x80:
        return "quic"
    if len(payload) >= 3 and payload[0] in (0x40, 0x44, 0x48):
        return "coap"
    return "unknown"


def parse_pcap_udp_packets(pcap_path):
    """Read a classic PCAP file and return its UDP packets."""
    packets = []
    with open(pcap_path, "rb") as f:
        global_hdr = f.read(24)
        if len(global_hdr) < 24:
            return packets

        magic = struct.unpack("<I", global_hdr[:4])[0]
        if magic == 0xA1B2C3D4:
            endian = "<"
        elif magic == 0xD4C3B2A1:
            endian = ">"
        else:
            print(f"[!] skip {pcap_path}: unsupported format (use tcpdump -w ...)")
            return packets

        _, _, _, _, _, _, network = struct.unpack(endian + "IHHiIII", global_hdr)

        if network == 1:      # Ethernet
            l2_offset = 14
        elif network == 113:  # Linux cooked
            l2_offset = 16
        elif network == 101:  # Raw IP
            l2_offset = 0
        else:
            print(f"[!] unknown linktype {network} in {pcap_path}")
            return packets

        while True:
            pkt_hdr = f.read(16)
            if len(pkt_hdr) < 16:
                break
            ts_sec, ts_usec, incl_len, _ = struct.unpack(endian + "IIII", pkt_hdr)
            raw = f.read(incl_len)
            if len(raw) < l2_offset + 28:
                continue

            ip_start = l2_offset
            if raw[ip_start] >> 4 != 4:
                continue
            ihl = (raw[ip_start] & 0x0F) * 4
            if raw[ip_start + 9] != 17:  # UDP
                continue
            udp_start = ip_start + ihl
            if len(raw) < udp_start + 8:
                continue
            src_port, dst_port, _, _ = struct.unpack("!HHHH", raw[udp_start:udp_start + 8])
            payload = raw[udp_start + 8:]
            if not payload:
                continue
            packets.append(
                {
                    "ts": ts_sec + ts_usec / 1_000_000.0,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "payload": payload,
                }
            )
    return packets


def compute_quantiles(values, quantiles=(0.1, 0.25, 0.5, 0.75, 0.9, 0.98)):
    if not values:
        return {f"p{int(q * 100)}": 0 for q in quantiles}
    s = sorted(values)
    n = len(s)
    out = {}
    for q in quantiles:
        idx = min(n - 1, max(0, int(math.floor(q * n))))
        out[f"p{int(q * 100)}"] = round(s[idx], 2)
    return out


def build_profile_from_pcaps(pcap_dir):
    """Merge all captures into one profile per protocol family."""
    buckets = {}
    for pf in sorted(glob.glob(os.path.join(pcap_dir, "*.pcap"))):
        pkts = parse_pcap_udp_packets(pf)
        if len(pkts) < 10:
            print(f"[!] {pf}: only {len(pkts)} UDP packets, skipping")
            continue
        last_ts = {}
        for p in pkts:
            proto = classify(p["src_port"], p["dst_port"], p["payload"])
            bucket = buckets.setdefault(proto, {"lengths": [], "iats_ms": [], "prefixes": []})
            bucket["lengths"].append(len(p["payload"]))
            flow = (p["src_port"], p["dst_port"])
            if flow in last_ts:
                dt = (p["ts"] - last_ts[flow]) * 1000.0
                if 0 <= dt <= 5000:
                    bucket["iats_ms"].append(dt)
            last_ts[flow] = p["ts"]
            prefix = p["payload"][:32].hex()
            if len(prefix) >= 16 and prefix not in bucket["prefixes"] and len(bucket["prefixes"]) < 16:
                bucket["prefixes"].append(prefix)
        print(f"[+] {pf}: {len(pkts)} UDP packets")

    profiles = {}
    for proto, data in sorted(buckets.items()):
        size_q = compute_quantiles(data["lengths"])
        p90 = size_q.get("p90", 0)
        safe_mtu = max(1240, min(1280, int(p90) - 48)) if p90 > 1250 else 1280
        hist_counts = {}
        for length in data["lengths"]:
            if length > 0:
                capped = min(length, 1472)
                hist_counts[capped] = hist_counts.get(capped, 0) + 1
        histogram = [[size, count] for size, count in sorted(hist_counts.items())]
        profiles[proto] = {
            "sample_count": len(data["lengths"]),
            "size_quantiles": size_q,
            "size_histogram": histogram,
            "iat_ms_quantiles": compute_quantiles(data["iats_ms"]),
            "recommended_wg_mtu": safe_mtu,
            "confabulation_prefixes_hex": data["prefixes"],
        }
        print(f"[+] profile '{proto}': {len(data['lengths'])} packets, p50={size_q['p50']}B, mtu={safe_mtu}")
    return profiles


FALLBACK_PROFILES = {
    "fallback_quic_stun": {
        "sample_count": 0,
        "size_quantiles": {"p10": 64, "p25": 120, "p50": 540, "p75": 1180, "p90": 1320, "p98": 1360},
        "iat_ms_quantiles": {"p10": 1.2, "p25": 4.5, "p50": 15.0, "p75": 35.0, "p90": 80.0, "p98": 250.0},
        "recommended_wg_mtu": 1280,
        "confabulation_prefixes_hex": [
            "c300000001080000000000000000000000",
            "000100002112a442000000000000000000",
        ],
    }
}


def generate_configs(server_ip, base_port, port_span, pool, profiles, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    master_secret = secrets.token_hex(32)
    probe_guard = secrets.token_hex(32)

    if not profiles:
        print("[!] no profiles extracted, using the built-in QUIC/STUN fallback")
        profiles = FALLBACK_PROFILES

    shared = {
        "protocol_version": "dementia-v1",
        "master_secret_hex": master_secret,
        "probe_guard_key_hex": probe_guard,
        "epoch_settings": {"min_duration_sec": 30, "max_duration_sec": 90, "allowed_drift_epochs": 1},
        "port_hopping": {"enabled": True, "base_port": base_port, "port_span": port_span},
        "protocol_pool": pool,
        "byte_budget": 12000,
        "byte_budget_min_interval_ms": 50,
        "chaos_timing": {
            "disable_static_keepalive": True,
            "cover_traffic_min_ms": 150,
            "cover_traffic_max_ms": 2400,
        },
        "profiles": profiles,
    }

    server_cfg = {
        "role": "server",
        "listen_ip": "0.0.0.0",
        "wg_internal_subnet": "10.200.0.0/16",
        "ephemeral_session_ttl_sec": 3600,
        "ebpf_port_mux": True,
        "port_hopping": {"enabled": False, "base_port": base_port, "port_span": port_span},
        "probe_defense": True,
        **{k: v for k, v in shared.items() if k != "port_hopping"},
    }
    client_cfg = {
        "role": "client",
        "server_endpoint_ip": server_ip,
        "source_port_hopping": True,
        "auto_personality_switch": {
            "enabled": True,
            "loss_threshold_pct": 25.0,
            "stall_bytes_trigger": 16384,
            "rtt_spike_multiplier": 4.0,
        },
        **shared,
    }

    srv_path = os.path.join(out_dir, "server_dementia.json")
    cli_path = os.path.join(out_dir, "client_dementia.json")
    db_path = os.path.join(out_dir, "profiles.db.json")
    with open(srv_path, "w", encoding="utf-8") as f:
        json.dump(server_cfg, f, indent=2, ensure_ascii=False)
    with open(cli_path, "w", encoding="utf-8") as f:
        json.dump(client_cfg, f, indent=2, ensure_ascii=False)
    with open(db_path, "w", encoding="utf-8") as f:
        json.dump({"profiles": profiles}, f, indent=2, ensure_ascii=False)
    print(f"\n[OK] written:\n  -> {srv_path}\n  -> {cli_path}\n  -> {db_path}")


def main():
    parser = argparse.ArgumentParser(description="Dementia profile database and config generator")
    parser.add_argument("--pcaps", default="./dementia_pcaps", help="directory with .pcap files")
    parser.add_argument("--server-ip", default="203.0.113.10", help="public server IP")
    parser.add_argument("--base-port", type=int, default=20000, help="first port of the hopping pool")
    parser.add_argument("--port-span", type=int, default=2000, help="size of the hopping pool")
    parser.add_argument("--pool", default="strict", help="protocol pool: strict, gaming_media, full_chaos")
    parser.add_argument("--out", default="./configs", help="output directory")
    args = parser.parse_args()

    profiles = build_profile_from_pcaps(args.pcaps)
    generate_configs(args.server_ip, args.base_port, args.port_span, args.pool, profiles, args.out)


if __name__ == "__main__":
    main()
