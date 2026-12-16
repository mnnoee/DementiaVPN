# Working with PCAP Files, Profiles & Local DPI Audits

**Languages:** **English** · [Русский](../ru/PCAP_AND_PROFILES.md)

DementiaVPN can shape padding and packet intervals using a user-generated `profiles.db.json` (packet size quantiles, empirical `size_histogram`, `iat_ms_quantiles`, and `confabulation_prefixes_hex`). You can capture your own clean PCAPs and build `profiles.db.json` with zero third-party dependencies.

---

## 1. Capturing Clean Reference PCAPs

Capture traffic **without VPN** on your normal network interface (replace `eth0` with your NIC). 2–3 minutes per workload is plenty:

```bash
mkdir -p ./pcaps && cd ./pcaps

# 1. QUIC / HTTP3 (e.g., streaming video or Cloudflare download)
sudo tcpdump -i eth0 -s 0 -w 01_quic.pcap 'udp port 443'

# 2. WebRTC / voice or video call (STUN + DTLS + SRTP)
sudo tcpdump -i eth0 -s 0 -w 02_webrtc.pcap 'udp and not port 53 and not port 443 and not port 123'

# 3. DNS + NTP background traffic
sudo tcpdump -i eth0 -s 0 -w 03_dns_ntp.pcap 'udp port 53 or udp port 123'

# 4. Regular HTTPS / HTTP2 (baseline for comparing Nginx-first TCP mode)
sudo tcpdump -i eth0 -s 0 -w 04_https.pcap 'tcp port 443'
```

**Capture tips:**
- Always pass `-s 0` (full snaplen, no truncation).
- On test VMs, disable NIC offload (`ethtool -K eth0 tso off gso off gro off`) so `tcpdump` records realistic wire-sized segments instead of 64 KB coalesced chunks.
- Check that `tcpdump` exits with `0 packets dropped by kernel` (add `-B 65536` for high-rate captures).
- Never publish personal PCAPs — they contain SNIs, DNS queries, and local IPs.

---

## 2. Generating `profiles.db.json`

`tools/dementia_gen.py` uses pure Python 3 stdlib (supports Ethernet, Linux SLL, and Raw IP):

```bash
python3 tools/dementia_gen.py \
    --pcap-dir ./pcaps \
    --out /etc/dementia/profiles.db.json
```

The output is plain readable JSON containing per-family `size_quantiles`, `size_histogram`, `iat_ms_quantiles`, `confabulation_prefixes_hex`, and `recommended_wg_mtu` (clamped safely for `MTU 1280`). You can inspect or edit it by hand, then wire it into `client.toml` and `server.toml`:

```toml
[dtl.padding]
profiles_file = "/etc/dementia/profiles.db.json"
active_profile = "quic"
max_packet_size = 1472

[dtl.volume_profile]
mode = "stealth"
```

---

## 3. Running Local DPI, GFW, Zeek & ML Audits on Your Captures

```bash
# Statistical audit (entropy, packet/TLS record lengths, IAT, KS vs baseline)
python3 tools/dpi_audit/pcap_stats_audit.py \
    --tunnel ./tunnel_capture.pcap \
    --baseline ./pcaps/01_quic.pcap

# GFW USENIX '23 (Ex1-Ex5) & USENIX '25 (QUIC Initial) heuristics
python3 tools/dpi_audit/gfw_audit.py ./tunnel_capture.pcap

# Per-IP correlation (Multi-IP setups)
python3 tools/dpi_audit/ip_correlation.py \
    --pcap ./tunnel_capture.pcap \
    --server-ip 203.0.113.10 --server-ip 203.0.113.11

# Zeek behavioral script (entropy, one_way, short_flow, periodicity)
zeek -C -r ./tunnel_capture.pcap tools/zeek/dementia_behavior.zeek

# Optional external analyzers (if installed on your lab probe)
ndpiReader -i ./tunnel_capture.pcap -v 2
suricata -r ./tunnel_capture.pcap -S /path/to/emerging-all.rules -l ./suri_out
tshark -r ./tunnel_capture.pcap -Y "_ws.malformed" | wc -l
```

For reproducible ML benchmarks (`RandomForest`, `HistGradientBoosting`, `LogisticRegression`, 2D `FlowPic`, feature ablation, and Leave-One-Session-Out), see `tools/ml_audit/` (`run_ml_benchmark.py`, `diagnose_ml.py`).
