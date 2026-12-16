# Known Issues, Trade-Offs & Non-Goals

**Languages:** **English** · [Русский](../ru/KNOWN_ISSUES.md)

This is an honest list of weaknesses and compromises in DementiaVPN. The project is an experimental testbed for studying DPI systems — not a hardened, audited daily-driver VPN.

---

## 1. Implementation Complexity (Primary Risk)

DementiaVPN packs a lot of moving parts into one prototype: `EpochEngine`, `VirtualClock` + `NTS`, 18 `Disguise` profiles, `volumeShaper`, adaptive quota FSM, 4 HTTP profiles, `uTLS` zoo, `Multi-IP`, `ephemeral/` + `control/`, and eBPF XDP/TC.

- **Risk:** every boundary between subsystems is a potential bug, race condition, or side-channel (e.g., `VirtualClock` skew during bootstrap, interactions between ephemeral key rotation and replay windows, timing artifacts on profile switches). In real deployments, obfuscation protocols are far more often broken by implementation bugs than by paper design.
- **Status:** accepted for a research prototype; not simplified into a minimal production core. **Do not use this as your primary VPN** — use vanilla WireGuard or NetBird instead.

---

## 2. Known Flaws & Things Not Currently Planned to Be Fixed

- **Supervised ML on same-domain labeled captures:** `RandomForest` / `GBDT` / `FlowPic` trained directly on clean vs tunnel flows (even against real VPS + residential benign traffic) still separate DementiaVPN (`AUC ≈ 0.99–1.00`). Feature ablation proved the signal is redundantly present across all feature families (`packet_size`, `iat`, `tcp_flags`, `rates`, `directional`) — and control runs of Xray REALITY and Xray XHTTP on the same lab scored `1.000` as well. Conversely, *cross-domain transfer* (lab-trained → real traffic) produces `33%–92%` FPR on DementiaVPN (`PPV@1% ≈ 1–2%`).
- **`[dtl.paranoid]` VoIP shaper trade-offs:** hard-caps throughput at `packet_size / interval_ms` (e.g., ~`7–8.6 KB/s` at `172 B / 20 ms`, and even lower during VAD/DTX silence), adds queueing latency/packet drops under bulk load (`HTTPS` / `iperf3`), and — while Opus VBR `size_samples` + Markov VAD/DTX + WAN jitter collapses `FlowPic-MLP` near random and cuts duration-matched `RF`/`LogReg` cross-session `AUC` to `0.83 / 0.72` — flow-duration mismatch and quantile-tail differences are still detectable by `GBDT` (`0.87`).
- **Go GC & key memory:** `MasterSecret` and `keyCache` live in off-heap `mmap` pages with `mlock` + `MADV_DONTDUMP`, but `EpochKeys` are still copied by value onto the stack / locals during HKDF and packet sealing. Full `memguard` / zero-on-copy rewrite in Go is not planned.
- **Asymmetric Multi-IP (`udp_in ≠ udp_out` and `tcp_out`):** asymmetric UDP replies fail through strict Double-NAT / CGNAT conntrack (which expects replies from the ingress IP); `tcp_out` is reserved and unimplemented. Under strict NAT, use `udp_out = udp_in`.
- **Shared `self_sni` / certificate across Multi-IP:** using one domain/cert across multiple server IPs allows correlation via SNI and Certificate Transparency (`crt.sh`). Automated per-IP domain/cert diversification is not implemented.
- **Standalone `TCPCarrier` (`mode = "standalone"`):** uses an ephemeral self-signed cert for authenticated clients, which produces a different `JA3S` than Nginx on the same `IP:443`. Prefer `mode = "nginx"` (Nginx-first).
- **OCSP stapling & rare TLS resumption flows:** not audited (lab CA has no OCSP responder).
- **IPv6 extension headers in XDP:** walks up to 4 `Hop-by-Hop`, `Routing`, and `Destination Options` headers; `Fragment` and `AH` pass through.
- **Kill switch (`tools/killswitch/dementia-killswitch.sh`):** currently writes IPv4 `ip daddr` rules; IPv6 server IPs require adding `ip6 daddr` rules manually.
- **`control/` channel:** relies on WireGuard encryption + `SO_BINDTODEVICE(wgX)` + per-source rate limiting; no separate application-layer signature on control JSON.
- **Cold start under 16-KiB UDP quota:** adaptive mode begins with a normal large budget and only shrinks to `8–11 KiB` after detecting the first stall.
- **Random `tshark` heuristic false positives on wide UDP pools:** hopping across ports `20000–50000` occasionally lands on obscure Wireshark heuristic dissector ports (`TRDP`, `ALLJOYN`, `HCrt`).
- **Legacy `nDPI 4.2` (2022):** flags modern Chrome ECH/ALPS extensions as `TLS Suspicious Extension`; modern `nDPI 6.1` reports `0 risk`.

---

## 3. External Risks Outside Protocol Scope

- **ASN / hosting-provider IP blocklists.**
- **OS / TCP stack fingerprinting (`p0f`, `Nmap -O`)** revealing Linux/VM stack characteristics.
- **Commercial blackbox NGFW / NDR** (`Palo Alto`, `Fortinet`, `Cisco Firepower`, `Darktrace`) — untested.
- **Supply chain** — binary/config signing and distribution integrity.
- **Lab-vs-reality gap** — all testing was done in an isolated Proxmox virtual lab, not across real cellular/backbone ISP networks.
