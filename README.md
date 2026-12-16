# DementiaVPN (DTL)

**Languages:** **English** · [Русский](README.ru.md)

> [!CAUTION]
> **Do NOT use this as your first or daily-driver VPN.** If you just want a reliable, well-tested VPN, use vanilla **WireGuard** or **NetBird**.
>
> **Project purpose:** DementiaVPN is built primarily **for local testbeds and studying how DPI systems work** (signature-based, behavioral, and ML classifiers). It is an experimental prototype, has not undergone an independent security audit, and contains known flaws and trade-offs that are not currently scheduled to be fixed (see [docs/en/KNOWN_ISSUES.md](docs/en/KNOWN_ISSUES.md)).
>
> **Legal notice:** Traffic-obfuscation and DPI-evasion tools may be restricted or regulated depending on your jurisdiction. Use this software strictly in compliance with local laws and on your own test networks.

**DementiaVPN** (`/dɪˈmenʃə/`) is an experimental fork of [`WireGuard/wireguard-go`](https://git.zx2c4.com/wireguard-go) adding a polymorphic transport layer (**DTL — Dementia Transport Layer**) underneath WireGuard via the standard `conn.Bind` interface. WireGuard's `Noise_IKpsk2` cryptographic core is completely untouched.

---

## Why "Dementia" & What Inspired It

The name is a playful contrast with **AmneziaWG**:
- *Amnesia* is forgetting static traces (hiding headers with fixed session parameters `H1–H4`, `Jc/Jmin/Jmax`).
- *Dementia* is continuously losing state, **confabulating** plausible protocol traffic on probes and gaps, and **switching personalities** across transports and profiles so a passive observer cannot build a stable model of the flow.

This experiment stands on the shoulders of many open-source projects and academic efforts:

- **[WireGuard / wireguard-go](https://git.zx2c4.com/wireguard-go)** — untouched `Noise_IKpsk2` crypto core, TUN, UAPI, and `conn.Bind` architecture.
- **[AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go)** — UAPI configuration patterns, and the static-obfuscation anti-pattern that motivated epoch-driven mutation.
- **[Xray-core (REALITY / XHTTP)](https://github.com/XTLS/Xray-core)** — active-probing resistance, `self_sni` + real web server fallback, and SplitHTTP ideas.
- **[Hysteria 2](https://github.com/apernet/hysteria)** — UDP obfuscation (Salamander), port hopping, and strict MTU discipline.
- **[NaiveProxy](https://github.com/klzgrad/naiveproxy)** — length padding and inter-arrival-time (IAT) shaping against statistical classifiers.
- **[zapret / zapret2](https://github.com/bol-van/zapret2), [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI), [byedpi](https://github.com/hufrea/byedpi)** — practical DPI evasion mechanics (segmentation, TTL/fooling tricks, TCP/UDP quirks).
- **[cilium/ebpf](https://github.com/cilium/ebpf)** — high-throughput XDP ingress + TC egress port multiplexing without conntrack.
- **Academic & measurement research:** [gfw-report (USENIX Security '23 / '25)](https://gfw.report/), [Geneva (UMD)](https://censorship.ai/), [OONI](https://ooni.org/), [Censored Planet](https://censoredplanet.org/), and [net4people/bbs](https://github.com/net4people/bbs), alongside open analyzers ([nDPI](https://github.com/ntop/nDPI), [Suricata + ET Open](https://suricata.io/), [Zeek](https://zeek.org/), [JA3/JA4/JARM](https://github.com/FoxIO-LLC/ja4), [CICFlowMeter](https://www.unb.ca/cic/research/applications.html#CICFlowMeter)).

---

## What It Does (In Brief)

- **Untouched WireGuard crypto (`Noise_IKpsk2`):** all obfuscation lives below WireGuard in `DementiaBind` (`dtl/`), `eBPF XDP/TC`, and an optional Nginx-first HTTP/HTTPS layer.
- **Epoch Engine + `VirtualClock` (`VRTC` / `NTS`):** every 30–90 s, `HKDF-SHA256` derives a new DTL header key, port, mimicry profile, and padding seed from a shared `MasterSecret`. A `[-1, 0, +1]` receive window plus monotonic virtual clock (in-band sync + optional RFC 8915 NTS bootstrap without root) survives system clock jumps.
- **UDP Disguise Zoo + eBPF XDP/TC:** 18 protocol disguises (`QUIC`, `STUN`, `DTLS`, `RTP`, `DNS`, `NTP`, etc.) with per-5-tuple profile pinning, a 65536-bit XDP/TC port bitmap + per-source token bucket in the kernel (IPv4 & IPv6), adaptive byte-budget hopping (shrinks to 8–11 KiB when a 16-KiB per-flow quota is detected), `reverse_cover_ms` against unidirectional-flow flags, low-popcount session-init padding, optional encrypted DTL UDP fragmentation (`[dtl.fragment]`, capped at `1200 B` so wire `pkt_len_max ≤ 1242 B` matching benign QUIC), and an experimental VoIP/RTP `Paranoid` shaper (`[dtl.paranoid]` with fixed size, per-tick jitter, or empirical Opus VBR `size_samples` + 2-state Markov VAD/DTX).
- **Nginx-first HTTP/HTTPS Zoo (TCP fallback):** ports `:80` and `:443` belong **exclusively to Nginx** on your main domain (no separate subdomain, no Go proxy sitting in front of your site). `dementia` listens on a local UNIX socket behind Nginx and rotates across 4 HTTP profiles (**SplitHTTP**, **gRPC/H2**, **chunked polling**, **WebSocket**) over a `uTLS` profile pool, with optional per-inner-flow `flow_lanes` de-multiplexing.
- **Extra lab modules:** Multi-IP pool hopping, ephemeral RAM-only WireGuard sessions (`ephemeral/` + `control/`), off-heap `mmap`/`mlock` key storage, and an `nftables` fail-closed kill switch.

> [!NOTE]
> **Complexity warning:** this prototype intentionally packs many moving parts together (epochs, virtual clock, 18 disguises, shaper, quota FSM, 4 HTTP profiles, `uTLS`, Multi-IP, eBPF, ephemeral keys). In practice, obfuscators are usually caught by implementation bugs or subtle interactions between components rather than paper design — see [docs/en/KNOWN_ISSUES.md](docs/en/KNOWN_ISSUES.md).

---

## About Lab Measurements (Take With Healthy Skepticism)

The rough ballpark figures below come from our isolated Proxmox testbed (Double-NAT + aggressive CGNAT + dedicated DPI probe + 4-IP server + local Internet target). Treat any lab numbers in a README with skepticism — they depend heavily on hardware, kernel version, workload, and analyzer versions. Reproducible audit scripts live in `tools/` (`tools/ml_audit/`, `tools/dpi_audit/`, `tools/zeek/`).

- **Throughput (VMs):** ~190–330 Mbps over UDP (batch `sendmmsg`/`recvmmsg` gives a large jump over single syscalls), ~140 Mbps over IPv6, ~190–290 Mbps over Nginx-first HTTP/HTTPS. Tight 8–11 KiB quota hopping reduces speed substantially.
- **Interactivity & quotas:** a dedicated small-packet `prioQueue` eliminates ping drops under TCP bulk downloads; adaptive hopping survives artificial 16-KiB per-flow UDP drop quotas where static UDP tunnels stall completely.
- **Signature & heuristic DPI (`nDPI 6.1`, `Suricata 7 + ET Open`, `Zeek`, GFW USENIX '23/'25 checks):** in our lab runs WireGuard was not detected, alerts/blocks were zero, and `JARM`/`JA3S` matched stock Nginx.
- **Shaping & ML (`CICFlowMeter` + `RandomForest` / `GBDT` / `LogReg` / `FlowPic`):**
  - *Same-domain supervised ML:* honestly — **classifiers trained directly on labeled clean vs tunnel flows still separate DementiaVPN (`AUC ~0.99–1.00`)**. Control runs of **Xray-core (REALITY and XHTTP)** on the exact same testbed scored the same `1.00`. Feature ablation proved this is not a single metadata leak (`metadata-only AUC ≈ 0.51`), but a redundant multi-family shift across sizes, IAT, rates, flags, and direction.
  - *Cross-domain transfer (lab-trained → real VPS & home router benign traffic, 778 TCP / 458 UDP flows):* lab-trained Dementia classifiers suffer **33%–92% false-positive rates** at `TPR=99%` (`PPV@1% ≈ 1–2%`), meaning a censor transferring a lab model onto real Internet traffic would break a huge fraction of legitimate sites (whereas Xray XHTTP's long sparse flows still stood out with `FPR@TPR99 = 0%–1.1%`). Training directly on real benign vs tunnel still yields `AUC ≈ 1.0`.
  - *Experimental `Paranoid` VoIP shaper under WAN jitter (`tc netem delay 20ms 5ms`):* `FlowPic-MLP` drops to near-random (`AUC 0.45–0.58` fixed `172 B`, `0.63–0.78` Opus VBR+VAD); adding Opus VBR `size_samples` + Markov VAD/DTX lowers duration-matched tabular `RF` / `LogReg` cross-session `AUC` from `0.95–0.98` to `0.83` / `0.72` (`GBDT 0.87`), though flow-duration mismatch and tail differences remain detectable.

---

## Documentation Guide

| English | Русский | What's Inside |
| --- | --- | --- |
| **[docs/en/QUICKSTART.md](docs/en/QUICKSTART.md)** | **[docs/ru/QUICKSTART.md](docs/ru/QUICKSTART.md)** | Building `dementia` & `dementia-xdp`, key generation, minimal 5-minute UDP lab setup, Nginx-first config, kill switch, troubleshooting. |
| **[docs/en/PCAP_AND_PROFILES.md](docs/en/PCAP_AND_PROFILES.md)** | **[docs/ru/PCAP_AND_PROFILES.md](docs/ru/PCAP_AND_PROFILES.md)** | Capturing your own reference PCAPs (`tcpdump`), building `profiles.db.json` with `tools/dementia_gen.py`, running local DPI/GFW/Zeek/ML scripts. |
| **[docs/en/KNOWN_ISSUES.md](docs/en/KNOWN_ISSUES.md)** | **[docs/ru/KNOWN_ISSUES.md](docs/ru/KNOWN_ISSUES.md)** | Honest list of bugs, complexity risks, trade-offs, and things **not currently planned to be fixed**. |
| **[docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md)** | **[docs/ru/ARCHITECTURE.md](docs/ru/ARCHITECTURE.md)** | Deep technical manual: Mermaid diagrams, code map, packet paths, rejected alternatives, full TOML reference, and threat model. |

---

## Quick Build

```bash
go build -o dementia .
go test ./... -race -count=1

# Optional (Linux): eBPF XDP/TC port multiplexer
clang -O2 -g -target bpf -c bpf/xdp_redirect.c -o bpf/xdp_redirect.o
go build -o dementia-xdp ./cmd/dementia-xdp
```

See [docs/en/QUICKSTART.md](docs/en/QUICKSTART.md) for server, client, and Nginx configuration.

---

## License

Based on [`WireGuard/wireguard-go`](https://git.zx2c4.com/wireguard-go) (Copyright (C) 2017–2025 WireGuard LLC, MIT License — see [LICENSE](LICENSE)).
