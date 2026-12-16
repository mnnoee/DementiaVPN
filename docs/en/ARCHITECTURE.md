# DementiaVPN — Engineering Architecture Reference

**Languages:** **English** · [Русский](../ru/ARCHITECTURE.md)

> [!WARNING]
> **Status:** experimental research prototype built primarily **for local testbeds and studying DPI systems**. Do not use as your primary VPN (use vanilla WireGuard or NetBird). WireGuard's `Noise_IKpsk2` core is untouched, but the DTL layer has not been independently audited. Lab measurements below are ballpark indicators from one isolated Proxmox testbed, not guarantees.
>
> See also: [README](../../README.md) · [Quickstart](QUICKSTART.md) · [PCAP & Profiles](PCAP_AND_PROFILES.md) · [Known Issues](KNOWN_ISSUES.md).

---

## 1. End-to-End Architecture & Code Map

### 1.1 System Overview

```mermaid
flowchart TB
    subgraph APP["Applications & TUN"]
        A1["TCP/UDP apps"]
        A2["TUN wg0 / wg1 (MTU 1280)"]
    end

    subgraph WG["wireguard-go (device/) — Noise_IKpsk2 untouched"]
        W1["Noise_IKpsk2 handshake + transport"]
        W2["allowedips / peer / timers / UAPI"]
        W3["conn.Bind interface"]
    end

    subgraph DTL["DementiaBind (dtl/)"]
        E["EpochEngine: HKDF epoch keys + mlocked mmap secret"]
        C["VirtualClock + NTS (RFC 8915 bootstrap)"]
        S["Disguise zoo + padding (QUIC/STUN/DTLS/DNS/NTP/RTP)"]
        SH["volumeShaper + volumeProfiles (rate EWMA / size_histogram)"]
        B["Bind.Send / receive: batch 128, replay, probe defense, reverse cover, adaptive hopping"]
        F["FSM: linkMetrics + adaptive quota FSM"]
    end

    subgraph CAR["Carriers (dtl/carrier_*.go)"]
        U["UDPCarrier: sendmmsg/recvmmsg, hopper, multiBind"]
        T["TCPCarrier standalone: TLS 1.3 + SessionID HMAC + fallback splice"]
        H["HTTPCarrier Nginx-first: splitHTTP/gRPC/poll/WebSocket + uTLS zoo"]
        D["dualCarrier: UDP + stream, reply routed by last valid packet"]
    end

    subgraph KERN["Linux Kernel"]
        X["XDP ingress: 65536-bit port bitmap, token bucket; TC egress: reverse port rewrite + csum"]
    end

    subgraph EDGE["Server Edge"]
        N["Nginx :80/:443 TLS 1.3 (main site, native Nginx JA3S/JARM)"]
        P["unix:/run/dementia-http.sock or TCP 127.0.0.1:8443"]
    end

    subgraph AUX["Auxiliary Subsystems"]
        CO["control/: in-tunnel UDP ephemeral requests"]
        EP["ephemeral/: UAPI peer manager + reaper"]
        SE["session/: client key/IP switch + restore"]
        KS["tools/killswitch/: nftables fail-closed"]
    end

    A1 --> A2 --> WG
    WG --> W3 --> B
    B --> E
    B --> C
    B --> S
    B --> SH
    B --> F
    B --> CAR
    U --> X
    H --> N
    T -. "fallback" .-> N
    N --> P --> H
    X --> U
    D --> U
    D --> H
    EP <--> CO
    SE --> EP
    SE --> CO
    KS -. "fail-closed output" .-> WG
```

### 1.2 Code Map

| Component | Files | Role |
| --- | --- | --- |
| Entrypoint | `main.go`, `version.go`, `cmd/dementia-xdp/main.go` | Daemon startup, `DEMENTIA_CONFIG`, UAPI, `PR_SET_DUMPABLE`, `DementiaBind` wiring, optional `ephemeral`, XDP/TC loader. |
| WireGuard core | `device/*.go`, `tun/*`, `conn/*`, `ipc/*` | Upstream `wireguard-go` (`Noise_IKpsk2`, TUN, UAPI, timers, `allowedips`, `flowlane.go` inner-flow hashing). `DementiaBind` plugs into `conn.Bind`. |
| DTL core | `dtl/bind.go`, `header.go`, `epoch.go`, `cache.go`, `padding.go`, `fragment.go`, `disguise.go`, `zoo.go` | 16-byte encrypted DTL header, HKDF epoch keys, low-popcount GFW init padding, encrypted UDP fragmentation (`FlagFragment`), 18 protocol disguises, probe defense, reverse cover, batching. |
| Carriers | `dtl/carrier.go`, `carrier_udp.go`, `carrier_tcp.go`, `carrier_http.go`, `udp_batch.go`, `utls_profiles.go` | `Carrier` interface; batch UDP (`sendmmsg`/`recvmmsg`), standalone TLS 1.3, Nginx-first HTTP/HTTPS zoo, `uTLS` profile pool. |
| Shaping & FSM | `dtl/volume.go`, `dtl/paranoid.go`, `dtl/fsm.go`, `dtl/ports.go`, `dtl/multiip.go` | Rate EWMA, `volumeShaper` (burst+pause/VAD), `Paranoid` VoIP/Opus VBR+VAD shaper, adaptive 16-KiB quota FSM, `PortSpec`, Multi-IP hopping & multi-bind. |
| Virtual Clock | `dtl/vrtc.go`, `dtl/nts.go` | Monotonic virtual clock, in-band time-sync (`0x04`/`0x05`), minimum-RTT filter, RFC 8915 NTS bootstrap. |
| Memory & OS | `dtl/securemem_linux.go`, `securemem_other.go`, `mark_*.go`, `sockopt_linux.go` | Off-heap `mmap` + `mlock` + `MADV_DONTDUMP`, `Wipe()`, `SO_MARK`, socket options. |
| eBPF XDP/TC | `bpf/xdp_redirect.c`, `bpf/xdp_redirect.o` | IPv4/IPv6 port multiplexer, 65536-bit bitmap, per-source token bucket, IPv6 extension header walk, `bpf_l4_csum_replace`. |
| Ephemeral & KS | `ephemeral/*`, `control/*`, `session/*`, `tools/killswitch/` | RAM-only temporary WG keys/IPs via UAPI (`SO_BINDTODEVICE`), `nftables` fail-closed kill switch. |
| Audit tooling | `tools/ml_audit/*`, `tools/dpi_audit/*`, `tools/zeek/*`, `tools/dementia_gen.py` | ML benchmarks, GFW Ex1–Ex5 / QUIC Initial audit, Zeek behavioral script, PCAP profile generator. |

### 1.3 Hard Invariants

1. **WireGuard `Noise_IKpsk2` is untouched.**
2. **16-byte DTL header:** `EpochOffset(1) + Flags(1) + RealPayloadLen(2) + NonceSeq(8) + Poly1305 tag(4)` (ChaCha20 + truncated Poly1305; outer mimic header authenticated as AAD and hashed into the nonce).
3. **Epoch receive window `[-1, 0, +1]`** driven by `VirtualClock` (`30–90 s` epochs).
4. **64-bit sliding replay window** (`replay.Filter`) per `(peer, epoch)` on `NonceSeq` before handing packets to WireGuard.
5. **Strict MTU:** inner `MTU = 1280`, outer UDP `≤ 1472 B` (no IP fragmentation).
6. **Panic-free parsing** on untrusted/malformed input (verified with `go test -fuzz` and 20k malformed UDP flood).

---

## 2. Packet Lifecycle

### 2.1 UDP Path (Primary)
1. App writes to `wg0` (`MTU 1280`) → `wireguard-go` encrypts with `Noise_IKpsk2` → calls `DementiaBind.Send`.
2. `Bind.Send` fetches epoch keys via `VirtualClock`. On a new 5-tuple, sends a valid `BuildSessionInit` (`QUIC Initial ≥ 1200 B`, `STUN`, `DTLS ClientHello`) with low-popcount padding (`≤ 3.4` bits/byte for GFW `Ex1`).
3. Subsequent packets use the slot's pinned `Disguise`, empirical `SizeHistogram` / quantiles, and optional `volumeShaper` pacing (`mode = "stealth"`).
4. Packets are batched up to 128 (`sendmmsg` / `WriteBatch` on Linux).
5. Server XDP ingress checks the 65536-bit `port_bitmap` + per-source token bucket, records `(saddr, sport) -> orig_dport`, rewrites `dst_port → 51820`, and updates UDP checksum incrementally.
6. Server `Bind.receive` (`recvmmsg`) authenticates DTL across `[-1, 0, +1]` epochs, checks `replay.Filter`, answers invalid probes with rate-limited `BuildProbeReply`, schedules `reverse_cover_ms` (one compact encrypted `FlagDecoy` if WireGuard doesn't reply within 5 ms), and hands clean WG packets to `wg1`.
7. TC egress rewrites reply `src_port` back to `orig_dport` with valid IPv4/IPv6 checksum.

### 2.2 Nginx-First HTTP/HTTPS Path (TCP Fallback)

```mermaid
sequenceDiagram
    participant W as WireGuard / DementiaBind
    participant HC as HTTPCarrier (client)
    participant N as Nginx :443 (TLS 1.3)
    participant S as HTTPCarrier (server unix)
    participant WG as WireGuard server
    W->>HC: SendTo(DTL packet)
    HC->>HC: prioQueue / bulkQueue -> splitHTTP / gRPC / poll / WS
    HC->>HC: coalescingConn (0.5-2 ms / 512 B)
    HC->>N: TLS 1.3 uTLS (pq_hybrid / chrome_120) + HTTP/2 or H1
    Note over HC,N: Cookie _sid + _st = base64(epoch|nonce|HMAC16)
    N->>S: proxy_pass unix:/run/dementia-http.sock (buffering off)
    S->>S: HMAC window [-1, 0, +1] + replay nonce cache
    alt Authenticated client
        S->>WG: DTL frames -> WireGuard payload
        WG-->>S: reply DTL frames
        S-->>N: SSE / gRPC / WS binary / poll body
        N-->>HC: HTTP response chunks
        HC->>W: deliver to wg0
    else Probe or replay
        S-->>N: HTTP 404 (Nginx site 404 page)
    end
```

- **4 HTTP profiles** rotated across epochs/errors: `splithttp` (`POST /upload` + SSE `GET /api/v1/stream`), `grpc` (full-duplex HTTP/2 `application/grpc`), `poll` (`POST`/`GET` long-poll), and `websocket` (RFC 6455 binary frames).
- **Queue separation:** bounded `prioQueue` (`≤ 256 B`: ICMP, DNS, WG handshakes, RTP, ACKs) strictly prioritized ahead of `bulkQueue` (drop-head, no TCP-over-TCP bufferbloat).
- **RST resilience:** `closeReconnect` rotates HTTP profile and server IP on transport errors without resetting `wg0`.
- **Standalone `TCPCarrier`** remains available as an optional mode (`mode = "standalone"`) with multi-segment/multi-record `readClientHello` and transparent fallback splicing.

### 2.3 Multi-IP Path

```mermaid
flowchart LR
    subgraph CL["Client"]
        SC["slotCounter / epoch / budget"] --> UIP["UDP server IP pool (udp_in)"]
        SC --> TCPP["TCP dial IP pool (tcp_in)"]
    end
    subgraph SRV["Server (multiple IPv4/IPv6)"]
        MB["multiBind: one socket per udp_in IP"]
        RM["replyMap: udp_in[i] -> udp_out[i]"]
        LB["Nginx :443 wildcard"]
        HCS["HTTPCarrier unix socket"]
    end
    TCPP --> LB --> HCS
    UIP --> MB --> RM --> UIP
```

---

## 3. Key Design Decisions & Rejected Alternatives

| Mechanism | Why | Rejected Alternative |
| --- | --- | --- |
| **Untouched `Noise_IKpsk2`** | Proven crypto, standard `wg`/UAPI compatibility | Custom handshake; kernel WG (no userspace DTL) |
| **Nginx-first + 4 HTTP profiles** | Identical `JA3S`/`JARM` to Nginx, native site speed, daemon crash doesn't kill site | Built-in/Python decoy (`BaseHTTP` banner leak); single WebSocket (static signature) |
| **`HelloChrome_120` & compact `pq_hybrid` (1455 B)** | Fits in 1 TCP segment → `nDPI 6.1` `0 risk` | `HelloChrome_133` (~1730 B) splits across 2 segments → triggers `NDPI_TLS_SUSPICIOUS_EXTENSION` |
| **Low-popcount init padding (`≤ 3.4` bits/byte)** | Passes GFW USENIX '23 `Ex1` heuristic | Random init padding triggered up to 38% blocks on `Ex1` |
| **`reverse_cover_ms` (5 ms)** | Eliminates `nDPI Unidirectional Traffic` & Zeek `one_way` | Leaving short hop flows one-way (27% flagged) |
| **Adaptive hopping + `prioQueue`** | Survives 16-KiB UDP quotas without turning all traffic into micro-flows; 0% ping loss under TCP bulk | Permanent 8–11 KiB hopping (strong ML micro-flow signature); single TCP queue (30% ping loss) |
| **Inner `MTU = 1280`** | Prevents fragmentation while carrying QUIC Initial (`≥ 1200 B`) | `MTU = 1100` broke HTTP/3 QUIC (`0/140` requests) |
| **eBPF XDP/TC (65536-bit bitmap + token bucket)** | O(1) arbitrary `PortSpec`, kernel-level flood drop, IPv4+IPv6 | `nftables` DNAT (heavy conntrack, no bitmap/token bucket) |

---

## 4. TOML Configuration Reference

All durations use Go duration syntax (`"80ms"`, `"4m"`). Legacy JSON is also supported.

| Section / Key | Default | Purpose |
| --- | --- | --- |
| `[master] secret_hex` | *(required)* | Shared `MasterSecret` (≥ 16 bytes hex). |
| `[dtl] log_level` | `error` | `none\|error\|info\|debug\|all_debug` (`none` sets `PR_SET_DUMPABLE=0`). |
| `[dtl] protocol_pool` | `strict` | `strict\|gaming_media\|infra_iot\|full_chaos`. |
| `[dtl] probe_defense` / `decoy_burst` / `chaos_traffic` | `false` / `0` / `false` | Active probe replies, pre-handshake decoys, idle chaos traffic. |
| `[dtl] reverse_cover_ms` | `5` (server) | Delay before sending 1 cover decoy on a new 5-tuple (`< 0` disables). |
| `[dtl] source_port_hopping` / `grace_period_ms` | `false` / `2000` | Local UDP port rotation & old-socket read grace period. |
| `[dtl] flow_lanes` | `0` | Optional inner-flow de-multiplexing lanes (`> 0`) for HTTP/TCP carriers. |
| `[dtl.epoch] min_duration_sec` / `max_duration_sec` | `30` / `90` | Floating epoch duration; `drift_offset_sec` (default `0`). |
| `[dtl.hopping] ports` / `mode` / `selection` | `hybrid` / `epoch_deterministic` | `PortSpec`, modes `off\|fixed\|random\|bytes\|hybrid\|epoch`. |
| `[dtl.hopping] adaptive` / `bytes_min..max` / `quota_bytes_min..max` | `true` / `256K..2M` / `8K..11K` | Heavy-tail normal flows + automatic 16-KiB quota contraction & recovery. |
| `[dtl.padding] profiles_file` / `active_profile` / `max_packet_size` | — / — / `1472` | `profiles.db.json` path & outer UDP payload cap. |
| `[dtl.fragment] enabled` / `packet_size` | `false` / `1200` | Encrypted DTL UDP fragmentation (`pkt_len_max ≤ 1242 B` matching benign QUIC). |
| `[dtl.volume_profile] mode` | `stealth` | `stealth` (EWMA profile + `volumeShaper`) or `unlimited`. |
| `[dtl.paranoid] enabled` / `interval_ms` / `jitter_ms` / `packet_size` | `false` / `20` / `0` / `172` | Constant-cadence VoIP shaper (`max_queue_packets=512`, `max_queue_bytes=1 MiB`). |
| `[dtl.paranoid] size_samples` / `vad_enabled` | `[]` / `false` | Empirical Opus VBR frame sizes + 2-state Markov VAD/DTX (`talk_mean_ms=1200`, `silence_mean_ms=800`, `dtx_interval_ms=200`, `dtx_packet_size=64`). |
| `[dtl.vrtc] enabled` / `nts_bootstrap` / `nts_servers` | `false` / `false` / Cloudflare | In-band `VirtualClock` sync + RFC 8915 NTS bootstrap. |
| `[dtl.tcp_fallback] enabled` / `force` / `mode` / `self_sni` | `false` / `false` / `standalone` | `mode = "nginx"` (recommended) or `"standalone"`. |
| `[dtl.tcp_fallback] listen_socket` / `remote_addr` | — | Server `unix:/run/dementia-http.sock`; client `ip:443`. |
| `[dtl.tcp_fallback] utls_profiles` / `utls_spec_file` / `alpn` | `["chrome_120"]` | `pq_hybrid`, `chrome_120`, `firefox_120`, `safari_16`, `edge_106`, `custom`. |
| `[dtl.tcp_fallback] http_profiles` / `cookie_session` / `cookie_auth` | all 4 / `_sid` / `_st` | `splithttp`, `grpc`, `poll`, `websocket`, plus `path_stream/events/upload/ws`. |
| `[dtl.tcp_fallback] session_lifetime_min/max` / `failback_interval` | `0` / `10s` | Idle HTTP rotation & soft UDP failback probe. |
| `[dtl.multi_ip] enabled` / `role` / `udp_in` / `udp_out` / `tcp_in` | `false` | Server IP pool hopping & multi-bind. |
| `[ephemeral] enabled` / `role` / `control_addr` / `pool_cidr` / `max_ttl` | `false` | RAM-only temporary WG keys/IPs via UAPI (`SO_BINDTODEVICE`). |

---

## 5. Summary of Lab Findings & Threat Model

- **What passed on our Double-NAT + CGNAT + DPI Probe lab:** `nDPI 6.1` (`0 risk / 0 WireGuard`), `Suricata 7 + ET Open` (`0 alerts`), `GFW USENIX '23/'25` (`0 blocked`), `Zeek behavioral` (`one_way=0`), `JARM`/`JA3S` identical to Nginx, 16-KiB UDP quota (`PASS`, whereas AmneziaWG stalled at `0 B`), `tc netem` (`5%` loss / `2%` reorder), aggressive CGNAT (`15/20 s` UDP timeout), 140 forged TCP RSTs (reconnect without resetting `wg0`), `MTU 200` ClientHello segmentation + `25%` reorder, replay rejection, and 20k malformed UDP flood (`0` panics).
- **What did NOT beat same-domain supervised ML (and what happened in Open-World / Paranoid tests):**
  - *Same-domain:* `RF`/`GBDT`/`FlowPic` trained directly on clean vs tunnel traffic get `AUC ≈ 0.99–1.00` — the same `1.00` scored by Xray REALITY and Xray XHTTP on the same lab. Feature ablation confirmed redundant multi-family shifts (`metadata-only AUC ≈ 0.51`).
  - *Cross-domain transfer (lab-trained → real VPS & residential benign traffic, 778 TCP / 458 UDP flows):* lab-trained Dementia classifiers hit `33%–92%` FPR at `TPR=99%` (`PPV@1% ≈ 1–2%`), whereas Xray XHTTP's long sparse flows stayed separable at `0%–1.1%` FPR.
  - *Experimental `Paranoid` VoIP shaper (`tc netem delay 20ms 5ms`):* `FlowPic-MLP` drops to `AUC 0.45–0.58` (fixed `172 B`) and `0.63–0.78` (Opus VBR+VAD); Opus VBR `size_samples` + Markov VAD/DTX lowers duration-matched `RF`/`LogReg` cross-session `AUC` from `0.95–0.98` to `0.83 / 0.72` (`GBDT 0.87`).
- **Full list of known flaws, non-goals, and out-of-scope threats (ASN blocklists, CT logs, `p0f`, Go GC transient copies, commercial NGFWs):** see [KNOWN_ISSUES.md](KNOWN_ISSUES.md).
