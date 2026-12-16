# Quickstart (Lab / Testbed Setup)

**Languages:** **English** · [Русский](../ru/QUICKSTART.md)

> If you just need a working daily-driver VPN, use vanilla **WireGuard** or **NetBird**. This guide is for running DementiaVPN on **your own local testbed** (two VMs or a home lab).

---

## Step 1. Build

Requires Go 1.24+ (and `clang`/`llvm` on Linux for the eBPF XDP port multiplexer).

```bash
# Main daemon
go build -o dementia .

# Server-side eBPF XDP/TC port multiplexer (Linux only)
clang -O2 -g -target bpf -c bpf/xdp_redirect.c -o bpf/xdp_redirect.o
go build -o dementia-xdp ./cmd/dementia-xdp

# Verify build & race tests
go vet ./...
go test ./... -race -count=1
```

---

## Step 2. Generate Keys

You need standard WireGuard keypairs (one for server, one for client) plus **one shared `MasterSecret`** for DTL epochs:

```bash
# Standard WireGuard keys (wireguard-tools)
wg genkey | tee server.key | wg pubkey > server.pub
wg genkey | tee client.key | wg pubkey > client.pub

# Shared MasterSecret (32 bytes hex — identical in server.toml and client.toml)
openssl rand -hex 32
```

---

## Step 3. Minimal Run (UDP Only)

Start with a basic UDP tunnel to confirm routing and keys match.

**Server (`/etc/dementia/server.toml`):**
```toml
[master]
secret_hex = "PASTE_64_HEX_CHARS_HERE"

[dtl]
log_level = "info"          # use "none" for silent mode + PR_SET_DUMPABLE=0
protocol_pool = "strict"
probe_defense = true
reverse_cover_ms = 5

[dtl.epoch]
min_duration_sec = 30
max_duration_sec = 90

[dtl.vrtc]
enabled = true
```

**Client (`/etc/dementia/client.toml`):**
```toml
[master]
secret_hex = "SAME_64_HEX_SECRET"

[dtl]
log_level = "info"
protocol_pool = "strict"
decoy_burst = 2
source_port_hopping = true

[dtl.epoch]
min_duration_sec = 30
max_duration_sec = 90

[dtl.hopping]
enabled = true
ports = "443,20000-50000"
mode = "hybrid"
selection = "epoch_deterministic"
adaptive = true

[dtl.vrtc]
enabled = true
```

**Start on Server:**
```bash
# 1. eBPF XDP/TC port multiplexer (replace eth0 with your external NIC)
sudo ./dementia-xdp -iface eth0 -ports "443,20000-50000" -target 51820 &

# 2. DementiaVPN daemon
sudo DEMENTIA_CONFIG=/etc/dementia/server.toml ./dementia -f wg1 &

# 3. Standard WireGuard interface + peer via wg(8)
sudo ip addr add 10.200.0.1/24 dev wg1
sudo ip link set wg1 mtu 1280 up
sudo wg set wg1 listen-port 51820 private-key ./server.key \
    peer "$(cat client.pub)" allowed-ips 10.200.0.2/32

# 4. Forwarding + TCP MSS clamping (mandatory to avoid outer UDP fragmentation!)
sudo sysctl -w net.ipv4.ip_forward=1
sudo nft add table inet dementia_fwd
sudo nft add chain inet dementia_fwd forward '{ type filter hook forward priority 0; policy accept; }'
sudo nft add rule inet dementia_fwd forward tcp flags syn tcp option maxseg size set rt mtu
```

**Start on Client:**
```bash
sudo DEMENTIA_CONFIG=/etc/dementia/client.toml ./dementia -f wg0 &
sudo ip addr add 10.200.0.2/24 dev wg0
sudo ip link set wg0 mtu 1280 up
sudo wg set wg0 private-key ./client.key \
    peer "$(cat server.pub)" endpoint <SERVER_IP>:51820 allowed-ips 10.200.0.1/32

ping -c 5 10.200.0.1
```

---

## Step 4. Nginx-First HTTP/HTTPS Fallback

To test TCP/HTTPS fallback when UDP is blocked:
- Ports `:80` and `:443` **always remain owned by Nginx** (or Caddy/Apache) on your main domain; built-in or Python decoy servers are not supported.
- Add to `/etc/dementia/server.toml`:

```toml
[dtl.tcp_fallback]
enabled = true
mode = "nginx"
self_sni = "your-domain.example"
listen_socket = "unix:/run/dementia-http.sock"
http_profiles = ["splithttp", "grpc", "poll", "websocket"]
cookie_session = "_sid"
cookie_auth = "_st"
```

- Inside your Nginx `server { server_name your-domain.example; listen 443 ssl http2; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519; ... }`:

```nginx
location ~ ^/(api/v1/stream|events|upload|ws)$ {
    proxy_pass http://unix:/run/dementia-http.sock;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 3600s;
    proxy_intercept_errors on;
    error_page 404 = /404.html;
}
```

- Add to `/etc/dementia/client.toml`:

```toml
[dtl.tcp_fallback]
enabled = true
mode = "nginx"
self_sni = "your-domain.example"
remote_addr = "<SERVER_IP>:443"
utls_profiles = ["pq_hybrid", "chrome_120"]
alpn = ["h2", "http/1.1"]
http_profiles = ["splithttp", "grpc", "poll", "websocket"]
cookie_session = "_sid"
cookie_auth = "_st"
failback_interval = "10s"
failback_timeout = "2s"
```

Verify: `curl https://your-domain.example/` serves your real site even when `dementia` is stopped; `curl https://your-domain.example/api/v1/stream` without valid auth cookies returns your site's normal `404`.

---

## Step 5. Optional Kill Switch (Client)

```bash
sudo ./tools/killswitch/dementia-killswitch.sh start <SERVER_IP>
# Disable:
sudo ./tools/killswitch/dementia-killswitch.sh stop
```

---

## Common First-Run Issues

- **No handshake:** check that `secret_hex` matches on both sides, clocks are within ±60 s (or enable `[dtl.vrtc] nts_bootstrap = true`), and `dementia-xdp` is attached to the server's external NIC.
- **Large responses stall inside the tunnel:** ensure `mtu 1280` on `wg0`/`wg1` and TCP MSS clamping on the server.
- **Nginx returns `502 Bad Gateway`:** check UNIX socket permissions on `/run/dementia-http.sock` so the Nginx worker user (`www-data`) can read/write it.
- Full TOML reference: [ARCHITECTURE.md](ARCHITECTURE.md#4-toml-configuration-reference).
