# Быстрый старт (тестовый стенд)

> Если вам нужен просто рабочий VPN без экспериментов — используйте обычный **WireGuard** или **NetBird**. Эта инструкция рассчитана на запуск DementiaVPN на **собственном тестовом стенде** (две VM/машины или домашняя лаборатория).

---

## Шаг 1. Сборка

Требуется Go 1.24+ (на сервере с XDP дополнительно `clang` и `llvm`).

```bash
# Основной демон
go build -o dementia .

# Серверный eBPF XDP/TC мультиплексор (только Linux)
clang -O2 -g -target bpf -c bpf/xdp_redirect.c -o bpf/xdp_redirect.o
go build -o dementia-xdp ./cmd/dementia-xdp

# Проверка, что всё собралось и тесты проходят
go vet ./...
go test ./... -race -count=1
```

---

## Шаг 2. Генерация ключей

Нужны обычные ключи WireGuard (по паре на сервер и клиент) и **один общий `MasterSecret`** для DTL-эпох:

```bash
# Ключи WireGuard (стандартный пакет wireguard-tools)
wg genkey | tee server.key | wg pubkey > server.pub
wg genkey | tee client.key | wg pubkey > client.pub

# Общий MasterSecret (32 байта hex — одинаковый в server.toml и client.toml)
openssl rand -hex 32
```

---

## Шаг 3. Минимальный запуск (только UDP, без Nginx)

Начните с простого UDP-туннеля, чтобы убедиться, что маршрутизация и ключи сходятся.

**Сервер (`/etc/dementia/server.toml`):**
```toml
[master]
secret_hex = "ВСТАВЬТЕ_64_HEX_СИМВОЛА"

[dtl]
log_level = "info"          # для отладки; в тихом режиме — "none"
protocol_pool = "strict"
probe_defense = true
reverse_cover_ms = 5

[dtl.epoch]
min_duration_sec = 30
max_duration_sec = 90

[dtl.vrtc]
enabled = true
```

**Клиент (`/etc/dementia/client.toml`):**
```toml
[master]
secret_hex = "ТОТ_ЖЕ_64_HEX_СЕКРЕТ"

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

**Запуск на сервере:**
```bash
# 1. XDP-мультиплексор портов (eth0 замените на ваш внешний интерфейс)
sudo ./dementia-xdp -iface eth0 -ports "443,20000-50000" -target 51820 &

# 2. Демон DementiaVPN
sudo DEMENTIA_CONFIG=/etc/dementia/server.toml ./dementia -f wg1 &

# 3. Штатная настройка интерфейса и пира через wg
sudo ip addr add 10.200.0.1/24 dev wg1
sudo ip link set wg1 mtu 1280 up
sudo wg set wg1 listen-port 51820 private-key ./server.key \
    peer "$(cat client.pub)" allowed-ips 10.200.0.2/32

# 4. Форвардинг + MSS clamping (обязательно, чтобы не было IP-фрагментации!)
sudo sysctl -w net.ipv4.ip_forward=1
sudo nft add table inet dementia_fwd
sudo nft add chain inet dementia_fwd forward '{ type filter hook forward priority 0; policy accept; }'
sudo nft add rule inet dementia_fwd forward tcp flags syn tcp option maxseg size set rt mtu
```

**Запуск на клиенте:**
```bash
sudo DEMENTIA_CONFIG=/etc/dementia/client.toml ./dementia -f wg0 &
sudo ip addr add 10.200.0.2/24 dev wg0
sudo ip link set wg0 mtu 1280 up
sudo wg set wg0 private-key ./client.key \
    peer "$(cat server.pub)" endpoint <SERVER_IP>:51820 allowed-ips 10.200.0.1/32

# Проверка связи
ping -c 5 10.200.0.1
```

---

## Шаг 4. Подключение Nginx-first HTTP/HTTPS fallback

Если нужно протестировать TCP/HTTPS fallback при блокировке UDP:
- Порты `:80` и `:443` **всегда остаются за Nginx** (или Caddy/Apache) на вашем основном домене; встроенные/Python заглушки не поддерживаются.
- В `/etc/dementia/server.toml` добавьте:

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

- В конфиг Nginx вашего сайта (`server_name your-domain.example;` на `:443 ssl http2`, `ssl_protocols TLSv1.3;`, `ssl_ecdh_curve X25519MLKEM768:X25519;`) добавьте блок:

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

- В `/etc/dementia/client.toml` добавьте:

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

Проверка: обычный `curl https://your-domain.example/` отдаёт ваш сайт даже при остановленном `dementia`, а `curl https://your-domain.example/api/v1/stream` без cookie возвращает обычный `404` сайта.

---

## Шаг 5. Опциональный Kill Switch (клиент)

Чтобы при падении демона трафик стенда не утёк в открытый интерфейс:

```bash
sudo ./tools/killswitch/dementia-killswitch.sh start <SERVER_IP>
# Выключить:
sudo ./tools/killswitch/dementia-killswitch.sh stop
```

---

## Типовые проблемы при первом запуске

- **Нет рукопожатия:** проверьте, что `secret_hex` одинаковый на обеих сторонах, часы не расходятся сильнее ±60 с (или включите `[dtl.vrtc] nts_bootstrap = true`), а `dementia-xdp` повешен именно на внешний интерфейс сервера.
- **Интернет через туннель «висит» на больших ответах:** проверьте `mtu 1280` на `wg0`/`wg1` и правило TCP MSS clamping на сервере.
- **Nginx отдаёт `502 Bad Gateway` на пути туннеля:** проверьте права на `/run/dementia-http.sock` (пользователь Nginx `www-data` должен иметь доступ на чтение/запись к сокету).
- **Все параметры TOML** подробно описаны в [ARCHITECTURE.md](../ARCHITECTURE.md#4-справочник-конфигурации-toml).
