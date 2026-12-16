# DementiaVPN — инженерная документация по архитектуре

> [!WARNING]
> **Статус:** экспериментальный исследовательский прототип в тестовом режиме, созданный в первую очередь **для тестовых стендов и изучения работы DPI-систем**. Не используйте его как первый или основной VPN (для этого лучше ванильный WireGuard или NetBird). Криптоядро WireGuard (`Noise_IKpsk2`) не менялось, но DTL-слой не проходил независимого аудита. Все лабораторные цифры ниже сняты на одном изолированном Proxmox-стенде — относитесь к ним как к ориентирам, а не к гарантиям.
>
> См. также: [README (RU)](../../README.ru.md) · [English Architecture](../en/ARCHITECTURE.md) · [Быстрый старт](QUICKSTART.md) · [Работа с PCAP и профилями](PCAP_AND_PROFILES.md) · [Известные косяки и ограничения](KNOWN_ISSUES.md).

Документ описывает **что**, **с чем**, **почему** и **для чего** соединено в DementiaVPN: сквозную архитектуру, пошаговый путь пакета для всех транспортов, обоснование каждого механизма и отвергнутые альтернативы, полный справочник TOML-конфигурации, сводку лабораторных экспериментов и честную модель угроз.

---

## 1. Сквозная архитектура и карта модулей

### 1.1 Общая схема

```mermaid
flowchart TB
    subgraph APP["Приложение и пользовательский трафик"]
        A1["TCP/UDP приложения"]
        A2["TUN wg0 / wg1 (MTU 1280)"]
    end

    subgraph WG["wireguard-go (device/) — Noise_IKpsk2 не изменён"]
        W1["Noise_IKpsk2 handshake + transport"]
        W2["allowedips / peer / timers / UAPI"]
        W3["conn.Bind interface"]
    end

    subgraph DTL["DementiaBind (dtl/)"]
        E["EpochEngine: HKDF epoch keys + locked mmap secret"]
        C["VirtualClock + NTS (RFC 8915 bootstrap)"]
        S["Disguise zoo + padding (QUIC/STUN/DTLS/DNS/NTP/RTP)"]
        SH["volumeShaper + volumeProfiles (rate EWMA / size_histogram)"]
        B["Bind.Send / receive: batch 128, replay, probe defense, reverse cover, adaptive hopping"]
        F["FSM: linkMetrics + quota FSM"]
    end

    subgraph CAR["Carrier implementations (dtl/carrier_*.go)"]
        U["UDPCarrier: sendmmsg/recvmmsg, hopper, multiBind"]
        T["TCPCarrier standalone: TLS 1.3 + ClientHello HMAC + fallback splice"]
        H["HTTPCarrier Nginx-first: splitHTTP/gRPC/poll/WebSocket + uTLS zoo"]
        D["dualCarrier: UDP + stream, маршрут ответа по последнему валидному пакету"]
    end

    subgraph KERN["Ядро Linux"]
        X["XDP ingress: 65536-bit port bitmap, token bucket; TC egress: reverse port rewrite + csum"]
    end

    subgraph EDGE["Сервер: Nginx + демон"]
        N["Nginx :80/:443 TLS 1.3 (основной сайт, JA3S/JARM обычного Nginx)"]
        P["unix:/run/dementia-http.sock или TCP 127.0.0.1:8443"]
    end

    subgraph AUX["Вспомогательные подсистемы"]
        CO["control/: in-tunnel UDP request/release ephemeral"]
        EP["ephemeral/: UAPI peer manager, key/IP pool + reaper"]
        SE["session/: client switch + key/address restore"]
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
    KS -. "защищает выход" .-> WG
```

### 1.2 Карта кода

| Модуль | Файлы | Назначение |
| --- | --- | --- |
| Точка входа | `main.go`, `version.go`, `cmd/dementia-xdp/main.go` | Запуск userspace WireGuard-совместимого демона, чтение `DEMENTIA_CONFIG`, UAPI, `PR_SET_DUMPABLE`, сборка `DementiaBind`, опциональный `ephemeral`, загрузчик XDP/TC. |
| WireGuard-ядро | `device/*.go`, `tun/*`, `conn/*`, `ipc/*` | Оригинальный `wireguard-go`: `Noise_IKpsk2`, handshake/transport, TUN, UAPI, таймеры, `allowedips`, а также `flowlane.go` (хэширование внутренних потоков). В `Bind` подставляется `DementiaBind`. |
| DTL-биндинг | `dtl/bind.go`, `dtl/header.go`, `dtl/epoch.go`, `dtl/cache.go`, `dtl/padding.go`, `dtl/fragment.go`, `dtl/disguise.go`, `dtl/zoo.go` | Шифрование DTL-заголовка, эпохи/ключи HKDF, low-popcount GFW padding, шифрованная UDP-фрагментация (`FlagFragment`), протокольный зоопарк, probe defense, reverse cover, батчи, ротации. |
| Транспорты | `dtl/carrier.go`, `carrier_udp.go`, `carrier_tcp.go`, `carrier_http.go`, `udp_batch.go`, `utls_profiles.go` | Интерфейс `Carrier`; UDP (`sendmmsg`/`recvmmsg`, hopper, `multiBind`); standalone TLS 1.3; Nginx-first HTTP/HTTPS-зоопарк; `uTLS`-профили и адаптер `ConnectionState`. |
| Volume / шейпинг | `dtl/volume.go`, `dtl/paranoid.go`, `dtl/volume_test.go`, `dtl/paranoid_test.go` | EWMA скорости, выбор профиля по объёму, `volumeShaper`, `Paranoid` VoIP/Opus VBR+VAD шейпер, эмпирическая `SizeHistogram`. |
| FSM / адаптивная квота | `dtl/fsm.go`, `dtl/adaptive_test.go` | `linkMetrics` (loss EWMA, latency spike), адаптивная byte-budget квота `8–15 KiB`, расширение/backoff, stall-watchdog, emergency rotate. |
| VirtualClock / VRTC / NTS | `dtl/vrtc.go`, `dtl/nts.go`, `dtl/vrtc_test.go`, `dtl/nts_test.go` | Монотонный виртуальный wall-clock, in-band time-sync флаги (`0x04`/`0x05`), minimum-RTT фильтр, RFC 8915 NTS-KE/NTP bootstrap без правки системных часов. |
| Multi-IP | `dtl/multiip.go`, `dtl/multiip_test.go` | Клиентский пул IP для UDP/TCP, серверный `udp_in`/`udp_out` mapping, `slotCounter`. |
| Порт-хопинг | `dtl/ports.go`, `dtl/ports_test.go` | `PortSpec`, `HoppingSchedule`, lognormal/heavy-tail бюджеты, prewarm/rotate. |
| Память и форензика | `dtl/securemem_linux.go`, `securemem_other.go`, `dtl/mark_*.go`, `dtl/sockopt_linux.go` | Off-heap `mmap` + `mlock` + `MADV_DONTDUMP`, `Wipe()`, `SO_MARK`, Linux socket opts. |
| XDP/TC eBPF | `bpf/xdp_redirect.c`, `cmd/dementia-xdp/main.go`, `bpf/xdp_redirect.o` | Симметричный порт-мультиплексор IPv4/IPv6: XDP ingress rewrite `dst_port`, TC egress rewrite `src_port`, 65536-битный bitmap портов, token bucket, инкрементальный checksum. |
| Эфемерные сессии | `ephemeral/*.go`, `control/*.go`, `session/*.go` | Выдача временных WG-ключей/адресов по аутентифицированному in-tunnel control-каналу, UAPI-переключение и восстановление. |
| Kill switch | `tools/killswitch/dementia-killswitch.sh` | Fail-closed `nftables` output policy drop с allow для `lo`, `wg0`, IP сервера и DHCP. |
| Аудит и генерация | `tools/ml_audit/*`, `tools/dpi_audit/*`, `tools/zeek/*`, `tools/dementia_gen.py` | ML-бенчмарк, GFW Ex1–Ex5 / QUIC Initial аудит, Zeek behavioral скрипт, генератор `profiles.db.json` из PCAP. |

### 1.3 Жёсткие инварианты

1. **`Noise_IKpsk2` не тронут.** Все файлы криптоядра `wireguard-go` (`device/noise-protocol.go`, `noise-helpers.go`, `peers`, `allowedips`, UAPI) сохранены без изменений.
2. **Внешний DTL-заголовок (16 байт):** `EpochOffset(1) + Flags(1) + RealPayloadLen(2) + NonceSeq(8) + Poly1305 tag(4)`. Шифруется `ChaCha20` + усечённый `Poly1305` (внешний заголовок мимикрии аутентифицируется как AAD и задаёт nonce через SHA-256).
3. **Эпохи и окно приёма:** детерминированное расписание от `MasterSecret` и `VirtualClock` (длительность `30–90 с`), `HKDF-SHA256` выводит `HeaderKey`, `ActivePort`, `MimicProfileID`, `PadSeed`. Сервер держит окно приёма `[-1, 0, +1]`.
4. **Защита от Replay:** 64-битное скользящее окно `replay.Filter` на пару `(peer addr, epoch)` по монотонному `NonceSeq` до передачи в WireGuard.
5. **Строгий MTU:** внутренний `MTU = 1280`, внешний UDP `≤ 1472 B` (исключает IP-фрагментацию).
6. **Отказоустойчивость парсинга:** любой битый или чужой пакет не вызывает панику или утечку памяти (подтверждено `go test -fuzz` и 20 000 битых UDP-пакетов на стенде).

---

## 2. Пошаговый путь пакета

### 2.1 Основной UDP-путь (клиент ↔ XDP/TC ↔ сервер)

1. Приложение пишет в TUN `wg0` (`MTU 1280`). Ядро `wireguard-go` шифрует IP-пакет в WireGuard-сообщение и вызывает `DementiaBind.Send(bufs, endpoint)`.
2. `Bind.Send` получает текущие ключи эпохи из `keyCache.currentKeys(b.now())` (используя `VirtualClock`, а не системные часы). При смене эпохи активируется заранее прогретый сокет (`carrier.Activate()`).
3. На первом пакете нового 5-tuple (`initPending = true`) отправляется валидный `BuildSessionInit` (например, `QUIC Initial ≥ 1200 B`, `STUN Binding Request` или `DTLS ClientHello`) с low-popcount паддингом под GFW `Ex1`.
4. Для данных выбирается зафиксированный за слотом `Disguise` и целевой размер из `SizeHistogram` / квантилей `profiles.db.json`. В режиме `stealth` `volumeShaper` добавляет burst+pause / VAD-DTX паузу.
5. `seal()` собирает `[OuterMimicHeader][EncryptedDTLHeader 16B][WG Payload][Padding]` и кладёт пакет в батч до 128 штук (`conn.IdealBatchSize = 128`).
6. `UDPCarrier.SendBatch` отправляет батч через `sendmmsg` (`golang.org/x/net/ipv4|ipv6`, на не-Linux — fallback на одиночные `WriteTo`).
7. На сервере `dementia-xdp` (XDP ingress) проверяет 65536-битный `port_bitmap`, применяет per-source token bucket (`rate_limit` / `rate_limit6`), сохраняет `(saddr, sport) -> orig_dst_port` в LRU-карту и переписывает `dst_port → 51820` с инкрементальным пересчётом checksum (`bpf_l4_csum_replace`).
8. Серверный `Bind.receive` читает батч через `recvmmsg`, пробует окно эпох `[-1, 0, +1]` и пул `Disguise`, проверяет `AuthTag` и `replay.Filter`:
   - невалидный пакет → rate-limited ответ-конфабуляция (`BuildProbeReply`: `QUIC Version Negotiation`, `STUN Binding Error`, `DTLS HelloVerifyRequest`, `DNS REFUSED`);
   - валидный пакет → обновляет маршрут пира, планирует `reverse_cover_ms` (если за 5 мс ядро WG не ответит в этот 5-tuple, сервер пошлёт один компактный зашифрованный `FlagDecoy`) и отдаёт чистый WG-пакет в `wg1`.
9. На обратном пути TC egress переписывает `src_port` ответа обратно на исходный `orig_dst_port` и обновляет UDP checksum (корректно для IPv4 и IPv6).

### 2.2 Nginx-first HTTP/HTTPS путь (TCP fallback)

Порты `:80` и `:443` принадлежат **только Nginx**, который терминирует TLS 1.3 своим сертификатом и отдаёт обычный сайт. На локальный `unix:/run/dementia-http.sock` проксируются только whitelisted пути.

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
    HC->>N: TLS 1.3 uTLS (pq_hybrid / chrome_120) + HTTP/2 или H1
    Note over HC,N: Cookie _sid + _st = base64(epoch|nonce|HMAC16)
    N->>S: proxy_pass unix:/run/dementia-http.sock (buffering off)
    S->>S: HMAC в окне [-1, 0, +1] + replay nonce cache
    alt Валидный клиент
        S->>WG: DTL frames -> WireGuard payload
        WG-->>S: ответные DTL frames
        S-->>N: SSE / gRPC / WS binary / poll body
        N-->>HC: HTTP response chunks
        HC->>W: доставка в wg0
    else Чужой запрос или replay
        S-->>N: HTTP 404 (страница 404 сайта Nginx)
    end
```

**Четыре профиля HTTP-зоопарка (`dtl/carrier_http.go`):**
1. **`splithttp`** — раздельные downstream SSE (`GET /api/v1/stream`, `text/event-stream`) и upstream streaming `POST /upload`.
2. **`grpc`** — full-duplex HTTP/2 `POST /api/v1/stream` (`Content-Type: application/grpc`, 5-байтный length-prefix).
3. **`poll`** — батчевые `POST /upload?mode=poll` + `GET /events?mode=poll` (long-poll до 500 мс).
4. **`websocket`** — RFC 6455 Upgrade `GET /ws`, маскированные бинарные кадры в один `write`.

**Защита от TCP-over-TCP и устойчивость к RST:**
- Раздельные ограниченные очереди `prioQueue` (`≤ 256 Б`: ICMP, DNS, WG handshake/keepalive, RTP, ACK) и `bulkQueue` с политикой `drop-head` (без бесконечного буфера).
- `coalescingConn` сливает мелкие encrypted TLS-записи (`0.5–2 мс` или `512 Б`), снижая количество мелких TCP PSH-сегментов.
- Перед idle-закрытием клиент запрашивает хвостовые контрольные записи (`tcpFrameTailRequest`), а при обрыве/RST (`closeReconnect`) мгновенно переключает профиль и IP из пула без сброса `wg0`.
- Standalone `TCPCarrier` (прямой TLS 1.3 с `SessionID` HMAC и прозрачным splice на `fallback_addr` / `fallback_unix`) сохранён как опциональный режим для выделенных IP без веб-сервера; его `readClientHello` поддерживает произвольную TCP-сегментацию и multi-record `ClientHello`.

### 2.3 Multi-IP путь (UDP + TCP)

```mermaid
flowchart LR
    subgraph CL["Клиент"]
        SC["slotCounter / epoch / budget"] --> UIP["UDP пул IP (udp_in)"]
        SC --> TCPP["TCP пул IP (tcp_in)"]
    end
    subgraph SRV["Сервер (несколько IPv4/IPv6)"]
        MB["multiBind: сокет на каждый udp_in IP"]
        RM["replyMap: udp_in[i] -> udp_out[i]"]
        LB["Nginx :443 wildcard"]
        HCS["HTTPCarrier unix socket"]
    end
    TCPP --> LB --> HCS
    UIP --> MB --> RM --> UIP
```

- Клиент ротирует целевой IP по пулу `udp_in` / `tcp_in` (на 4 IP доля одного адреса падает с `1.00` до **`0.26`**).
- Сервер поддерживает `udp_in -> udp_out` асимметрию (`TestUDPCarrierMultiBindAsymmetric`), однако через строгий Double-NAT/CGNAT conntrack требуется `udp_out = udp_in` (иначе NAT не сопоставит ответ с другого IP). Для TCP `tcp_out` зарезервирован.

---

## 3. Ключевые инженерные решения и отвергнутые альтернативы

| Механизм | Зачем нужен | Почему реализовано именно так | Что пробовали / отвергли |
| --- | --- | --- | --- |
| **Нетронутый `Noise_IKpsk2`** | Надёжная криптография и совместимость с `wg`/UAPI | Вся обфускация вынесена в `conn.Bind` | Самописный handshake (требует криптоаудита), kernel WG (нет userspace DTL) |
| **Nginx-first + HTTP-зоопарк** | Неотличимые `JA3S`/`JARM`, нативная скорость сайта, отказ `dementia` не роняет сайт | Nginx на `:80/:443`, `dementia` на `unix:` с 4 профилями (`splithttp`, `grpc`, `poll`, `websocket`) | Встроенный Python decoy (`Server: BaseHTTP` — мгновенная улика); один WebSocket (статичная сигнатура) |
| **`HelloChrome_120` и компактный `pq_hybrid`** | Прохождение `nDPI 6.1` с `0 risk` | `HelloChrome_120` (~517 Б) и компактный `pq_hybrid` (`X25519MLKEM768`, **1455 Б** = 1 TCP-сегмент) | `HelloChrome_133` (~1730 Б) резался на 2 TCP-сегмента и вызывал `NDPI_TLS_SUSPICIOUS_EXTENSION` |
| **Low-popcount init padding** | Обход детектора GFW USENIX '23 (`Ex1`, порог `≤ 3.4` бит/байт) | `FillLowPopcountPadding` + `ClampPopcountForExemption` только на `init=true` | Случайный padding блокировал до 38% init-потоков на GFW `Ex1` |
| **`reverse_cover_ms` (5 мс)** | Устранение `nDPI Unidirectional Traffic` и Zeek `one_way` | Один компактный зашифрованный `FlagDecoy` в новый 5-tuple, если WG не ответил за 5 мс | Без него 27% (621/2298) коротких hop-потоков помечались как односторонние |
| **Адаптивный hopping + `prioQueue`** | Пробой 16-KiB квоты без превращения всего трафика в 59-мкс микро-потоки + 0% потерь пингов | В норме `256 KiB–2 MiB` (lognormal), при сталле в `12–32 KiB` сжатие до `8–11 KiB`; в TCP отдельная `prioQueue ≤ 256 Б` | Постоянный 8–11 KiB hopping давал сильную ML IAT-сигнатуру; общая очередь в TCP теряла 30% пингов под bulk |
| **Внутренний `MTU = 1280`** | Исключение IP-фрагментации + вмещение QUIC Initial (`≥ 1200 B`) | 1280 + WG/DTL/disguise ≤ 1472 B | Попытка снизить MTU до `1100` сломала HTTP/3 QUIC (`0/140` запросов) |
| **Off-heap `mmap` + `mlock` + `MADV_DONTDUMP`** | Защита `MasterSecret` и `keyCache` от swap и core dump | `dtl/securemem_linux.go`, `PR_SET_DUMPABLE=0`, `log_level = none`, `Bind.Wipe()` | Обычная куча Go (GC сканирует/копирует); честно отмечено, что transient-копии на стеке в Go остаются |
| **eBPF XDP/TC (65536-бит bitmap + token bucket)** | Мультиплексирование 30k портов + защита от UDP-флуда в ядре, IPv4 и IPv6 | O(1) lookup по 8-КБ карте, `rate_limit`/`rate_limit6`, `bpf_l4_csum_replace`, обход до 4 IPv6 extension headers | `nftables` DNAT (дорогой conntrack, нет произвольного bitmap/token bucket) |

---

## 4. Справочник конфигурации TOML

Формат определяется по расширению `.toml` (legacy JSON поддержан для совместимости). Все длительности — строки Go (`"80ms"`, `"4m"`).

### 4.1 `[master]` и `[dtl]`

| Параметр | Тип | Дефолт | Назначение |
| --- | --- | --- | --- |
| `[master] secret_hex` | hex string | *(обязателен)* | Общий `MasterSecret` (≥ 16 байт, одинаков на клиенте и сервере). |
| `log_level` | `none\|error\|info\|debug\|all_debug` | `error` | `none` — полная тишина + `PR_SET_DUMPABLE=0`. |
| `protocol_pool` | `strict\|gaming_media\|infra_iot\|full_chaos` | `strict` | Пул `Disguise` (`strict` = QUIC/STUN/DNS/NTP; `gaming_media` включает `DTLS`/`RTP`). |
| `probe_defense` | bool | `false` | Отвечать на чужие UDP-пакеты валидными конфабуляциями (с rate-limit 10/s). |
| `decoy_burst` | int | `0` | Количество компактных decoy перед WG handshake initiation. |
| `chaos_traffic` | bool | `false` | Фоновые приманки в простое по логнормальному расписанию. |
| `reverse_cover_ms` | int | `5` (server) | Задержка cover-ответа на новый 5-tuple (`< 0` отключает). |
| `source_port_hopping` | bool | `false` | Смена локального UDP source-порта при ротациях. |
| `flow_lanes` | int | `0` | Опциональная демультиплексизация внутренних потоков (`> 0`) в HTTP/TCP. |
| `stall_timeout_ms` / `stall_bytes` | int | `3000` / `8192` | Пороги детекта сталла для экстренной ротации / квоты. |
| `grace_period_ms` | int | `2000` | Сколько старый сокет дочитывает пакеты после ротации. |

### 4.2 `[dtl.epoch]`, `[dtl.hopping]`, `[dtl.padding]`, `[dtl.volume_profile]`

| Секция / параметр | Дефолт | Назначение |
| --- | --- | --- |
| `[dtl.epoch] min_duration_sec` / `max_duration_sec` | `30` / `90` | Плавающая длительность эпохи. |
| `[dtl.epoch] drift_offset_sec` | `0` | Ручная компенсация известного сдвига часов. |
| `[dtl.hopping] ports` | из `base_port`/`port_span` | `PortSpec`, например `"443,1024-2048,20000-50000"`. |
| `[dtl.hopping] mode` / `selection` | `hybrid` / `epoch_deterministic` | Режимы: `off\|fixed\|random\|bytes\|hybrid\|epoch`; выбор: `random\|round_robin\|epoch_deterministic`. |
| `[dtl.hopping] adaptive` | `true` | Тяжелохвостые нормальные потоки (`256 KiB–2 MiB`, `15–60 s`) + автосжатие при квоте. |
| `[dtl.hopping] quota_bytes_min` / `quota_bytes_max` | `8192` / `11264` | Бюджет в режиме обнаруженной 16-KiB квоты. |
| `[dtl.hopping] quota_trigger_min` / `quota_trigger_max` | `12288` / `32768` | Окно байт, в котором stall трактуется как квота. |
| `[dtl.hopping] quota_recover_after` | `4` | Число успешных ротаций до попытки расширения квоты. |
| `[dtl.padding] profiles_file` / `active_profile` | — | Путь к `profiles.db.json` (из `tools/dementia_gen.py`) и профиль по умолчанию. |
| `[dtl.padding] max_packet_size` | `1472` | Жёсткий потолок внешнего UDP payload. |
| `[dtl.fragment] enabled` / `packet_size` | `false` / `1200` | Шифрованная DTL-фрагментация UDP (`wire pkt_len_max ≤ 1242 B`, как у QUIC). |
| `[dtl.volume_profile] mode` | `stealth` | `stealth` — EWMA-выбор профиля + `volumeShaper`; `unlimited` — без шейпера (с предупреждением). |
| `[dtl.paranoid] enabled` / `interval_ms` / `jitter_ms` / `packet_size` | `false` / `20` / `0` / `172` | VoIP-шейпер с постоянным расписанием (`max_queue_packets=512`, `max_queue_bytes=1 MiB`). |
| `[dtl.paranoid] size_samples` / `vad_enabled` | `[]` / `false` | Эмпирический Opus VBR + 2-state Markov VAD/DTX (`talk_mean_ms=1200`, `silence_mean_ms=800`, `dtx_interval_ms=200`, `dtx_packet_size=64`). |

### 4.3 `[dtl.vrtc]`, `[dtl.tcp_fallback]`, `[dtl.multi_ip]`, `[ephemeral]`

| Секция / параметр | Дефолт | Назначение |
| --- | --- | --- |
| `[dtl.vrtc] enabled` | `false` | In-band синхронизация `VirtualClock` (`sync_interval_min/max` `4m`/`12m`, `rtt_window_size=8`, `max_slew_step=50ms`). |
| `[dtl.vrtc] nts_bootstrap` / `nts_servers` | `false` / `time.cloudflare.com:4460` | RFC 8915 NTS-KE + AEAD NTP при старте (не трогает системные часы). |
| `[dtl.tcp_fallback] enabled` / `force` / `mode` | `false` / `false` / `standalone` | `mode = "nginx"` (основной Nginx-first) или `"standalone"`. |
| `[dtl.tcp_fallback] self_sni` | *(обязателен)* | Строго собственный домен сервера (совпадает с Nginx/сертификатом). |
| `[dtl.tcp_fallback] listen_socket` / `remote_addr` | — | Сервер: `unix:/run/dementia-http.sock`; клиент: `ip:443`. |
| `[dtl.tcp_fallback] utls_profiles` / `utls_spec_file` | `["chrome_120"]` | `pq_hybrid`, `chrome_120`, `firefox_120`, `safari_16`, `edge_106`, `custom`. |
| `[dtl.tcp_fallback] http_profiles` / `alpn` | все 4 / `["h2","http/1.1"]` | Пул `splithttp`, `grpc`, `poll`, `websocket`. |
| `[dtl.tcp_fallback] cookie_session` / `cookie_auth` | `_sid` / `_st` | Настраиваемые нейтральные имена cookie; пути `path_stream/events/upload/ws`. |
| `[dtl.tcp_fallback] session_lifetime_min/max` | `0` (выкл) | Lognormal idle-ротация HTTP-соединений. |
| `[dtl.tcp_fallback] failback_interval` / `failback_timeout` / `idle_timeout` | `10s` / `2s` / `3m` | Возврат `TCP → UDP` и очистка мёртвых сессий. |
| `[dtl.multi_ip] enabled` / `role` / `udp_in` / `udp_out` / `tcp_in` | `false` | Пул IPv4/IPv6 адресов сервера (клиентский hopping + серверный multi-bind). |
| `[ephemeral] enabled` / `role` / `control_addr` / `pool_cidr` / `max_ttl` | `false` | Выдача эфемерных WG-ключей/IP в RAM через UAPI (`SO_BINDTODEVICE(wgX)`). |

---

## 5. Сводка экспериментов: скорость, шейпинг, DPI, атаки и ML

### 5.1 Сетевые и QoS-тесты (Double-NAT + CGNAT + DPI Probe)

- **Пропускная способность:** UDP `iperf3` с батчами 128 — **333 Мбит/с** (+72% к 194 Мбит/с без батчей); IPv6 `iperf3 -6` — **137 Мбит/с**; Nginx-first HTTP/HTTPS — **189–297 Мбит/с**.
- **QoS:** 60 с честный 20 мс RTP — **`0.00%` потерь**, jitter `0.061 мс`, **`max gap 23.5 мс`** (в 3-минутном миксе с HTTPS + `iperf3` + DNS: `8998/9000`, `max gap 45.9 мс`); Go GC max STW `≈ 0.135 мс`.
- **Квота 16 KiB UDP:** `curl test-4m.bin` `HTTP 200` (4 194 304 Б) за **`1.858 с`**, `iperf3` `2.00 Мбит/с` (`0.20%` потерь). Для сравнения: **AmneziaWG** под той же квотой — `0 B`, timeout 20 с, `0.00 Мбит/с`.
- **Агрессивный CGNAT (`15/20 с`, `fully-random`) + `tc netem` (`45±25 мс, 5% loss, 2% reorder`):** 60 с RTP под CGNAT — `3000/3000` (`0%` потерь); под `netem` — `951/1000` (`4.9%` потерь, без усиления туннелем).
- **VRTC + NTS:** скачок системных часов `+35 с` в живой сессии — 0 потерь, `wg0` не сброшен; RFC 8915 NTS-bootstrap против `time.cloudflare.com:4460` с `+10 мин` сдвигом до старта — остаток `+3.9 мс`, `epoch_match = true`.
- **Эфемерная сессия:** клиент переключился на `10.200.0.129`, ping 3/3; после остановки reaper удалил пира через `19 с`.
- **Kill switch:** проверен при `pkill dementia` — прямой HTTP-трафик остаётся заблокированным (`fail-closed`).

### 5.2 Классические, поведенческие и цензурные DPI

- **`nDPI 6.1`:** TCP (Nginx-first + `pq_hybrid`) — **100% TLS, 0 risk, 0 WireGuard**; UDP (STUN + QUIC + DTLS) — **0 risk, 0 WireGuard**.
- **`Suricata 7 + ET Open` (51 882 правила):** **0 алертов** на всех срезах.
- **`GFW USENIX '23 (Ex1–Ex5)` и `USENIX '25 (QUIC Initial)`:** **0 blocked** (UDP 100% `Ex1`, TCP 100% `Ex5`; у AmneziaWG — `1/1 BLOCKED`).
- **`Zeek 9.0.2` + поведенческий скрипт `dementia_behavior.zeek`:** `one_way = 0`, `short_flow = 0–1`, `periodic = 0`, `0` протокольных weirds.
- **`JARM` / `JA3S` / Active Probing:** `JARM` и `JA3S` (`15af977ce25de452b96affa2addb1036`) у обычного посетителя и у VPN **100% идентичны Nginx**; при остановленном `dementia` сайт отвечает `200/897`, чужие запросы на пути туннеля — `404/454`.
- **`tshark`:** `0` Malformed на TCP и выровненных UDP-срезах.

### 5.3 Активные атаки цензора

- **TCP RST-инъекция (140 forged RST в обе стороны):** `HTTPCarrier` автоматически переподключился со сменой профиля/IP за **`598 мс`** без сброса `wg0`, `49` HTTPS-загрузок и `55/60` пингов во время 2-с атаки.
- **Сегментация и reorder `ClientHello`:** под `MTU 200` (`ClientHello` порезан на 10 сегментов ≤ 160 Б) + `tc netem reorder 25% 50%` — `8/8` HTTPS 4 MiB `200` (Nginx-first) и `6/6` `200` (standalone `:9443`).
- **Replay / tampering:** повторный `ClientHello` → Nginx fallback; повторные/изменённые `_sid`/`_st` cookie → `404 Not Found`.
- **Malformed UDP flood:** 20 000 битых пакетов → **0 паник**, 21 валидный probe-ответ, `99/100` ping.

### 5.4 Шейпинг и честная ML-диагностика (CICFlowMeter + FlowPic + Ablation)

Прогнаны 3 независимые сессии (`TCP vs TCP` и `UDP vs UDP`, 76 статистических фич без IP/портов, 5-fold CV + Leave-One-Session-Out) и head-to-head сравнение с **Xray-core 26.11.9** и **AmneziaWG v3**:

- **По табулярным метрикам DementiaVPN ближе к обычному HTTPS, чем Xray:** у Dementia `flow_duration = 48–72 мс`, `flow_pkts_s = 5128–5608`, `flow_byts_s = 2.13 MB/s`, `fin_flag_cnt = 2` (benign: `3.7 мс`, `~8000`, `2.24 MB/s`, `2`); у Xray REALITY и Xray XHTTP (`cMaxReuseTimes=1-1`) внешний TCP висит `~1.01–1.08 с` (`32–41 pkt/s`, `16–19 KB/s`), а дефолтный Xray XHTTP схлопывает всю 45-с сессию в 3 потока по `46.2 с`.
- **Супервизорный ML (один стенд, размеченный датасет):**
  - `DementiaVPN TCP`: `RF 0.998`, `GBDT 0.996–1.000`, `LogReg 0.963–0.964`, `FlowPic-MLP AUC 0.985–0.991`.
  - `Xray REALITY`: `RF/GBDT/LogReg 1.000`, `FlowPic-MLP AUC 0.964`.
  - `Xray XHTTP (tuned)`: `RF/GBDT/LogReg/FlowPic-RF 1.000`, `FlowPic-MLP AUC 0.992`.
- **Ablation-аудит и проверка на утечки:** metadata-only без IP даёт `AUC ≈ 0.51` (утечек нет), классификатор сессии — `34.4%` против `33.3%` случайного, `LOSO ≈ CV5`. При удалении **любой** группы фич (`drop-one`) `RF/GBDT` остаются `0.9999–1.0000`, а каждая из 5 групп (`packet_size`, `iat`, `tcp_flags`, `rates`, `directional`) **в одиночку** даёт `0.987–1.000`. Это доказывает фундаментальный многомерный сдвиг инкапсуляции и мультиплексирования, общий для всех L3/proxy-туннелей.
- **Cross-Domain Transfer (обучение в лабе → реальный трафик VPS и домашнего роутера, 778 TCP / 458 UDP потоков):** лабораторная модель на DementiaVPN даёт `FPR@TPR99 = 33%–92%` (`PPV@1% ≈ 1–2%`), то есть при переносе на реальный интернет роняет половину легитимных сайтов (тогда как длинные разреженные потоки Xray XHTTP ловятся с `FPR@TPR99 = 0%–1.1%`). При обучении напрямую на реальном benign + туннель деревья по-прежнему дают `AUC ≈ 1.0`.
- **Экспериментальный VoIP-шейпер `[dtl.paranoid]` под WAN-джиттером (`tc netem delay 20ms 5ms`):** `FlowPic-MLP` падает до околослучайного уровня (`AUC 0.45–0.58` на фиксе `172 B`, `0.63–0.78` на Opus VBR+VAD); добавление Opus VBR `size_samples` + 2-state Markov VAD/DTX снижает cross-session `AUC` `RF` / `LogReg` при выравнивании длительностей с `0.95–0.98` до `0.83 / 0.72` (`GBDT 0.87`).

---

## 6. Честная модель угроз и ограничения

### Закрыто практически полностью
- Пассивный per-flow DPI (`nDPI 6.1`, `Suricata + ET Open`, `GFW Ex1–Ex5`, `Zeek`, `libprotoident`, `nfstream`).
- Активное зондирование `:443` (Nginx-first, идентичные `JARM`/`JA3S`, настоящий сайт и `404`) и UDP-пробы (`ProbeDefense`).
- Квота 16 KiB на UDP-поток, агрессивный CGNAT, `tc netem`, RST-инъекции, сегментация/reorder, replay и malformed UDP flood.
- Базовая локальная форензика (`mmap`+`mlock`+`MADV_DONTDUMP`, `PR_SET_DUMPABLE=0`, `log_level = none`, fail-closed kill switch).

### Частично закрыто / известные ограничения
- **Супервизорный ML** при наличии размеченной выборки именно вашего узла (`AUC ~0.99–1.00`, как и у Xray).
- **Full-IP корреляция:** Multi-IP снижает `max_share` до `0.26`, но общий `self_sni`/сертификат на всех IP сохраняет связь между адресами.
- **Асимметричный UDP (`udp_in ≠ udp_out`):** работает в unit-тестах и сетях без строгого NAT; под строгим CGNAT conntrack требуется `udp_out = udp_in`.
- **Память в Go:** `EpochEngine.secret` и `keyCache` защищены `mmap`+`mlock`, но transient-копии на стеке/в куче Go GC полностью не исключены.
- **IPv6 extension headers в XDP:** поддержаны до 4 заголовков `Hop-by-Hop`/`Routing`/`DestOpt`; `Fragment`/`AH` идут pass-through.
- **Прочее:** `OCSP stapling` не аудировался; `dementia-killswitch.sh` требует явного добавления `ip6 daddr` для IPv6; коммерческие NGFW/NDR (`Palo Alto`, `Fortinet`, `Cisco`, `Darktrace`) — закрытый blackbox.

### Фундаментальные пределы (не решаются на уровне протокола)
- Блокировки по **ASN / хостинг-провайдерам** и мониторинг **Certificate Transparency (CT)** логов.
- **OS/TCP-стек фингерпринт (`p0f`)** хоста/VM против заявленного профиля клиента.
- **Supply chain** (доставка и подпись бинарников/конфигов) и **Website Fingerprinting** (объёмные паттерны загрузки страниц внутри любого туннеля).
- **DNS:** по умолчанию в проде направлять в туннель, если только локальный резолвер не выбран осознанно.
