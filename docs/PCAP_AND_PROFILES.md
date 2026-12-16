# Работа с PCAP-файлами, профилями и локальным DPI-аудитом

DementiaVPN использует статистические профили (`profiles.db.json`) — квантили размеров пакетов, эмпирическую гистограмму (`size_histogram`), квантили межпакетных интервалов (`iat_ms_quantiles`) и фрагменты реальных пакетов (`confabulation_prefixes_hex`) для паддинга.

Пользователь может **самостоятельно снять PCAP-дампы** обычного трафика (например, просмотр видео, звонок, обычный веб-сёрфинг) и собрать свою базу профилей без внешних библиотек.

---

## 1. Как снять эталонные PCAP-файлы

Снимайте трафик **без VPN** на обычном интерфейсе (замените `eth0` на ваш интерфейс, например `wlan0` или `enp3s0`). Достаточно 2–3 минут на каждый сценарий:

```bash
mkdir -p ./pcaps && cd ./pcaps

# 1. QUIC / HTTP3 (например, видео на YouTube или скачивание с Cloudflare)
sudo tcpdump -i eth0 -s 0 -w 01_quic.pcap 'udp port 443'

# 2. WebRTC / голосовой или видеозвонок (STUN + DTLS + SRTP)
sudo tcpdump -i eth0 -s 0 -w 02_webrtc.pcap 'udp and not port 53 and not port 443 and not port 123'

# 3. DNS + NTP (фоновый служебный трафик)
sudo tcpdump -i eth0 -s 0 -w 03_dns_ntp.pcap 'udp port 53 or udp port 123'

# 4. Обычный HTTPS / HTTP2 (если хотите сравнить с Nginx-first TCP-режимом)
sudo tcpdump -i eth0 -s 0 -w 04_https.pcap 'tcp port 443'
```

**Полезные советы при снятии PCAP:**
- Всегда указывайте `-s 0` (полная длина пакета, без обрезки).
- Для чистоты сравнений на тестовом стенде отключайте аппаратный offload (`ethtool -K eth0 tso off gso off gro off`), иначе в PCAP попадут «склеенные» суперпакеты по 4–64 КБ, которых реально нет на проводе.
- Проверяйте, что `tcpdump` в конце написал `0 packets dropped by kernel` (при большой скорости добавляйте `-B 65536`).
- Не публикуйте свои личные PCAP в открытый доступ — в них могут остаться SNI, DNS-запросы и локальные IP.

---

## 2. Генерация `profiles.db.json` из ваших PCAP

Скрипт `tools/dementia_gen.py` работает на чистом стандартном Python 3 (без `scapy`/`dpkt`), поддерживает Ethernet, Linux SLL и Raw IP:

```bash
python3 tools/dementia_gen.py \
    --pcap-dir ./pcaps \
    --out /etc/dementia/profiles.db.json
```

Что попадёт внутрь `profiles.db.json`:
- `size_quantiles` и `size_histogram` — распределение размеров пакетов по семействам (`quic`, `stun`, `rtp`, `dns`, `ntp`, `coap` и т.д.);
- `iat_ms_quantiles` — распределение интервалов между пакетами (используется в `volumeShaper`);
- `confabulation_prefixes_hex` — обезличенные байтовые фрагменты для хвоста паддинга;
- `recommended_wg_mtu` — безопасный MTU (автоматически зажат в допустимый коридор под `MTU 1280`).

Файл — обычный читаемый JSON. Его можно открыть редактором, проверить поля, удалить ненужные профили или подправить имена.

**Подключение в `client.toml` и `server.toml`:**
```toml
[dtl.padding]
profiles_file = "/etc/dementia/profiles.db.json"
active_profile = "quic"
max_packet_size = 1472

[dtl.volume_profile]
mode = "stealth"
```

---

## 3. Как проверить свой PCAP туннеля локальными инструментами

В каталоге `tools/` собраны скрипты, которыми можно прогнать любой снятый PCAP туннеля на своём стенде:

### Статистический аудит (энтропия, длины, IAT, KS против эталона)
```bash
python3 tools/dpi_audit/pcap_stats_audit.py \
    --tunnel ./tunnel_capture.pcap \
    --baseline ./pcaps/01_quic.pcap
```
*(Для TCP-среза сравнивайте с `./pcaps/04_https.pcap` — скрипт поддерживает и UDP, и TLS Application Data записи.)*

### Проверка эвристик GFW (USENIX '23 Ex1–Ex5 и USENIX '25 QUIC Initial)
```bash
python3 tools/dpi_audit/gfw_audit.py ./tunnel_capture.pcap
```

### Проверка корреляции по IP (актуально для Multi-IP)
```bash
python3 tools/dpi_audit/ip_correlation.py \
    --pcap ./tunnel_capture.pcap \
    --server-ip 203.0.113.10 --server-ip 203.0.113.11
```

### Поведенческий скрипт Zeek (энтропия, `one_way`, `short_flow`, периодичность)
```bash
zeek -C -r ./tunnel_capture.pcap tools/zeek/dementia_behavior.zeek
```

### Сигнатурные и парсерные проверки (если установлены `ndpiReader`, `suricata`, `tshark`)
```bash
# nDPI (желательно 6.x — старый 4.2 даёт ложные риски на современные Chrome ECH/ALPS)
ndpiReader -i ./tunnel_capture.pcap -v 2

# Suricata + Emerging Threats Open rules
suricata -r ./tunnel_capture.pcap -S /path/to/emerging-all.rules -l ./suri_out

# tshark: проверка на битые пакеты
tshark -r ./tunnel_capture.pcap -Y "_ws.malformed" | wc -l
```

### ML-бенчмарк (`tools/ml_audit/`)
В `tools/ml_audit/` лежат скрипты воспроизведения честного ML-бенчмарка (`run_ml_benchmark.py`, `diagnose_ml.py`, генераторы нагрузки `workload_tcp.py` / `workload_udp.py`) на признаках `CICFlowMeter` (`RandomForest`, `HistGradientBoosting`, `LogisticRegression`, 2D-гистограмма `FlowPic` + feature ablation и Leave-One-Session-Out). Для запуска нужен Python-окружение с `scikit-learn` и `cicflowmeter`.
