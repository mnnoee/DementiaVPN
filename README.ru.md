# DementiaVPN (DTL)

**Язык:** [English](README.md) · **Русский**

> [!CAUTION]
> **Не используйте это как свой первый или основной VPN.** Если вам нужен стабильный, предсказуемый и проверенный VPN для повседневной работы — ставьте ванильный **WireGuard** или **NetBird**.
>
> **Назначение проекта:** DementiaVPN создаётся в первую очередь **для локальных тестовых стендов и изучения работы DPI-систем** (сигнатурных, поведенческих и ML-классификаторов). Проект находится в экспериментальном/тестовом режиме, не проходил независимого аудита безопасности и содержит известные недоработки, часть из которых пока не планируется к исправлению (см. [docs/ru/KNOWN_ISSUES.md](docs/ru/KNOWN_ISSUES.md)).
>
> **Юридическое замечание:** инструменты обфускации и анализа обхода DPI могут регулироваться или ограничиваться законами конкретных стран. Используйте проект только в рамках применимого законодательства и на собственных тестовых стендах.

**DementiaVPN** (`/dɪˈmenʃə/`) — экспериментальный форк [`WireGuard/wireguard-go`](https://git.zx2c4.com/wireguard-go) с полиморфным транспортным слоем **DTL (Dementia Transport Layer)**, подключённым через штатный интерфейс `conn.Bind`. Криптоядро WireGuard (`Noise_IKpsk2`) не модифицировалось.

---

## Почему «Деменция» и чем вдохновлялся проект

Название — осознанная игра слов в противовес **AmneziaWG**:
- *Амнезия* — это скрытие статичных следов (фиксированные на сессию параметры заголовков `H1–H4`, `Jc/Jmin/Jmax`).
- *Деменция* — это непрерывная потеря состояния, **конфабуляции** (правдоподобные вымыслы в ответ на пробы и в паузах) и **смена личности** между протоколами и транспортами, чтобы пассивный наблюдатель не мог построить устойчивую модель поведения потока.

Проект опирается на идеи и опыт множества открытых разработок и исследований:

- **[WireGuard / wireguard-go](https://git.zx2c4.com/wireguard-go)** — нетронутое криптоядро `Noise_IKpsk2`, TUN, UAPI и интерфейс `conn.Bind`.
- **[AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go)** — паттерны прокидывания параметров через UAPI и антипример статичной обфускации, подтолкнувший к мутации по эпохам.
- **[Xray-core (REALITY / XHTTP)](https://github.com/XTLS/Xray-core)** — устойчивость к активному зондированию, `self_sni` + реальный веб-сервер и идеи SplitHTTP.
- **[Hysteria 2](https://github.com/apernet/hysteria)** — UDP-обфускация (Salamander), port hopping и жёсткая дисциплина MTU.
- **[NaiveProxy](https://github.com/klzgrad/naiveproxy)** — паддинг длин и сглаживание межпакетных интервалов (IAT) против статистических классификаторов.
- **[zapret / zapret2](https://github.com/bol-van/zapret2), [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI), [byedpi](https://github.com/hufrea/byedpi)** — практические приёмы обхода DPI (сегментация, TTL/fooling, особенности TCP/UDP-стеков).
- **[cilium/ebpf](https://github.com/cilium/ebpf)** — быстрый мультиплексор портов на XDP ingress + TC egress без conntrack.
- **Академические и измерительные проекты:** [gfw-report (USENIX Security '23 / '25)](https://gfw.report/), [Geneva (UMD)](https://censorship.ai/), [OONI](https://ooni.org/), [Censored Planet](https://censoredplanet.org/) и [net4people/bbs](https://github.com/net4people/bbs), а также открытые анализаторы ([nDPI](https://github.com/ntop/nDPI), [Suricata + ET Open](https://suricata.io/), [Zeek](https://zeek.org/), [JA3/JA4/JARM](https://github.com/FoxIO-LLC/ja4), [CICFlowMeter](https://www.unb.ca/cic/research/applications.html#CICFlowMeter)).

---

## Что делает протокол и как устроен в двух словах

- **Криптоядро WireGuard (`Noise_IKpsk2`) не тронуто:** вся обфускация живёт ниже WireGuard — в `DementiaBind` (`dtl/`), `eBPF XDP/TC` и опциональном Nginx-first HTTP/HTTPS-слое.
- **Эпохи (`EpochEngine` + `VirtualClock` / `NTS`):** каждые 30–90 с из общего секрета через `HKDF-SHA256` выводятся новый ключ заголовка DTL, порт, профиль мимикрии и зерно паддинга; окно `[-1, 0, +1]` и виртуальные часы переживают рассинхрон времени.
- **UDP-зоопарк (`Disguise`) + eBPF XDP/TC:** 18 профилей (`QUIC`, `STUN`, `DTLS`, `RTP`, `DNS`, `NTP` и др.), фиксация профиля на 5-tuple, `dementia-xdp` с 65536-битным порт-битмапом и rate-limit в ядре (IPv4/IPv6), адаптивный hopping (сжимается до 8–11 KiB при детекте 16-KiB квоты), `reverse_cover_ms` против односторонних потоков, low-popcount init-паддинг, опциональная шифрованная UDP-фрагментация (`[dtl.fragment]`, потолок `1200 B` → wire `pkt_len_max ≤ 1242 B` как у обычного QUIC) и экспериментальный VoIP-шейпер `[dtl.paranoid]` (фиксированный размер с джиттером тикера или эмпирический Opus VBR `size_samples` + 2-state Markov VAD/DTX).
- **Nginx-first HTTP/HTTPS-зоопарк (TCP fallback):** порты `:80` и `:443` держит **только Nginx** на основном домене; `dementia` сидит позади на UNIX-сокете и ротирует 4 HTTP-профиля (`SplitHTTP`, `gRPC/H2`, `chunked polling`, `WebSocket`) поверх `uTLS`, с опциональной демультиплексизацией внутренних потоков через `flow_lanes`.
- **Дополнительные эксперименты:** Multi-IP пул, эфемерные сессии WG в RAM (`ephemeral/` + `control/`), off-heap `mmap`/`mlock` для ключей и `nftables` kill switch.

> [!NOTE]
> **О сложности реализации:** в проекте намеренно собрано очень много движущихся частей (эпохи, виртуальные часы, 18 профилей, шейпер, quota-FSM, 4 HTTP-профиля, `uTLS`, Multi-IP, eBPF, эфемерные ключи). В реальной жизни обфускаторы чаще всего ломаются не на бумажном дизайне, а на багах на стыке компонентов — чем сложнее система, тем выше риск незамеченного side-channel. Подробнее — в [docs/ru/KNOWN_ISSUES.md](docs/ru/KNOWN_ISSUES.md).

---

## О лабораторных замерах (и как к ним относиться)

Ниже — **грубые ориентиры**, полученные на локальном изолированном Proxmox-стенде (двойной NAT + CGNAT + выделенный DPI-узел). К любым лабораторным цифрам в README стоит относиться со здоровым скепсисом: они зависят от железа, ядра Linux, нагрузки и версий анализаторов. Все скрипты воспроизведения лежат в `tools/` (`tools/ml_audit/`, `tools/dpi_audit/`, `tools/zeek/`).

- **Пропускная способность (на VM):** порядок величин ~190–330 Мбит/с по UDP (батчи `sendmmsg`/`recvmmsg` дают ощутимый прирост), ~140 Мбит/с по IPv6, ~190–290 Мбит/с через Nginx-first HTTP/HTTPS. При жёсткой ротации 8–11 KiB скорость заметно падает.
- **Интерактивность и квоты:** отдельная `prioQueue` для мелких пакетов убирает потерю пингов под bulk-нагрузкой в TCP; адаптивный hopping переживает искусственную 16-KiB квоту на UDP-поток (в отличие от статичных UDP-туннелей).
- **Сигнатурные и эвристические DPI (`nDPI 6.1`, `Suricata 7 + ET Open`, `Zeek`, проверки эвристик GFW):** в наших стендовых прогонах WireGuard не определялся, алертов и блокировок по первым байтам не было, `JARM`/`JA3S` совпадали с Nginx.
- **Шейпинг и ML (`CICFlowMeter` + `RandomForest` / `GBDT` / `LogReg` / `FlowPic`):**
  - *Обучение и тест в одном домене:* честно — **супервизорный ML, обученный напрямую на чистом и туннельном трафике, стабильно отличает DementiaVPN (`AUC ~0.99–1.00`)**. Контрольный прогон **Xray-core (REALITY и XHTTP)** на том же стенде дал ровно такую же разделимость (`1.00`). Ablation-проверка показала, что это не одна «утечка» (`metadata-only AUC ≈ 0.51`), а многомерный сдвиг по длинам, IAT, скоростям, флагам и направлению.
  - *Перенос на реальный трафик (обучение в лабе → тест на реальном VPS + домашнем роутере, 778 TCP / 458 UDP потоков):* модели, обученные на лабораторном Dementia, дают **33%–92% ложных срабатываний** при `TPR=99%` (`PPV@1% ≈ 1–2%`), то есть при переносе на живой интернет классификатор кладёт половину обычных сайтов (тогда как длинные разреженные потоки Xray XHTTP всё равно ловятся с `FPR@TPR99 = 0%–1.1%`). При обучении напрямую на реальном benign + туннель деревья снова дают `AUC ≈ 1.0`.
  - *Экспериментальный VoIP-шейпер `Paranoid` под WAN-джиттером (`tc netem delay 20ms 5ms`):* `FlowPic-MLP` проседает до околослучайного уровня (`AUC 0.45–0.58` на фиксе `172 B`, `0.63–0.78` на Opus VBR+VAD); добавление Opus VBR `size_samples` + Markov VAD/DTX снижает cross-session `AUC` табулярных `RF` / `LogReg` (при выравнивании длительности потока) с `0.95–0.98` до `0.83` / `0.72` (`GBDT 0.87`), но разница в распределении длительности окон и хвостах квантилей всё ещё остаётся.

---

## Путеводитель по документации

| Русский | English | Что внутри |
| --- | --- | --- |
| **[docs/ru/QUICKSTART.md](docs/ru/QUICKSTART.md)** | **[docs/en/QUICKSTART.md](docs/en/QUICKSTART.md)** | Сборка `dementia` и `dementia-xdp`, генерация ключей, минимальный рабочий UDP-туннель за 5 минут, Nginx-first, kill switch, типовые грабли. |
| **[docs/ru/PCAP_AND_PROFILES.md](docs/ru/PCAP_AND_PROFILES.md)** | **[docs/en/PCAP_AND_PROFILES.md](docs/en/PCAP_AND_PROFILES.md)** | Как снять свои эталонные PCAP (`tcpdump`), собрать `profiles.db.json` через `tools/dementia_gen.py` и прогнать локальные скрипты аудита (`tools/dpi_audit/`, `tools/zeek/`, `tools/ml_audit/`). |
| **[docs/ru/KNOWN_ISSUES.md](docs/ru/KNOWN_ISSUES.md)** | **[docs/en/KNOWN_ISSUES.md](docs/en/KNOWN_ISSUES.md)** | Честный список багов, компромиссов, рисков сложности и пунктов, которые **пока не планируются к исправлению**. |
| **[docs/ru/ARCHITECTURE.md](docs/ru/ARCHITECTURE.md)** | **[docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md)** | Полное инженерное руководство: Mermaid-схемы, карта кода, пошаговый путь пакета, отвергнутые альтернативы, полный справочник TOML и модель угроз. |

---

## Быстрая сборка

```bash
go build -o dementia .
go test ./... -race -count=1

# Опционально (Linux): eBPF XDP/TC мультиплексор портов
clang -O2 -g -target bpf -c bpf/xdp_redirect.c -o bpf/xdp_redirect.o
go build -o dementia-xdp ./cmd/dementia-xdp
```

Дальнейшие шаги — в [docs/ru/QUICKSTART.md](docs/ru/QUICKSTART.md).

---

## Лицензия

Основано на [`WireGuard/wireguard-go`](https://git.zx2c4.com/wireguard-go) (Copyright (C) 2017–2025 WireGuard LLC, лицензия MIT — см. [LICENSE](LICENSE)).
