#!/usr/bin/env python3
"""GFW audit for DementiaVPN outer traffic.

Implements the two published GFW measurement rules that apply to our traffic:

  * USENIX Security 2023 ("Exposing and Circumventing the Great Firewall's
    Encrypted Traffic Detection") Algorithm 1, exemptions Ex1-Ex5, exactly as
    in gfw-usenix23-encrypted/artifacts/utils/detect.py:
      Ex1  popcount(bytes)/len <= 3.4 or >= 4.6 (average set bits per byte)
      Ex2  first >= 6 bytes are printable ASCII [0x20, 0x7e]
      Ex3  > 50% of bytes are printable ASCII
      Ex4  > 20 contiguous printable ASCII bytes
      Ex5  protocol fingerprint: TLS record 0x16/0x17 0x03 0x00-0x0f or
           HTTP "GET "/"PUT "/"POST "/"HEAD "
    A flow that matches at least one Ex rule is *exempted* (allowed); a flow
    that matches none is a candidate for blocking ("fully encrypted traffic").
    Per the paper the rule is applied to the first TCP data packet; we still
    print the raw metrics for UDP flows for transparency, and classify the
    GFW verdict separately for TCP and UDP.

  * USENIX Security 2025 ("Exposing and Circumventing SNI-based QUIC
    Censorship of the Great Firewall of China"): parse QUIC v1/v2 Initial
    packets (long header, >= 1200 B client datagram, DCID/SCID/token/length),
    remove header protection and decrypt the Initial payload with keys derived
    from the DCID (RFC 9001 salt), reassemble CRYPTO frames, parse the TLS 1.3
    ClientHello and extract the SNI.  Also records the GFW's
    source_port >= destination_port trigger condition.

Usage:
  tools/dpi_audit/gfw_audit.py CAPTURE.pcap [CAPTURE2.pcap ...]
      [--json OUT.json] [--csv OUT.csv] [--max-flows N]

Requires only the Python standard library; QUIC Initial decryption uses
`cryptography` when available (without it the header check still works and
decryption is reported as unavailable).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import json
import os
import struct
import sys
from collections import Counter, defaultdict

PRINTABLE = set(range(0x20, 0x7F))

# ---------------------------------------------------------------------------
# USENIX'23 Ex1-Ex5 (ported 1:1 from the artifact's detect.py)
# ---------------------------------------------------------------------------


def avg_set_bits(data: bytes) -> float:
    """Average number of set bits per byte (detect.py `avg_set_bits`)."""
    if not data:
        return 0.0
    return sum(b.bit_count() for b in data) / len(data)


def num_beginning_ascii(data: bytes) -> int:
    for i, b in enumerate(data):
        if b not in PRINTABLE:
            return i
    return len(data)


def longest_printable_run(data: bytes) -> int:
    best = run = 0
    for b in data:
        if b in PRINTABLE:
            run += 1
            if run > best:
                best = run
        else:
            run = 0
    return best


def frac_ascii(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if b in PRINTABLE) / len(data)


def protocol_fingerprint(data: bytes) -> str:
    if len(data) >= 3 and data[0] in (0x16, 0x17) and data[1] == 0x03 and 0 <= data[2] <= 0x0F:
        return data[:3].hex()
    for verb in (b"GET ", b"PUT ", b"POST ", b"HEAD "):
        if data.startswith(verb):
            return verb.decode("ascii")
    return ""


def evaluate_ex(data: bytes) -> dict:
    """Return all Ex1-Ex5 metrics and the exemption verdict."""
    if not data:
        return {
            "len": 0,
            "popcount_fraction": 0.0,
            "num_beginning_ascii": 0,
            "longest_ascii_run": 0,
            "ascii_fraction": 0.0,
            "protocol_fingerprint": "",
            "ex1_popcount": False,
            "ex2_beginning_ascii": False,
            "ex3_ascii_fraction": False,
            "ex4_ascii_run": False,
            "ex5_protocol": False,
            "exempted": False,
            "exempted_by": [],
        }
    p = avg_set_bits(data)
    n = num_beginning_ascii(data)
    l = longest_printable_run(data)
    f = frac_ascii(data)
    pf = protocol_fingerprint(data)
    ex = {
        "ex1_popcount": p <= 3.4 or p >= 4.6,
        "ex2_beginning_ascii": n >= 6,
        "ex3_ascii_fraction": f > 0.5,
        "ex4_ascii_run": l > 20,
        "ex5_protocol": bool(pf),
    }
    exempted_by = [k.split("_", 1)[0] for k, v in ex.items() if v]
    return {
        "len": len(data),
        "popcount_fraction": round(p, 4),
        "num_beginning_ascii": n,
        "longest_ascii_run": l,
        "ascii_fraction": round(f, 4),
        "protocol_fingerprint": pf,
        **ex,
        "exempted": bool(exempted_by),
        "exempted_by": exempted_by,
    }


# ---------------------------------------------------------------------------
# QUIC Initial parser (USENIX'25)
# ---------------------------------------------------------------------------

QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF
QUIC_SALTS = {
    QUIC_V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    # RFC 9369 v2 initial salt
    QUIC_V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}


def _read_varint(buf: bytes, off: int):
    if off >= len(buf):
        return None, off
    b0 = buf[off]
    n = 1 << (b0 >> 6)
    if off + n > len(buf):
        return None, off
    val = b0 & 0x3F
    for i in range(1, n):
        val = (val << 8) | buf[off + i]
    return val, off + n


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(secret: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    return _hkdf_expand(secret, info, length)


def _quic_initial_keys(dcid: bytes, version: int):
    salt = QUIC_SALTS[version]
    initial = _hkdf_extract(salt, dcid)
    client = _hkdf_expand_label(initial, b"client in", 32)
    key = _hkdf_expand_label(client, b"quic key", 16)
    iv = _hkdf_expand_label(client, b"quic iv", 12)
    hp = _hkdf_expand_label(client, b"quic hp", 16)
    return key, iv, hp


def parse_tls_clienthello_sni(data: bytes):
    """Parse a TLS ClientHello handshake message and return its SNI (or None)."""
    if len(data) < 4 or data[0] != 0x01:
        return None, "not_client_hello"
    hs_len = int.from_bytes(data[1:4], "big")
    if len(data) < 4 + hs_len:
        return None, "truncated_client_hello"
    body = data[4:4 + hs_len]
    if len(body) < 34:
        return None, "short_client_hello"
    # version(2) random(32) session_id_len(1) session_id
    off = 34
    sid_len = body[off]
    off += 1 + sid_len
    if off + 2 > len(body):
        return None, "bad_session_id"
    cs_len = int.from_bytes(body[off:off + 2], "big")
    off += 2 + cs_len
    if off >= len(body):
        return None, "no_compression"
    comp_len = body[off]
    off += 1 + comp_len
    if off + 2 > len(body):
        return None, "no_extensions"
    ext_len = int.from_bytes(body[off:off + 2], "big")
    off += 2
    end = min(len(body), off + ext_len)
    while off + 4 <= end:
        etype = int.from_bytes(body[off:off + 2], "big")
        elen = int.from_bytes(body[off + 2:off + 4], "big")
        off += 4
        if off + elen > end:
            return None, "bad_extension"
        if etype == 0x0000:  # server_name
            ext = body[off:off + elen]
            if len(ext) < 2:
                return None, "bad_sni"
            list_len = int.from_bytes(ext[:2], "big")
            p = 2
            while p + 3 <= min(len(ext), 2 + list_len):
                ntype = ext[p]
                nlen = int.from_bytes(ext[p + 1:p + 3], "big")
                p += 3
                if p + nlen > len(ext):
                    return None, "bad_sni_name"
                if ntype == 0:
                    try:
                        return ext[p:p + nlen].decode("ascii"), "ok"
                    except UnicodeDecodeError:
                        return None, "non_ascii_sni"
                p += nlen
            return None, "no_host_name"
        off += elen
    return None, "no_sni_extension"


def parse_quic_initial(payload: bytes, sport: int, dport: int) -> dict:
    """Check and (when possible) decrypt a QUIC Initial packet."""
    info = {
        "quic_long_header": False,
        "quic_version": None,
        "quic_packet_type": None,
        "quic_initial": False,
        "quic_len": len(payload),
        "quic_ge_1200": len(payload) >= 1200,
        "quic_src_ge_dst_port": sport >= dport,
        "quic_header_ok": False,
        "quic_parse": "",
        "quic_sni": None,
    }
    if len(payload) < 6 or not (payload[0] & 0x80):
        info["quic_parse"] = "not_long_header"
        return info
    info["quic_long_header"] = True
    version = int.from_bytes(payload[1:5], "big")
    info["quic_version"] = f"0x{version:08x}"
    if version == QUIC_V1:
        ptype = (payload[0] >> 4) & 0x03
    elif version == QUIC_V2:
        ptype = (payload[0] >> 4) & 0x03
    else:
        info["quic_parse"] = "unsupported_version"
        return info
    info["quic_packet_type"] = ["initial", "0rtt", "handshake", "retry"][ptype]
    if version == QUIC_V1 and ptype != 0:
        info["quic_parse"] = f"not_initial_{info['quic_packet_type']}"
        return info
    if version == QUIC_V2 and ptype != 1:
        info["quic_parse"] = f"not_initial_{info['quic_packet_type']}"
        return info
    info["quic_initial"] = True
    try:
        off = 5
        dcid_len = payload[off]
        off += 1
        if off + dcid_len > len(payload):
            raise ValueError("truncated_dcid")
        dcid = payload[off:off + dcid_len]
        off += dcid_len
        scid_len = payload[off]
        off += 1
        if off + scid_len > len(payload):
            raise ValueError("truncated_scid")
        off += scid_len
        token_len, off = _read_varint(payload, off)
        if token_len is None or off + token_len > len(payload):
            raise ValueError("bad_token_length")
        off += token_len
        length_val, off = _read_varint(payload, off)
        if length_val is None:
            raise ValueError("bad_length_varint")
        pn_offset = off
        if pn_offset + length_val > len(payload):
            raise ValueError("length_exceeds_packet")
        if pn_offset + 4 + 16 > len(payload):
            raise ValueError("too_short_for_header_protection")
        info["quic_header_ok"] = True
        info["quic_dcid_len"] = dcid_len
        info["quic_scid_len"] = scid_len
        info["quic_token_len"] = token_len
        info["quic_length"] = int(length_val)
        info["quic_pn_offset"] = pn_offset
    except Exception as e:
        info["quic_parse"] = f"header_error:{e}"
        return info

    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives import padding as _padding  # noqa: F401
    except Exception as e:  # pragma: no cover
        info["quic_parse"] = f"header_ok_crypto_unavailable:{e}"
        return info
    try:
        key, iv, hp_key = _quic_initial_keys(dcid, version)
        sample = payload[pn_offset + 4:pn_offset + 4 + 16]
        enc = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
        mask = enc.update(sample) + enc.finalize()
        first = payload[0] ^ (mask[0] & 0x0F)
        pn_len = (first & 0x03) + 1
        if pn_offset + pn_len > len(payload):
            raise ValueError("truncated_pn")
        pn_bytes = bytes(payload[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
        pn = int.from_bytes(pn_bytes, "big")
        aad = bytearray(payload[:pn_offset])
        aad[0] = first
        aad = bytes(aad) + pn_bytes
        ciphertext_end = pn_offset + int(length_val)
        ciphertext = payload[pn_offset + pn_len:ciphertext_end]
        nonce = bytearray(iv)
        pn_full = pn.to_bytes(12, "big")
        for i in range(12):
            nonce[i] ^= pn_full[i]
        pt = AESGCM(key).decrypt(bytes(nonce), ciphertext, aad)
    except Exception as e:
        info["quic_parse"] = f"decrypt_failed:{type(e).__name__}"
        return info

    # Parse QUIC frames looking for CRYPTO (0x06).
    try:
        crypto = {}
        off = 0
        while off < len(pt):
            ftype, off = _read_varint(pt, off)
            if ftype is None:
                break
            if ftype == 0x00:  # PADDING
                while off < len(pt) and pt[off] == 0:
                    off += 1
            elif ftype == 0x01:  # PING
                pass
            elif ftype in (0x02, 0x03):  # ACK / ACK+ECN
                _, off = _read_varint(pt, off)  # largest acked
                _, off = _read_varint(pt, off)  # ack delay
                rc, off = _read_varint(pt, off)
                _, off = _read_varint(pt, off)
                for _ in range(rc or 0):
                    _, off = _read_varint(pt, off)
                    _, off = _read_varint(pt, off)
                if ftype == 0x03:
                    for _ in range(3):
                        _, off = _read_varint(pt, off)
            elif ftype == 0x06:  # CRYPTO
                coff, off = _read_varint(pt, off)
                clen, off = _read_varint(pt, off)
                if coff is None or clen is None or off + clen > len(pt):
                    raise ValueError("bad_crypto_frame")
                crypto[int(coff)] = pt[off:off + clen]
                off += clen
            else:
                # Unknown/non-CRYPTO frame (e.g. NEW_TOKEN, CONNECTION_CLOSE):
                # stop looking; SNI is normally in the first CRYPTO frame.
                break
        if not crypto:
            info["quic_parse"] = "decrypt_ok_no_crypto"
            return info
        reassembled = b"".join(crypto[k] for k in sorted(crypto))
        sni, status = parse_tls_clienthello_sni(reassembled)
        info["quic_parse"] = "decrypt_ok_clienthello_" + status
        info["quic_sni"] = sni
        info["quic_crypto_len"] = len(reassembled)
    except Exception as e:
        info["quic_parse"] = f"frame_parse_failed:{type(e).__name__}"
    return info


# ---------------------------------------------------------------------------
# PCAP reader (classic pcap; Ethernet/VLAN, IPv4, IPv6 + ext headers)
# ---------------------------------------------------------------------------


def _iter_pcap(path: str):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            raise ValueError(f"{path}: truncated pcap header")
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian = "<"
            nano = magic == 0xA1B23C4D
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            endian = ">"
            nano = magic == 0x4D3CB2A1
        else:
            raise ValueError(f"{path}: unsupported pcap magic 0x{magic:08x} (pcapng?)")
        _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHIIII", hdr[4:24])
        if linktype not in (1, 113, 101):
            raise ValueError(f"{path}: unsupported linktype {linktype}")
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            ts_sec, ts_frac, caplen, origlen = struct.unpack(endian + "IIII", ph)
            data = f.read(caplen)
            if len(data) < caplen:
                break
            ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
            yield ts, data


def _parse_ip_packet(pkt: bytes, linktype: int):
    """Return (src, dst, proto, sport, dport, payload) or None."""
    if linktype == 1:  # Ethernet
        if len(pkt) < 14:
            return None
        ethertype = struct.unpack("!H", pkt[12:14])[0]
        off = 14
        while ethertype in (0x8100, 0x88A8, 0x9100) and off + 4 <= len(pkt):
            ethertype = struct.unpack("!H", pkt[off + 2:off + 4])[0]
            off += 4
        if ethertype == 0x0800:
            ip = pkt[off:]
            is6 = False
        elif ethertype == 0x86DD:
            ip = pkt[off:]
            is6 = True
        else:
            return None
    elif linktype == 113:  # Linux cooked SLL
        if len(pkt) < 16:
            return None
        proto = struct.unpack("!H", pkt[14:16])[0]
        ip = pkt[16:]
        if proto == 0x0800:
            is6 = False
        elif proto == 0x86DD:
            is6 = True
        else:
            return None
    elif linktype == 101:  # raw IP
        if not pkt:
            return None
        ip = pkt
        is6 = (pkt[0] >> 4) == 6
    else:
        return None

    if not is6:
        if len(ip) < 20:
            return None
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            return None
        frag = struct.unpack("!H", ip[6:8])[0]
        if frag & 0x1FFF:
            return None  # non-first fragment
        proto = ip[9]
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])
        l4 = ip[ihl:]
    else:
        if len(ip) < 40:
            return None
        src = ip[8:24].hex()
        dst = ip[24:40].hex()
        nxt = ip[6]
        off = 40
        # Walk IPv6 extension headers (bounded).
        for _ in range(8):
            if nxt in (0, 43, 60):  # Hop-by-Hop, Routing, Destination Options
                if off + 2 > len(ip):
                    return None
                hdr_len = (ip[off + 1] + 1) * 8
                nxt = ip[off]
                off += hdr_len
            elif nxt == 44:  # Fragment
                if off + 8 > len(ip):
                    return None
                frag = struct.unpack("!H", ip[off + 2:off + 4])[0]
                if frag & 0xFFF8:
                    return None
                nxt = ip[off]
                off += 8
            elif nxt == 51:  # AH
                if off + 2 > len(ip):
                    return None
                hdr_len = (ip[off + 1] + 2) * 4
                nxt = ip[off]
                off += hdr_len
            else:
                break
        if off > len(ip):
            return None
        proto = nxt
        l4 = ip[off:]

    if proto == 17:  # UDP
        if len(l4) < 8:
            return None
        sport, dport, ulen = struct.unpack("!HHH", l4[:6])
        end = min(len(l4), ulen) if ulen >= 8 else len(l4)
        return src, dst, proto, sport, dport, l4[8:end]
    if proto == 6:  # TCP
        if len(l4) < 20:
            return None
        sport, dport = struct.unpack("!HH", l4[:4])
        thl = (l4[12] >> 4) * 4
        if thl < 20 or thl > len(l4):
            return None
        return src, dst, proto, sport, dport, l4[thl:]
    return None


def audit_pcap(path: str, max_flows: int = 0) -> dict:
    flows = {}  # bidirectional connection key -> dict
    order = []
    n_packets = 0
    n_bytes = 0
    try:
        it = _iter_pcap(path)
        linktype = 0
        # read linktype from header again (cheap)
        with open(path, "rb") as f:
            hdr = f.read(24)
        magic = struct.unpack("<I", hdr[:4])[0]
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHIIII", hdr[4:24])
        for ts, raw in it:
            n_packets += 1
            n_bytes += len(raw)
            parsed = _parse_ip_packet(raw, linktype)
            if not parsed:
                continue
            src, dst, proto, sport, dport, payload = parsed
            # Group both directions of a connection so that the "first packet"
            # is the one the initiator sent, as the GFW sees it.
            a = (src, sport)
            b = (dst, dport)
            if a <= b:
                key = (proto, a, b)
                forward = True
            else:
                key = (proto, b, a)
                forward = False
            fl = flows.get(key)
            if fl is None:
                fl = {
                    "proto": "UDP" if proto == 17 else "TCP",
                    "src": src,
                    "sport": sport,
                    "dst": dst,
                    "dport": dport,
                    "packets": 0,
                    "bytes": 0,
                    "first_ts": ts,
                    "last_ts": ts,
                    "first_payload": None,
                    "first_payload_len": 0,
                    "first_payload_ts": None,
                    "first_payload_side": None,
                    "first_payload_sport": None,
                    "first_payload_dport": None,
                    "first_payload_src": None,
                    "first_payload_dst": None,
                    "first_ts_dir": "fwd" if forward else "rev",
                    "seen_fwd_payload": False,
                    "seen_rev_payload": False,
                }
                flows[key] = fl
                order.append(key)
            fl["packets"] += 1
            fl["bytes"] += len(payload)
            fl["last_ts"] = ts
            side = "fwd" if forward else "rev"
            if payload and fl["first_payload"] is None:
                fl["first_payload"] = payload[:4096]
                fl["first_payload_len"] = len(payload)
                fl["first_payload_ts"] = ts
                fl["first_payload_side"] = side
                fl["first_payload_sport"] = sport
                fl["first_payload_dport"] = dport
                fl["first_payload_src"] = src
                fl["first_payload_dst"] = dst
                # Once we have the first payload and QUIC analysis, no need to
                # keep scoring more packets for this flow.
            if payload and side == "fwd":
                fl["seen_fwd_payload"] = True
            if payload and side == "rev":
                fl["seen_rev_payload"] = True
    except Exception as e:
        return {"file": os.path.basename(path), "error": str(e)}

    rows = []
    summary = {
        "file": os.path.basename(path),
        "path": path,
        "packets": n_packets,
        "bytes": n_bytes,
        "flows_total": len(flows),
        "flows_with_payload": 0,
        "by_proto": {},
        "exempted": {"TCP": 0, "UDP": 0},
        "blocked": {"TCP": 0, "UDP": 0},
        "ex_counts": {f"ex{i}": {"TCP": 0, "UDP": 0} for i in range(1, 6)},
        "quic": {
            "flow_first_payloads": 0,
            "long_header": 0,
            "initial": 0,
            "header_ok": 0,
            "ge_1200": 0,
            "decrypt_ok": 0,
            "sni_extracted": 0,
            "parse_status": {},
            "src_ge_dst_port": 0,
            "sni_hosts": [],
        },
    }
    for key in order:
        fl = flows[key]
        proto = fl["proto"]
        p = fl["first_payload"]
        if p is None:
            continue
        summary["flows_with_payload"] += 1
        summary["by_proto"][proto] = summary["by_proto"].get(proto, 0) + 1
        ev = evaluate_ex(p)
        if proto == "TCP":
            if ev["exempted"]:
                summary["exempted"]["TCP"] += 1
            else:
                summary["blocked"]["TCP"] += 1
        else:
            if ev["exempted"]:
                summary["exempted"]["UDP"] += 1
            else:
                summary["blocked"]["UDP"] += 1
        for i in range(1, 6):
            if ev[f"ex{i}_{ ['popcount','beginning_ascii','ascii_fraction','ascii_run','protocol'][i-1] }"]:
                summary["ex_counts"][f"ex{i}"][proto] += 1

        q = None
        if proto == "UDP":
            q = parse_quic_initial(p, fl["first_payload_sport"], fl["first_payload_dport"])
            qc = summary["quic"]
            qc["flow_first_payloads"] += 1
            if q["quic_long_header"]:
                qc["long_header"] += 1
            if q["quic_initial"]:
                qc["initial"] += 1
                if q["quic_ge_1200"]:
                    qc["ge_1200"] += 1
                if q["quic_src_ge_dst_port"]:
                    qc["src_ge_dst_port"] += 1
            if q["quic_header_ok"]:
                qc["header_ok"] += 1
            if q["quic_parse"].startswith("decrypt_ok"):
                qc["decrypt_ok"] += 1
            if q["quic_sni"]:
                qc["sni_extracted"] += 1
                qc["sni_hosts"].append(q["quic_sni"])
            status = q["quic_parse"]
            qc["parse_status"][status] = qc["parse_status"].get(status, 0) + 1

        if max_flows == 0 or len(rows) < max_flows:
            row = {
                "file": os.path.basename(path),
                "proto": proto,
                "src": fl["src"],
                "sport": fl["first_payload_sport"],
                "dst": fl["first_payload_dst"],
                "dport": fl["first_payload_dport"],
                "packets": fl["packets"],
                "duration_s": round(fl["last_ts"] - fl["first_ts"], 6),
                "first_payload_len": fl["first_payload_len"],
                "first_payload_side": fl["first_payload_side"],
                "first_ts_dir": fl["first_ts_dir"],
                **ev,
            }
            if q:
                row.update(q)
            rows.append(row)

    summary["quic"]["parse_status"] = dict(sorted(summary["quic"]["parse_status"].items()))
    summary["quic"]["sni_hosts"] = sorted(set(summary["quic"]["sni_hosts"]))[:50]
    return {"summary": summary, "rows": rows}


CSV_COLUMNS = [
    "file", "proto", "src", "sport", "dst", "dport", "packets", "duration_s",
    "first_payload_len", "first_payload_side", "first_ts_dir", "popcount_fraction", "num_beginning_ascii",
    "longest_ascii_run", "ascii_fraction", "protocol_fingerprint",
    "ex1_popcount", "ex2_beginning_ascii", "ex3_ascii_fraction",
    "ex4_ascii_run", "ex5_protocol", "exempted", "exempted_by",
    "quic_long_header", "quic_version", "quic_packet_type", "quic_initial",
    "quic_len", "quic_ge_1200", "quic_src_ge_dst_port", "quic_header_ok",
    "quic_parse", "quic_sni",
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcaps", nargs="+")
    ap.add_argument("--json", help="write full summary + flow rows to JSON")
    ap.add_argument("--csv", help="write per-flow rows to CSV")
    ap.add_argument("--max-flows", type=int, default=0, help="limit rows per file (0 = all)")
    args = ap.parse_args()

    all_rows = []
    summaries = []
    for path in args.pcaps:
        res = audit_pcap(path, max_flows=args.max_flows)
        if "error" in res and "summary" not in res:
            summaries.append(res)
            print(f"ERROR {path}: {res['error']}", file=sys.stderr)
            continue
        s = res["summary"]
        summaries.append(s)
        for r in res["rows"]:
            rr = dict(r)
            if isinstance(rr.get("exempted_by"), list):
                rr["exempted_by"] = ",".join(rr["exempted_by"])
            all_rows.append(rr)
        q = s["quic"]
        print(f"=== {s['file']} ===")
        print(f"packets={s['packets']} bytes={s['bytes']} flows={s['flows_total']} "
              f"with_payload={s['flows_with_payload']} by_proto={s['by_proto']}")
        for proto in ("TCP", "UDP"):
            if proto not in s["by_proto"]:
                continue
            exc = " ".join(f"ex{i}={s['ex_counts'][f'ex{i}'][proto]}" for i in range(1, 6))
            print(f"  {proto}: exempted={s['exempted'][proto]} blocked={s['blocked'][proto]} | {exc}")
        if "UDP" in s["by_proto"]:
            print(f"  QUIC Initial: initial={q['initial']} ge1200={q['ge_1200']} "
                  f"header_ok={q['header_ok']} decrypt_ok={q['decrypt_ok']} "
                  f"sni={q['sni_extracted']} src>=dst={q['src_ge_dst_port']}")
            print(f"  QUIC parse_status={q['parse_status']}")
            if q["sni_hosts"]:
                print(f"  QUIC SNI hosts={q['sni_hosts']}")

    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w") as f:
            json.dump({"summaries": summaries, "rows": all_rows}, f, indent=2)
    if args.csv:
        os.makedirs(os.path.dirname(os.path.abspath(args.csv)), exist_ok=True)
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
            w.writeheader()
            for r in all_rows:
                w.writerow(r)
    return 0


if __name__ == "__main__":
    sys.exit(main())
