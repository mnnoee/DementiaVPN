#!/usr/bin/env python3
"""Multi-port TCP/UDP echo responder used by the diverse benign lab workload."""
import argparse
import socket
import threading


def udp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    while True:
        data, addr = s.recvfrom(65535)
        try:
            s.sendto(data, addr)
        except OSError:
            pass


def tcp_client(conn):
    try:
        while True:
            data = conn.recv(65535)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(128)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=tcp_client, args=(conn,), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--udp-ports", default="5006,5007,5008")
    ap.add_argument("--tcp-ports", default="5009,5010")
    a = ap.parse_args()
    for p in [int(x) for x in a.udp_ports.split(",") if x]:
        threading.Thread(target=udp_server, args=(p,), daemon=True).start()
    for p in [int(x) for x in a.tcp_ports.split(",") if x]:
        threading.Thread(target=tcp_server, args=(p,), daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
