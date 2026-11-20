#!/usr/bin/env python3
"""Simple line-oriented interactive client for the pocket-calculator challenge.

Reads a script of lines to send from a file (default: ctf/commands.txt),
sends each line with a small delay, and prints everything the server sends
back, clearly interleaved with what we sent. No external deps (no pwntools)
so it runs on a bare GitHub Actions runner.
"""
import socket
import sys
import time

HOST = "127.0.0.1"
PORT = 1337


def recv_all(sock, timeout=1.5):
    sock.settimeout(timeout)
    chunks = []
    try:
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    except socket.timeout:
        pass
    return b"".join(chunks)


def main():
    script_path = sys.argv[1] if len(sys.argv) > 1 else "ctf/commands.txt"
    with open(script_path, "r") as f:
        lines = [l.rstrip("\n") for l in f if not l.startswith("#")]

    sock = socket.create_connection((HOST, PORT), timeout=10)
    print("=== connected ===", flush=True)

    banner = recv_all(sock, 1.0)
    print(banner.decode(errors="replace"), end="", flush=True)

    for line in lines:
        if line.strip() == "":
            continue
        print(f">>> {line!r}", flush=True)
        sock.sendall((line + "\n").encode())
        time.sleep(0.15)
        out = recv_all(sock, 1.0)
        print(out.decode(errors="replace"), end="", flush=True)
        print("--- end of response ---", flush=True)

    print("=== draining remaining output ===", flush=True)
    time.sleep(0.5)
    rest = recv_all(sock, 2.0)
    print(rest.decode(errors="replace"), end="", flush=True)

    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    final = recv_all(sock, 2.0)
    print(final.decode(errors="replace"), end="", flush=True)
    print("=== closed ===", flush=True)
    sock.close()


if __name__ == "__main__":
    main()
