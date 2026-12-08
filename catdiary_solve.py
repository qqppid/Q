#!/usr/bin/env python3
"""
Solver for the Dreamhack "cat diary" challenge (cat dirary).

The server is a uWebSockets C++ app.  The web client (index.html) opens a
WebSocket to /ws, sends:

    {"command":"set_info","Y":...,"M":...,"D":...,"name":...}
    {"command":"get_text","text_index":N}          (N = 1,2,3)

and receives each memo back as a *binary* frame (a Blob).  The client's
decrypt() is left as a TODO.

Reversing ./server shows every memo is encrypted with a repeating 8-byte XOR
key:

    out[i] = plain[i] ^ key[i & 7]

The key is derived at start-up from two 64-bit values seeded from
/dev/random, so it is effectively a *fixed random 8-byte key per server
instance*, identical for all three memos and independent of Y/M/D (verified
empirically against the provided binary).  That makes this a classic
repeating-key-XOR break with a known key length of 8 and three ciphertexts
that share the key.

This script:
  1. speaks the WebSocket protocol with pure stdlib (no deps),
  2. pulls the three encrypted memos,
  3. recovers the 8-byte key (crib "DH{" + printable-text scoring),
  4. prints the decrypted memos and the DH{...} flag.

usage: python3 catdiary_solve.py [host] [port]
"""
import socket, base64, os, struct, json, sys, re, string

KEYLEN = 8
FLAG_RE = re.compile(rb"DH\{[ -~]{1,200}?\}")
FLAG_CHARS = set((string.ascii_letters + string.digits + "_{}!?.-@#$%&*").encode())


# ---------------------------------------------------------------- websocket
def ws_connect(host, port, path="/ws", timeout=20):
    s = socket.create_connection((host, port), timeout=timeout)
    k = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {k}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    s.sendall(req.encode())
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("handshake connection closed")
        buf.extend(chunk)
    head, _, rest = bytes(buf).partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0]
    if b"101" not in status:
        raise RuntimeError("handshake failed: " + status.decode(errors="replace"))
    return s, bytearray(rest)


def ws_send(s, data, opcode=0x1):
    if isinstance(data, str):
        data = data.encode()
    b = bytearray([0x80 | opcode])
    mask = os.urandom(4)
    n = len(data)
    if n < 126:
        b.append(0x80 | n)
    elif n < 65536:
        b.append(0x80 | 126); b += struct.pack(">H", n)
    else:
        b.append(0x80 | 127); b += struct.pack(">Q", n)
    b += mask
    b += bytes(c ^ mask[i % 4] for i, c in enumerate(data))
    s.sendall(bytes(b))


def ws_frame(s, buf):
    def need(n):
        while len(buf) < n:
            chunk = s.recv(4096)
            if not chunk:
                raise RuntimeError("connection closed mid-frame")
            buf.extend(chunk)
    need(2)
    b1 = buf[1]
    opcode = buf[0] & 0x0F
    masked = b1 & 0x80
    ln = b1 & 0x7F
    off = 2
    if ln == 126:
        need(4); ln = struct.unpack(">H", buf[2:4])[0]; off = 4
    elif ln == 127:
        need(10); ln = struct.unpack(">Q", buf[2:10])[0]; off = 10
    mk = b""
    if masked:
        need(off + 4); mk = bytes(buf[off:off + 4]); off += 4
    need(off + ln)
    payload = bytes(buf[off:off + ln])
    del buf[:off + ln]
    if mk:
        payload = bytes(c ^ mk[i % 4] for i, c in enumerate(payload))
    return opcode, payload


def fetch_memos(host, port):
    s, buf = ws_connect(host, port)
    # Y/M/D do not affect the key; send the client's values for parity.
    ws_send(s, json.dumps({"command": "set_info", "Y": 1990, "M": 7, "D": 12,
                           "name": "dreamhack"}))
    for idx in (1, 2, 3):
        ws_send(s, json.dumps({"command": "get_text", "text_index": idx}))
    s.settimeout(15)
    memos = []
    while len(memos) < 3:
        try:
            op, payload = ws_frame(s, buf)
        except (socket.timeout, RuntimeError) as e:
            print(f"[!] stopped receiving: {e}", file=sys.stderr)
            break
        if op == 0x8:          # close
            break
        if op == 0x9:          # ping -> pong
            ws_send(s, payload, opcode=0xA); continue
        if op == 0x1:          # text, e.g. "OK!" / error
            print(f"[text] {payload.decode(errors='replace')}", file=sys.stderr)
            continue
        if op == 0x2:          # binary -> encrypted memo
            memos.append(payload)
    try:
        ws_send(s, b"", opcode=0x8)
    except Exception:
        pass
    s.close()
    return memos


# ------------------------------------------------------------- xor cracking
def score_byte(p):
    """Higher = more text-like for a single plaintext byte."""
    if p == 0x20:
        return 6
    if 0x61 <= p <= 0x7A:            # lowercase
        return 5
    if 0x41 <= p <= 0x5A:            # uppercase
        return 3
    if 0x30 <= p <= 0x39:            # digit
        return 3
    if p in (0x0A, 0x0D, 0x09):      # whitespace
        return 2
    if 0x20 <= p <= 0x7E:            # other printable ascii
        return 1
    if p >= 0x80:                    # utf-8 continuation (korean etc.)
        return 0
    return -6                        # control -> unlikely


def key_by_scoring(memos):
    key = bytearray(KEYLEN)
    for col in range(KEYLEN):
        col_bytes = [m[i] for m in memos for i in range(col, len(m), KEYLEN)]
        best_k, best_s = 0, -10 ** 9
        for k in range(256):
            sc = sum(score_byte(c ^ k) for c in col_bytes)
            if sc > best_s:
                best_s, best_k = sc, k
        key[col] = best_k
    return bytes(key)


def keys_by_crib(memos, crib=b"DH{"):
    """Every placement of the crib that stays printable yields 3 key bytes;
    fill the remaining 5 positions by per-column printable scoring."""
    cands = []
    for mi, m in enumerate(memos):
        for p in range(0, len(m) - len(crib) + 1):
            kb = {}
            ok = True
            for j, ch in enumerate(crib):
                kb[(p + j) % KEYLEN] = m[p + j] ^ ch
            # fill the rest with scoring, but respect crib-fixed positions
            key = bytearray(KEYLEN)
            for col in range(KEYLEN):
                if col in kb:
                    key[col] = kb[col]
                    continue
                col_bytes = [mm[i] for mm in memos for i in range(col, len(mm), KEYLEN)]
                best_k, best_s = 0, -10 ** 9
                for k in range(256):
                    sc = sum(score_byte(c ^ k) for c in col_bytes)
                    if sc > best_s:
                        best_s, best_k = sc, k
                key[col] = best_k
            cands.append(bytes(key))
    return cands


def decrypt(memo, key):
    return bytes(c ^ key[i % KEYLEN] for i, c in enumerate(memo))


def dump(memos, key, label):
    print(f"\n--- decryption with key {key.hex()} ({label}) ---")
    blob = bytearray()
    for i, m in enumerate(memos, 1):
        pt = decrypt(m, key)
        blob += pt + b"\n"
        print(f"memo {i}: {pt.decode(errors='replace')!r}")
    return bytes(blob)


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "host3.dreamhack.games"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 20580

    print(f"[*] connecting to {host}:{port}")
    memos = fetch_memos(host, port)
    if not memos:
        print("[!] no memos received (is the instance running?)")
        sys.exit(1)

    print(f"[*] received {len(memos)} encrypted memo(s):")
    for i, m in enumerate(memos, 1):
        print(f"    memo {i}: len={len(m)} hex={m.hex()}")

    found = None

    # 1) crib-based candidates (strongest for an ASCII DH{...} flag)
    for key in keys_by_crib(memos):
        blob = b"".join(decrypt(m, key) for m in memos)
        m = FLAG_RE.search(blob)
        if m and all(b in FLAG_CHARS or b in b"{}" for b in m.group(0)):
            found = m.group(0)
            dump(memos, key, "crib DH{")
            break

    # 2) plain printable scoring (prints readable memos regardless)
    kstat = key_by_scoring(memos)
    blob = dump(memos, kstat, "printable scoring")
    if not found:
        m = FLAG_RE.search(blob)
        if m:
            found = m.group(0)

    # 3) last resort: scan every crib decryption's blob for the flag regex
    if not found:
        for key in keys_by_crib(memos):
            blob = b"".join(decrypt(m, key) for m in memos)
            m = FLAG_RE.search(blob)
            if m:
                found = m.group(0)
                dump(memos, key, "crib scan")
                break

    print("\n" + "=" * 60)
    if found:
        print("FLAG:", found.decode(errors="replace"))
    else:
        print("[!] flag not auto-recovered.")
        print("    Raw ciphertext hex is printed above — break the 8-byte")
        print("    repeating XOR key manually from the logs if needed.")
        sys.exit(2)


if __name__ == "__main__":
    main()
