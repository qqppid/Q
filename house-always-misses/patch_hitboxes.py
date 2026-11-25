#!/usr/bin/env python3
"""
The House Always Misses (POCTF2026-GH03) - hitbox patcher.

Hit detection in gallery.gd is a point query against each target's HitShape
(collision_mask 1).  The shape sizes live in the exported .scn resources
inside the PCK appended to the game binary.  This patches them in place
(same file sizes, so the PCK directory stays valid):

    duck   CapsuleShape2D  r 45  h 92   -> r 2000 h 4000   (10 pts)
    flip   CircleShape2D   r 39         -> r 2000          (25 pts)
    popup  RectangleShape2D 149x149     -> 4000x4000       (50 pts)
    civilian RectangleShape2D 108x110   -> 1x1             (-50 pts, never hit)

Usage:  python3 patch_hitboxes.py POCTF2026-GH03.x86_64 [POCTF2026-GH03.patched.x86_64]
        python3 patch_hitboxes.py POCTF2026-GH03.exe     [POCTF2026-GH03.patched.exe]

Put game.token and team.key next to the patched binary and run it.
"""
import hashlib
import os
import shutil
import struct
import sys

# scene name -> list of (offset inside the .scn, expected original f32, new f32)
PATCHES = {
    "duck": [(447, 45.0, 2000.0), (459, 92.0, 4000.0)],
    "civilian": [(628, 108.0, 1.0), (632, 110.0, 1.0)],
    "flip_target": [(644, None, 2000.0)],  # radius ~39.0128
    "popup_target": [(448, 149.0, 4000.0), (452, 149.0, 4000.0)],
}


def find_pck(f, size):
    """Return (pack_start, pack_size). Handles the 'size + GDPC' trailer."""
    f.seek(size - 12)
    tail = f.read(12)
    if tail[8:] == b"GDPC":
        psize = struct.unpack("<Q", tail[:8])[0]
        start = size - 12 - psize
        f.seek(start)
        if f.read(4) == b"GDPC":
            return start, psize
    # fallback: scan for a v4 pack header (Windows exe embeds it as a section)
    data = open(f.name, "rb").read()
    pos = -1
    while True:
        pos = data.find(b"GDPC", pos + 1)
        if pos < 0:
            break
        ver, maj = struct.unpack_from("<II", data, pos + 4)
        if ver == 4 and maj == 4:
            return pos, size - pos
    sys.exit("could not locate embedded PCK")


def main():
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else src.replace("POCTF2026-GH03", "POCTF2026-GH03.patched", 1)
    if dst == src:
        dst = src + ".patched"
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o755)

    with open(dst, "r+b") as f:
        size = os.path.getsize(dst)
        base, _ = find_pck(f, size)
        f.seek(base + 4)
        ver, vmaj, vmin, vpatch, flags, filebase, dirofs = struct.unpack("<IIIIIQQ", f.read(36))
        # header: ver maj min patch flags filebase dirofs
        rel = bool(flags & 2)
        fb = base + filebase if rel else filebase
        f.seek(base + dirofs)
        n = struct.unpack("<I", f.read(4))[0]
        entries = []
        for _ in range(n):
            plen = struct.unpack("<I", f.read(4))[0]
            path = f.read(plen).rstrip(b"\0").decode()
            md5_pos = f.tell() + 16
            ofs, sz = struct.unpack("<QQ", f.read(16))
            f.read(16)  # md5
            f.read(4)  # flags
            entries.append((path, fb + ofs, sz, md5_pos))

        done = set()
        for path, abs_ofs, sz, md5_pos in entries:
            if not path.startswith(".godot/exported/") or not path.endswith(".scn"):
                continue
            for name, plist in PATCHES.items():
                if not path.endswith("-%s.scn" % name):
                    continue
                f.seek(abs_ofs)
                blob = bytearray(f.read(sz))
                for off, expect, new in plist:
                    old = struct.unpack_from("<f", blob, off)[0]
                    if expect is not None and abs(old - expect) > 1e-3:
                        sys.exit("%s: unexpected value %r at %d (build differs?)" % (path, old, off))
                    if expect is None and not (30 < old < 50):
                        sys.exit("%s: unexpected value %r at %d" % (path, old, off))
                    struct.pack_into("<f", blob, off, new)
                f.seek(abs_ofs)
                f.write(blob)
                f.seek(md5_pos)  # keep the directory md5 consistent
                f.write(hashlib.md5(blob).digest())
                done.add(name)
                print("patched", name)
        missing = set(PATCHES) - done
        if missing:
            sys.exit("not patched: %s" % ", ".join(sorted(missing)))
    print("wrote", dst)


if __name__ == "__main__":
    main()
