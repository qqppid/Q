#!/usr/bin/env python3
"""Solver for the "instagram" (DEAN - instagram) reversing challenge.

instagram.exe is a C++ "For You" feed CLI that calls into a Rust library which
runs a SQLite query with custom scalar functions (blob_pick, baseline,
lane_seed, tap_bias, pack_word, bxor).  The exe is only parsed here, never run.

What the binary does, per ranking pass at round r (0 = startup, +1 per refresh):
  * public score  = log2/sqrt/cbrt engagement terms + hashtag bonuses
  * f2            = username/hashtag "smoothing" term
  * d0, d1        = Rust "trust calibration" terms (fixed-point, 2^-20)
  * fingerprint   = (blob[F[r]+slot] ^ lane_seed(seed^post_id, slot, r)
                     ^ baseline(29-slot) ^ previous_rank) & 31
  * score         = floor((f2+pub+d0+d1)*1000)/1000 + fingerprint/1e5
    (so the CSV export leaks the fingerprint in the last two decimals)
  Posts are sorted by score; `refresh` adds engagement taken from the SQL
  refresh_mask / velocity_hint words.

`export` prints stability_token = hash of 30 characters picked from a
rotating/swapped copy of the alphabet "DH{}R3vrse_1ntagmd0fuilywbhp24co",
one per ranked post, indexed by (state + fingerprint).  The session blob hides
5-bit deltas in three finger regions: 0x5c (round 0, 30 posts), 0x7a (round 1,
30 posts) and 0x110 (round 2, top 11 posts).  Feeding the exact fingerprints
through the picker and carrying the picker state (alphabet, index, hash)
across the exports of rounds 0, 1, 2 yields the flag.  (The shipped binary
re-seeds the picker on every export and re-reads the fingerprint as
floor(score*1e5) % 100, which float error can make off by one, so it never
prints the flag itself.)

usage: python3 solve.py path/to/instagram.exe
"""
import math
import struct
import sys

M64 = (1 << 64) - 1

# Initial posts, as written by the C++ feed constructor (0x1400324e0):
# post_id, username, hashtags, likes, comments, shares, saves, watch_ms,
# views, age_minutes, w9c, is_reel, close_friend, a2
POSTS = [
    (48173, 'sora.daily', '#film #morningwalk #softlight', 2284, 186, 204, 421, 982000, 12450, 44, 87, 0, 1, 2),
    (59204, 'night.frame', '#night #cityglow #neon', 2518, 203, 291, 447, 1102000, 14330, 28, 79, 1, 0, 4),
    (18731, 'grain.archive', '#film #archive #35mm', 1843, 174, 198, 411, 945000, 11820, 62, 82, 0, 1, 3),
    (55312, 'urbanbloom', '#street #colorgrade #commute', 2011, 152, 214, 366, 888000, 11190, 53, 68, 0, 0, 1),
    (90417, 'lavender.loop', '#reel #slowmo #windowseat', 2794, 248, 316, 452, 1245000, 15880, 23, 72, 1, 0, 5),
    (73108, 'cinder.coffee', '#coffee #counter #portrait', 1632, 133, 149, 279, 736000, 10140, 81, 74, 0, 1, 1),
    (31544, 'afterglow.fm', '#music #vinyl #warmtone', 1927, 147, 201, 318, 803000, 10390, 67, 77, 0, 0, 2),
    (66851, 'tracelight', '#reel #subway #motionblur', 2862, 227, 359, 501, 1338000, 16410, 19, 75, 1, 0, 5),
    (42016, 'weathered.notes', '#desk #letters #brown', 1458, 118, 121, 301, 691000, 9640, 97, 91, 0, 1, 1),
    (81267, 'pixel.harbor', '#harbor #bluehour #wind', 2211, 198, 246, 382, 964000, 12680, 48, 70, 0, 0, 2),
    (24790, 'dust.and.daylight', '#window #quiet #film', 1764, 131, 172, 334, 768000, 10170, 73, 88, 0, 1, 1),
    (51092, 'soft.static', '#reel #bedroompop #loop', 2677, 239, 308, 467, 1210000, 14910, 22, 69, 1, 0, 4),
    (69814, 'glassseason', '#mirror #portrait #sunday', 1587, 122, 142, 285, 722000, 9830, 86, 63, 0, 0, 1),
    (27431, 'juniper.wav', '#cassette #greenroom #slow', 1718, 141, 177, 329, 779000, 10440, 65, 76, 0, 1, 2),
    (84509, 'vanta.pool', '#reel #rooftop #poollight', 2931, 251, 342, 498, 1365000, 16740, 17, 71, 1, 0, 5),
    (12976, 'bluehour.post', '#bluehour #commute #rain', 1891, 163, 189, 347, 824000, 10870, 61, 84, 0, 1, 2),
    (76205, 'mono.orbit', '#mono #gallery #shadow', 1984, 146, 193, 309, 792000, 10510, 59, 64, 0, 0, 1),
    (33648, 'pocket.sunset', '#sunset #train #story', 1544, 111, 132, 274, 705000, 9560, 92, 81, 0, 1, 3),
    (61940, 'rewind.rooms', '#reel #roomtour #warm', 2816, 214, 327, 473, 1281000, 15380, 21, 67, 1, 0, 4),
    (40823, 'motel.silence', '#motel #night #vacancy', 1672, 129, 151, 288, 741000, 9980, 85, 73, 0, 0, 2),
    (95601, 'brass.memory', '#portrait #brass #studio', 2334, 188, 236, 392, 978000, 12410, 39, 78, 0, 1, 1),
    (57018, 'satin.transfer', '#reel #fashionweek #grain', 3028, 244, 351, 505, 1412000, 17110, 16, 66, 1, 0, 5),
    (22357, 'opal.circuit', '#tech #desk #lightleak', 1819, 149, 182, 321, 784000, 10320, 70, 72, 0, 0, 2),
    (88366, 'aperture.ghost', '#reel #ghostsign #rain', 2741, 232, 337, 489, 1305000, 16050, 18, 73, 1, 0, 4),
    (36102, 'linen.transit', '#tram #linen #afternoon', 1492, 109, 124, 279, 698000, 9470, 94, 75, 0, 1, 1),
    (71429, 'still.after', '#stilllife #kitchen #quiet', 1596, 116, 138, 294, 726000, 9750, 88, 83, 0, 1, 1),
    (29880, 'bayside.errors', '#reel #seaglass #vacay', 2468, 204, 284, 416, 1076000, 13840, 34, 60, 1, 0, 3),
    (64071, 'sunday.index', '#indexcard #notes #tea', 1404, 102, 113, 257, 671000, 9230, 103, 85, 0, 1, 1),
    (51763, 'hush.window', '#rain #window #midnight', 1762, 144, 176, 338, 798000, 10360, 71, 80, 0, 1, 2),
    (77450, 'coastline.type', '#type #ocean #poster', 2077, 171, 211, 356, 852000, 10920, 57, 65, 0, 0, 2),
]

# Rust username-length table: address of the f64 used for strlen(username) = n
UNAME_VA = ([None, 0x1401AC630, 0x1401D7DA0, 0x1401D7DB8]
            + [0x1401AC638 + 8 * i for i in range(19)]   # n = 4 .. 22
            + [0x1401AC6D8, 0x1401AC6D0])                  # n = 23, 24


class Exe:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        pe = struct.unpack_from("<I", self.data, 0x3C)[0]
        nsec = struct.unpack_from("<H", self.data, pe + 6)[0]
        opt = struct.unpack_from("<H", self.data, pe + 20)[0]
        self.base = struct.unpack_from("<Q", self.data, pe + 24 + 24)[0]
        self.secs = []
        for i in range(nsec):
            o = pe + 24 + opt + 40 * i
            vsz, va, rsz, roff = struct.unpack_from("<IIII", self.data, o + 8)
            self.secs.append((va, max(vsz, rsz), roff))

    def read(self, va, n):
        rva = va - self.base
        for sva, ssz, roff in self.secs:
            if sva <= rva < sva + ssz:
                return self.data[roff + rva - sva: roff + rva - sva + n]
        raise ValueError(hex(va))

    def f64(self, va):
        return struct.unpack("<d", self.read(va, 8))[0]


def rol64(x, n):
    n &= 63
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def fmix64(x):
    x ^= x >> 33
    x = (x * 0xFF51AFD7ED558CCD) & M64
    x ^= x >> 33
    x = (x * 0xC4CEB9FE1A85EC53) & M64
    return x ^ (x >> 33)


def c_round(x):
    return math.floor(x + 0.5) if x >= 0 else -math.floor(-x + 0.5)


def fixed20(v):
    r = max(-2147483648.0, min(2147483647.0, c_round(v * 1048576.0)))
    return int(r) * 9.5367431640625e-07


def session_seed(blob):
    """Rust 0x1400067e0: hash of the session blob."""
    h = 0x94D049BB133111EB ^ len(blob)
    for i in range(min(0x20, len(blob))):
        if i & 1 and i % 3:
            continue
        s = i & 7
        b = ((blob[i] << s) | (blob[i] >> (8 - s))) & 0xFF
        x = (((i << s) & M64) ^ h ^ b) * 0x9E3779B97F4A7C15 & M64
        h = x ^ (x >> 29)
    return h ^ 0xA917F53C1D280067


class Feed:
    def __init__(self, exe):
        self.alpha = exe.read(0x1401D7058, 32)
        assert self.alpha.startswith(b"DH{}"), "unexpected alphabet"
        self.base = exe.read(0x1401AC7E0, 30)
        self.t2 = exe.read(0x1401AC809, 4)
        self.blob = exe.read(0x1401D7140, 0x200)
        self.finger = struct.unpack("<3Q", exe.read(0x1401AEC50, 24))
        self.export_t = struct.unpack("<3I", exe.read(0x1401D7078, 12))
        self.uname = [0.0] + [exe.f64(va) for va in UNAME_VA[1:]]
        self.seed = session_seed(self.blob)
        self.posts = [dict(slot=i, post_id=p[0], user=p[1], tags=p[2], likes=p[3], comments=p[4],
                           shares=p[5], saves=p[6], watch=p[7], views=p[8], age=p[9], w9c=p[10],
                           reel=p[11], cf=p[12], a2=p[13]) for i, p in enumerate(POSTS)]
        # picker state (carried across exports)
        self.S = bytearray(self.alpha)
        self.idx = ((self.seed >> 11) ^ 0xFFFFFFFB) & 0x1F
        self.h = fmix64(self.seed ^ 0x5349474E41545552)

    def lane_seed(self, s, slot, r):
        cl = (11 * r + 7 * slot) & 0xFF
        return ((s >> (((cl + 13) & 0xFF) & 63)) ^ rol64(s, cl)) & 0xFF

    def fingerprint(self, p, r, prev):
        fo = self.finger[r] if r < 3 else (0x5C if r % 2 == 0 else 0x7A)
        s = p["slot"]
        x = self.blob[fo + s] ^ self.lane_seed(self.seed ^ p["post_id"], s, r) ^ self.base[(29 - s) % 30]
        return (x ^ prev) & 31

    def masks(self, p, r):
        s, mo = p["slot"], (0x98 if r % 2 == 0 else 0xD4)
        a = self.blob[mo + s] ^ self.lane_seed(self.seed ^ 0xA4D1778855CC31E7, s, r)
        b = self.blob[mo + 30 + s] ^ self.lane_seed(self.seed ^ p["post_id"], 29 - s, r + 1)
        c = self.base[s % 30] ^ self.blob[0x10 + s % 16]
        pack = lambda *v: sum((x & 0xFF) << (8 * i) for i, x in enumerate(v))
        return pack(a, b, c, a ^ b ^ c ^ s), pack(b ^ 0x55, a ^ 0xA3, c ^ 0x1F, a + c)

    @staticmethod
    def pub(p):
        t = 0.74 if "film" in p["tags"] else 0.0
        if "night" in p["tags"] or "rain" in p["tags"]:
            t += 0.62
        if "reel" in p["tags"]:
            t += 0.41
        if "portrait" in p["tags"] or "window" in p["tags"]:
            t += 0.53
        s = math.sqrt(p["comments"] + 1.0) * 0.92 + math.log2(p["likes"] + 8.0) * 1.26
        s += math.cbrt(p["shares"] + 1.0) * 3.35
        s += math.sqrt(p["saves"] + 1.0) * 2.18
        s += p["watch"] / float(max(p["views"], 1)) * (0.018 if p["reel"] else 0.014)
        s += max(240.0 - p["age"], 0.0) * 0.024
        s += p["w9c"] * 0.071 + (1.45 if p["cf"] else 0.0)
        return t + s

    @staticmethod
    def f2(p):
        s = 0.0
        for c in p["user"].encode():
            if c == 0x61 or (0 <= c - 0x65 <= 0x10 and (0x10411 >> (c - 0x65)) & 1):
                s += 0.031
            elif c in (0x2E, 0x5F):
                s += 0.044
            else:
                s += (c % 7) * 3 / 1000.0
        s += 0.019 * p["tags"].count("#")
        return (((p["post_id"] >> 1) & 7) * 0.013 + s) + p["a2"] * 0.021

    def d0(self, p, r):
        s = p["slot"] % 30
        k = (self.t2[r & 3] ^ self.base[s] ^ self.blob[(0x3E if r & 1 else 0x20) + s]
             ^ self.lane_seed(self.seed, s, r)) & 0xFF
        return fixed20(p["tags"].count("#") * 0.021 + ((k - 64) / 18.0 + self.uname[min(len(p["user"]), 24)]))

    def d1(self, p, r, prev):
        b = (self.seed >> ((p["slot"] * 8) & 63)) & 0xFF
        v = (p["w9c"] & 7) * 0.017 + p["age"] * -0.0034
        v = b * 0.001953125 + v
        v = (prev & 7) * -0.009 + v
        return fixed20((r & 3) * 0.011 + v)

    def rank(self, r, prev):
        rows = {}
        for p in self.posts:
            s = p["slot"]
            fp = self.fingerprint(p, r, prev[s])
            x = ((self.f2(p) + self.pub(p)) + self.d0(p, r)) + self.d1(p, r, prev[s])
            k = math.floor(x * 1000.0)
            rows[s] = (k / 1000.0 + fp / 100000.0, k, fp)
        return sorted(rows, key=lambda s: -rows[s][0]), rows

    def export(self, r, order, rows, prev):
        out = bytearray()
        for pos, s in enumerate(order):
            _, kk, fp = rows[s]
            pid, ebp, esi = self.posts[s]["post_id"], prev[s], kk & 0x1F
            r12 = esi ^ self.export_t[r % 3] ^ ebp ^ pos
            k = ((pid >> 3) ^ (r * 9 + 5) ^ esi ^ ebp) & 0x1F
            m = (k ^ self.idx) & 0x1F
            self.S[:] = self.S[m:] + self.S[:m]
            j = (k + 11) & 0x1F
            self.S[k], self.S[j] = self.S[j], self.S[k]
            n = (ebp & 7) + 5
            self.S[:n] = self.S[:n][::-1]
            r8 = (self.idx + r12 + fp) & 0x1F
            c = self.S[r8]
            out.append(c)
            self.h = fmix64(((((pid << 8 ^ k) << 8 ^ esi) << 8 ^ c) & M64) ^ self.h ^ pos)
            self.idx = (r8 + self.idx + k + 3) & 0x1F
        return bytes(out)

    def refresh(self, r):
        for p in self.posts:
            esi, ecx = self.masks(p, r)
            p["likes"] += (30 if p["reel"] else 21) + (esi & 63)
            p["comments"] += (1 if p["cf"] else 0) + 2 + ((esi >> 6) & 15)
            p["shares"] += ((esi >> 11) & 31) + 4
            p["saves"] += ((ecx >> 3) & 31) + 3
            p["watch"] += ((ecx >> 8) & 0x1FFF) + 0x960
            p["views"] += ((esi >> 17) & 0x7F) + 0x4B
            p["age"] += ((ecx >> 19) & 31) + 11


def main():
    feed = Feed(Exe(sys.argv[1]))
    print(f"session seed = {feed.seed:#018x}")
    prev = list(range(30))
    stream = b""
    for r in range(3):
        order, rows = feed.rank(r, prev)
        picks = feed.export(r, order, rows, prev)
        print(f"round {r}: {picks.decode()}")
        stream += picks
        for pos, s in enumerate(order):
            prev[s] = pos
        feed.refresh(r)
    flag = stream[:stream.index(b"}") + 1].decode()
    assert flag.startswith("DH{"), "decode failed"
    print(flag)


if __name__ == "__main__":
    main()
