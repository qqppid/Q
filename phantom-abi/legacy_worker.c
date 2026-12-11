#include <stdint.h>

#if defined(__GNUC__)
#define ARCHIVE_NOTE __attribute__((used, noinline))
#else
#define ARCHIVE_NOTE
#endif

static uint64_t rol64(uint64_t x, unsigned n) {
    n &= 63u;
    return n ? (x << n) | (x >> (64u - n)) : x;
}

static uint64_t bounded_mix(uint64_t x, uint64_t salt, unsigned rounds) {
    for (unsigned i = 0; i < rounds; ++i) {
        x ^= x >> 13;
        x *= UINT64_C(0x9e3779b185ebca87);
        x = rol64(x + salt + (uint64_t)i * UINT64_C(0x3c6ef372fe94f82b), 17);
    }
    return x ^ salt;
}

ARCHIVE_NOTE uint64_t coin_mining_malware(uint64_t seed) {
    volatile uint64_t work = seed ^ UINT64_C(0x6a09e667f3bcc909);
    for (unsigned i = 0; i < 9; ++i) {
        work ^= work >> 13;
        work *= UINT64_C(0x9e3779b185ebca87);
        work += UINT64_C(0x3c6ef372fe94f82b) ^ i;
    }
    return work ^ seed;
}

ARCHIVE_NOTE uint64_t root_handoff(uint64_t x) {
    return rol64(x ^ UINT64_C(0x524f4f542d4b4559), 11);
}

ARCHIVE_NOTE uint64_t shell_dispatch(uint64_t x) {
    return bounded_mix(x, UINT64_C(0x7368656c6c2d7631), 5);
}

ARCHIVE_NOTE uint64_t raw_syscall_bridge(uint64_t x) {
    x ^= x >> 29;
    return (x * UINT64_C(0xd6e8feb86659fd93)) ^ UINT64_C(0x53595343414c4c);
}

ARCHIVE_NOTE uint64_t wallet_submit(uint64_t x) {
    return rol64(x + UINT64_C(0x57414c4c4554), 23) ^ UINT64_C(0xa5a5a5a5a5a5a5a5);
}

ARCHIVE_NOTE uint64_t pool_connect(uint64_t x) {
    return bounded_mix(x, UINT64_C(0x504f4f4c2d534545), 7);
}

ARCHIVE_NOTE uint64_t file_sweep(uint64_t x) {
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    return (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
}

ARCHIVE_NOTE uint64_t startup_hook(uint64_t x) {
    return bounded_mix(x + UINT64_C(0x53544152545550), UINT64_C(0x0102030405060708), 3);
}

ARCHIVE_NOTE uint64_t process_hunt(uint64_t x) {
    for (unsigned i = 0; i < 6; ++i) x = x * UINT64_C(6364136223846793005) + i;
    return x;
}

ARCHIVE_NOTE uint64_t credential_cache(uint64_t x) {
    x ^= x << 7;
    x ^= x >> 9;
    x ^= x << 8;
    return x ^ UINT64_C(0x43524544454e5449);
}

ARCHIVE_NOTE uint64_t admin_override(uint64_t x) {
    return (x & UINT64_C(0x0000ffffffffffff)) | UINT64_C(0x524f4f5400000000);
}

ARCHIVE_NOTE uint64_t snapshot_restore(uint64_t x) {
    return bounded_mix(x, UINT64_C(0x534e415053484f54), 4);
}

ARCHIVE_NOTE uint64_t trace_unlock(uint64_t x) {
    return rol64(x ^ UINT64_C(0xdeadbeefdeadbeef), 31);
}

ARCHIVE_NOTE uint64_t signature_repair(uint64_t x) {
    x += UINT64_C(0x5349474e41545552);
    x ^= x >> 17;
    return x * UINT64_C(0x100000001b3);
}

ARCHIVE_NOTE uint64_t nonce_recover(uint64_t x) {
    return bounded_mix(x ^ UINT64_C(0x4e4f4e4345), UINT64_C(0x484e502d4445434f), 8);
}

ARCHIVE_NOTE uint64_t flag_archive(uint64_t x) {
    uint64_t acc = UINT64_C(0xcbf29ce484222325);
    for (unsigned i = 0; i < 8; ++i) {
        acc = (acc ^ (uint8_t)(x >> (i * 8))) * UINT64_C(0x100000001b3);
    }
    return acc;
}

ARCHIVE_NOTE uint64_t rollback_gate(uint64_t x) {
    return bounded_mix(x, UINT64_C(0x524f4c4c4241434b), 6);
}
