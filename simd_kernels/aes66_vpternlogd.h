/*
 * Copyright (c) 2026 Houssem Aguentil (Impius-Lab)
 *
 * Dual-licensed under either of:
 *   - MIT License (../LICENSE-MIT)
 *   - Apache License, Version 2.0 (../LICENSE-APACHE)
 * at your option.
 *
 * AES-66: Flat 66-Gate, Depth-20 Bitsliced FIPS 197 AES S-Box (`VPTERNLOGD`)
 *
 * Synthesized via cross-stage VPTERNLOGD fusion across 8,160 Canright /
 * Boyar-Peralta composite tower bases (Wave 45 Note 292, mode=PB_top,
 * gates=66, depth=20, ar<=2=11, witness sha256=fd3591c3b831fd2a) and
 * bit-exact certified across all 256/256 byte inputs by AXIOM v12.2.0
 * Tier3BvLratZeroTrust (`aes66_vpt_vs_fips197_equiv`, 9,376 RUP, 0 RAT, 0 Z3).
 *
 * Bit convention:
 *   - `in[0]..in[7]`   hold LSB-first bitsliced input planes (`in[0]` = bit 0).
 *   - `out[0]..out[7]` hold LSB-first bitsliced FIPS 197 S-box output planes.
 *   - `imm8` matches Intel `VPTERNLOGD(a, b, c, imm8)` bit-indexing:
 *     bit `((a << 2) | (b << 1) | c)` of `imm8` (`A=0xF0, B=0xCC, C=0xAA`).
 *   - Constant-time (zero data-dependent branches or table lookups).
 */

#ifndef ZK_BILINEAR_OPT_AES66_VPTERNLOGD_H
#define ZK_BILINEAR_OPT_AES66_VPTERNLOGD_H

#include <stdint.h>

#if defined(__AVX512F__)
#include <immintrin.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define AES66_GATE_COUNT 66u
#define AES66_CIRCUIT_DEPTH 20u
#define AES66_LE2_GATE_COUNT 11u

/* Portable constant-time 64-way bitsliced ternary logic matching VPTERNLOGD imm8. */
static inline uint64_t aes66_vpt_u64(uint64_t a, uint64_t b, uint64_t c, uint8_t imm8) {
    uint64_t na = ~a;
    uint64_t nb = ~b;
    uint64_t nc = ~c;
    uint64_t r = 0u;
    if (imm8 & 0x01u) r |= na & nb & nc;
    if (imm8 & 0x02u) r |= na & nb & c;
    if (imm8 & 0x04u) r |= na & b  & nc;
    if (imm8 & 0x08u) r |= na & b  & c;
    if (imm8 & 0x10u) r |= a  & nb & nc;
    if (imm8 & 0x20u) r |= a  & nb & c;
    if (imm8 & 0x40u) r |= a  & b  & nc;
    if (imm8 & 0x80u) r |= a  & b  & c;
    return r;
}

/* Single source of truth for the 66-gate depth-20 AES-66 VPTERNLOGD DAG. */
#define AES66_EVAL_DAG(T, VPT, out, in) \
    do { \
        T w0 = (in)[0], w1 = (in)[1], w2 = (in)[2], w3 = (in)[3]; \
        T w4 = (in)[4], w5 = (in)[5], w6 = (in)[6], w7 = (in)[7]; \
        T w8  = VPT(w0,  w5,  w6,  150); \
        T w9  = VPT(w1,  w2,  w5,  150); \
        T w10 = VPT(w0,  w1,  w4,  150); \
        T w11 = VPT(w0,  w3,  w9,  102); \
        T w12 = VPT(w0,  w6,  w9,  102); \
        T w13 = VPT(w0,  w3,  w9,  150); \
        T w14 = VPT(w3,  w8,  w9,  150); \
        T w15 = VPT(w2,  w4,  w8,  150); \
        T w16 = VPT(w3,  w7,  w10, 150); \
        T w17 = VPT(w0,  w1,  w16, 90);  \
        T w18 = VPT(w0,  w14, w16, 102); \
        T w19 = VPT(w2,  w7,  w14, 150); \
        T w20 = VPT(w4,  w12, w16, 150); \
        T w21 = VPT(w0,  w8,  w16, 150); \
        T w22 = VPT(w2,  w8,  w16, 150); \
        T w23 = VPT(w4,  w7,  w11, 150); \
        T w24 = VPT(w9,  w14, w19, 106); \
        T w25 = VPT(w16, w18, w20, 120); \
        T w26 = VPT(w0,  w2,  w23, 108); \
        T w27 = VPT(w16, w19, w26, 106); \
        T w28 = VPT(w15, w17, w26, 106); \
        T w29 = VPT(w8,  w12, w14, 106); \
        T w30 = VPT(w1,  w6,  w11, 120); \
        T w31 = VPT(w10, w15, w21, 108); \
        T w32 = VPT(w3,  w13, w22, 120); \
        T w33 = VPT(w24, w27, w29, 150); \
        T w34 = VPT(w24, w28, w30, 150); \
        T w35 = VPT(w25, w27, w31, 150); \
        T w36 = VPT(w25, w28, w32, 150); \
        T w37 = VPT(w33, w34, w36, 28);  \
        T w38 = VPT(w33, w35, w37, 106); \
        T w39 = VPT(w33, w36, w38, 210); \
        T w40 = VPT(w34, w36, w38, 216); \
        T w41 = VPT(w34, w39, w40, 214); \
        T w42 = VPT(w35, w36, w39, 156); \
        T w43 = VPT(w35, w40, w42, 210); \
        T w44 = VPT(w38, w42, w43, 102); \
        T w45 = VPT(w38, w41, w42, 60);  \
        T w46 = VPT(w38, w42, w43, 60);  \
        T w47 = VPT(w41, w42, w43, 90);  \
        T w48 = VPT(w42, w44, w45, 102); \
        T w49 = VPT(w0,  w9,  w44, 136); \
        T w50 = VPT(w15, w46, w49, 106); \
        T w51 = VPT(w0,  w10, w38, 136); \
        T w52 = VPT(w20, w45, w51, 106); \
        T w53 = VPT(w19, w48, w52, 106); \
        T w54 = VPT(w22, w41, w51, 106); \
        T w55 = VPT(w23, w47, w53, 106); \
        T w56 = VPT(w6,  w43, w54, 106); \
        T w57 = VPT(w8,  w42, w55, 106); \
        T w58 = VPT(w16, w48, w56, 106); \
        T w59 = VPT(w0,  w47, w58, 106); \
        T w60 = VPT(w18, w45, w59, 106); \
        T w61 = VPT(w14, w44, w56, 106); \
        T w62 = VPT(w57, w59, w61, 105); \
        T w63 = VPT(w21, w38, w60, 106); \
        T w64 = VPT(w12, w42, w63, 149); \
        T w65 = VPT(w49, w52, w63, 105); \
        T w66 = VPT(w55, w56, w63, 150); \
        T w67 = VPT(w13, w41, w60, 106); \
        T w68 = VPT(w17, w46, w64, 149); \
        T w69 = VPT(w58, w67, w68, 105); \
        T w70 = VPT(w11, w43, w57, 106); \
        T w71 = VPT(w63, w67, w70, 150); \
        T w72 = VPT(w50, w53, w63, 150); \
        T w73 = VPT(w54, w62, w72, 105); \
        (out)[0] = w69; \
        (out)[1] = w64; \
        (out)[2] = w73; \
        (out)[3] = w55; \
        (out)[4] = w71; \
        (out)[5] = w65; \
        (out)[6] = w62; \
        (out)[7] = w66; \
    } while (0)

/* Evaluate 64 parallel AES S-boxes in portable constant-time C99 (`uint64_t` bit-planes). */
static inline void aes66_sbox_bitslice_u64(uint64_t out[8], const uint64_t in[8]) {
    AES66_EVAL_DAG(uint64_t, aes66_vpt_u64, out, in);
}

/* Evaluate a single AES S-box byte via constant-time 64-bit bitslicing. */
static inline uint8_t aes66_sbox_u8(uint8_t x) {
    uint64_t in[8];
    uint64_t out[8];
    for (unsigned i = 0u; i < 8u; ++i) {
        in[i] = (uint64_t)(-(int64_t)((x >> i) & 1u));
    }
    aes66_sbox_bitslice_u64(out, in);
    uint8_t y = 0u;
    for (unsigned i = 0u; i < 8u; ++i) {
        y |= (uint8_t)((out[i] & 1u) << i);
    }
    return y;
}

#if defined(__AVX512F__)
#define AES66_VPT_AVX512(a, b, c, imm8) _mm512_ternarylogic_epi32((a), (b), (c), (imm8))

/* Evaluate 512 parallel AES S-boxes in 66 AVX-512F VPTERNLOGD instructions (0.1289 insn/byte). */
static inline void aes66_sbox_bitslice_avx512(__m512i out[8], const __m512i in[8]) {
    AES66_EVAL_DAG(__m512i, AES66_VPT_AVX512, out, in);
}
#endif

#if defined(__AVX512VL__)
#define AES66_VPT_AVX512VL_256(a, b, c, imm8) _mm256_ternarylogic_epi32((a), (b), (c), (imm8))
#define AES66_VPT_AVX512VL_128(a, b, c, imm8) _mm_ternarylogic_epi32((a), (b), (c), (imm8))

/* Evaluate 256 parallel AES S-boxes via AVX-512VL 256-bit VPTERNLOGD. */
static inline void aes66_sbox_bitslice_avx512vl_256(__m256i out[8], const __m256i in[8]) {
    AES66_EVAL_DAG(__m256i, AES66_VPT_AVX512VL_256, out, in);
}

/* Evaluate 128 parallel AES S-boxes via AVX-512VL 128-bit VPTERNLOGD. */
static inline void aes66_sbox_bitslice_avx512vl_128(__m128i out[8], const __m128i in[8]) {
    AES66_EVAL_DAG(__m128i, AES66_VPT_AVX512VL_128, out, in);
}
#endif

#ifdef __cplusplus
}
#endif

#endif /* ZK_BILINEAR_OPT_AES66_VPTERNLOGD_H */
