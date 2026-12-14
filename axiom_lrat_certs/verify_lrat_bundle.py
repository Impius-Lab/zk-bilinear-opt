#!/usr/bin/env python3
"""Standalone offline, selftest & live verifier for AXIOM v12.2.0 BV-LRAT certificates.

Zero third-party dependencies (Python 3.12+ stdlib only).
Default mode verifies manifest integrity, source SHA-256 digests, all 314 per-obligation
entries across 63 certified kernels (61 live .axiom kernels across 5 modules + 2 raw-CNF
inv16 exactness receipts; 337,986 vars, 1,093,115 clauses, 3,063,400 RUP steps, 0 RAT,
0 Z3), and exhaustive exact integer / GF(2^8) boundary invariants.

Flags:
  --selftest                 Run fail-first mutation suite (manifest, source, obligation,
                             live-receipt, and arithmetic boundary tampers).
  --live-axiom <axiom.exe>   Replay all 61 .axiom kernels live against AXIOM v12.2.0
                             verifying 100% of obligations 0..k-1 with Windows-safe Popen.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Any


BUNDLE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BUNDLE_DIR / "pqc_stark_lrat_receipts.json"

P_M31 = (1 << 31) - 1
P_BB = (1 << 31) - (1 << 27) + 1
P_KB = (1 << 31) - (1 << 24) + 1
Q_MLKEM = 3329
Q_MLDSA = 8380417

EXPECTED_TOTAL_KERNELS = 63
EXPECTED_LIVE_KERNELS = 61
EXPECTED_RAW_CNF_KERNELS = 2
EXPECTED_TOTAL_OBLIGATIONS = 314
EXPECTED_LIVE_OBLIGATIONS = 312
EXPECTED_TOTAL_VARS = 337986
EXPECTED_TOTAL_CLAUSES = 1093115
EXPECTED_TOTAL_RUP = 3063400

# Flat 66-gate depth-20 AES-66 VPTERNLOGD champion (Wave 45 Note 292, sha256:fd3591c3b831fd2a).
AES66_GATES: tuple[tuple[int, int, int, int], ...] = (
    (0, 5, 6, 150), (1, 2, 5, 150), (0, 1, 4, 150), (0, 3, 9, 102),
    (0, 6, 9, 102), (0, 3, 9, 150), (3, 8, 9, 150), (2, 4, 8, 150),
    (3, 7, 10, 150), (0, 1, 16, 90), (0, 14, 16, 102), (2, 7, 14, 150),
    (4, 12, 16, 150), (0, 8, 16, 150), (2, 8, 16, 150), (4, 7, 11, 150),
    (9, 14, 19, 106), (16, 18, 20, 120), (0, 2, 23, 108), (16, 19, 26, 106),
    (15, 17, 26, 106), (8, 12, 14, 106), (1, 6, 11, 120), (10, 15, 21, 108),
    (3, 13, 22, 120), (24, 27, 29, 150), (24, 28, 30, 150), (25, 27, 31, 150),
    (25, 28, 32, 150), (33, 34, 36, 28), (33, 35, 37, 106), (33, 36, 38, 210),
    (34, 36, 38, 216), (34, 39, 40, 214), (35, 36, 39, 156), (35, 40, 42, 210),
    (38, 42, 43, 102), (38, 41, 42, 60), (38, 42, 43, 60), (41, 42, 43, 90),
    (42, 44, 45, 102), (0, 9, 44, 136), (15, 46, 49, 106), (0, 10, 38, 136),
    (20, 45, 51, 106), (19, 48, 52, 106), (22, 41, 51, 106), (23, 47, 53, 106),
    (6, 43, 54, 106), (8, 42, 55, 106), (16, 48, 56, 106), (0, 47, 58, 106),
    (18, 45, 59, 106), (14, 44, 56, 106), (57, 59, 61, 105), (21, 38, 60, 106),
    (12, 42, 63, 149), (49, 52, 63, 105), (55, 56, 63, 150), (13, 41, 60, 106),
    (17, 46, 64, 149), (58, 67, 68, 105), (11, 43, 57, 106), (63, 67, 70, 150),
    (50, 53, 63, 150), (54, 62, 72, 105),
)
AES66_OUTS: tuple[int, ...] = (69, 64, 73, 55, 71, 65, 62, 66)
AES66_WITNESS_SHA16 = "fd3591c3b831fd2a"


def _assert_hex(val: Any, length: int, label: str) -> None:
    assert isinstance(val, str) and len(val) == length, f"Invalid hex length for {label}: {val!r}"
    assert all(ch in "0123456789abcdef" for ch in val), f"Invalid lowercase hex for {label}: {val!r}"


def _load_manifest() -> dict[str, Any]:
    if not MANIFEST_PATH.is_file():
        raise FileNotFoundError(f"Missing manifest: {MANIFEST_PATH}")
    raw = MANIFEST_PATH.read_bytes()
    assert b"\r" not in raw, f"CR byte found in {MANIFEST_PATH}"
    return json.loads(raw.decode("utf-8"))


# ---------------------------------------------------------------------------
# Deterministic GF(2^8), FIPS 197, AES-66, inv16 CNF, HQC & PR #2609 Oracles
# ---------------------------------------------------------------------------


def _gf256_mul(a: int, b: int, poly: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= poly & 0xFF
        b >>= 1
    return res


def _gf256_pow(a: int, exp: int, poly: int) -> int:
    res = 1
    base = a & 0xFF
    while exp > 0:
        if exp & 1:
            res = _gf256_mul(res, base, poly)
        base = _gf256_mul(base, base, poly)
        exp >>= 1
    return res


def _fips197_sbox_table() -> tuple[int, ...]:
    tbl: list[int] = []
    for x in range(256):
        inv = 0 if x == 0 else _gf256_pow(x, 254, 0x11B)
        y = 0x63
        for r in range(8):
            bit = 0
            for s in (0, 4, 5, 6, 7):
                bit ^= (inv >> ((r + s) & 7)) & 1
            y ^= bit << r
        tbl.append(y)
    return tuple(tbl)


def _gate_active_arity(imm: int) -> int:
    dep_a = any(((imm >> m) & 1) != ((imm >> (m ^ 4)) & 1) for m in range(8))
    dep_b = any(((imm >> m) & 1) != ((imm >> (m ^ 2)) & 1) for m in range(8))
    dep_c = any(((imm >> m) & 1) != ((imm >> (m ^ 1)) & 1) for m in range(8))
    return int(dep_a) + int(dep_b) + int(dep_c)


def _verify_aes66_dag(
    gates: tuple[tuple[int, int, int, int], ...] = AES66_GATES,
    outs: tuple[int, ...] = AES66_OUTS,
) -> None:
    assert len(gates) == 66 and len(outs) == 8
    depths = [0] * 8
    ar_le2 = 0
    for a, b, c, imm in gates:
        depths.append(1 + max(depths[a], depths[b], depths[c]))
        if _gate_active_arity(imm) <= 2:
            ar_le2 += 1
    assert max(depths[o] for o in outs) == 20
    assert ar_le2 == 11

    canon_str = "\n".join(f"{a},{b},{c},{imm}" for a, b, c, imm in gates) + "|" + ",".join(str(o) for o in outs)
    sha16 = hashlib.sha256(canon_str.encode("ascii")).hexdigest()[:16]
    assert sha16 == AES66_WITNESS_SHA16, f"AES-66 DAG witness SHA-256 mismatch: {sha16}"

    fips = _fips197_sbox_table()
    for x in range(256):
        w = [(x >> bit) & 1 for bit in range(8)]
        for a, b, c, imm in gates:
            w.append((imm >> ((w[a] << 2) | (w[b] << 1) | w[c])) & 1)
        got = sum(w[outs[bit]] << bit for bit in range(8))
        assert got == fips[x], f"AES-66 mismatch at x=0x{x:02x}: got 0x{got:02x}, want 0x{fips[x]:02x}"

    # Verify inv16_5out (8 gates) and inv16_6out (9 gates) upper bounds from gates[29:41]
    nb_inv = (0, 4, 12, 8, 1, 10, 14, 13, 3, 11, 5, 9, 2, 7, 6, 15)
    b_nb = [[(nb_inv[x] >> i) & 1 for x in range(16)] for i in range(4)]
    out6_tts = [
        b_nb[0],
        b_nb[1],
        b_nb[2],
        b_nb[3],
        [b_nb[0][x] ^ b_nb[1][x] for x in range(16)],
        [b_nb[2][x] ^ b_nb[3][x] for x in range(16)],
    ]
    sub_tts: list[list[int]] = [[(x >> bit) & 1 for x in range(16)] for bit in range(4)]
    for a, b, c, imm in gates[29:41]:
        aa, bb, cc = a - 33, b - 33, c - 33
        sub_tts.append([
            (imm >> ((sub_tts[aa][x] << 2) | (sub_tts[bb][x] << 1) | sub_tts[cc][x])) & 1
            for x in range(16)
        ])
    found = [next((wi for wi in range(4, 16) if sub_tts[wi] == row), -1) for row in out6_tts]
    assert -1 not in found and max(found[:5]) <= 11 and max(found[:6]) <= 12


def _build_sym4_vpt_cnf(out_tts: list[list[int]], r: int) -> tuple[int, int, bytes]:
    """Deterministic 6-rule symmetry-broken 4-input VPTERNLOGD CNF encoder (Note 292)."""
    n_in = 4
    n_out = len(out_tts)
    n_rows = 16
    ess_cnts = [
        sum(1 for b in range(4) if any(out_tts[o][x] != out_tts[o][x ^ (1 << b)] for x in range(16)))
        for o in range(n_out)
    ]
    var_id = [0]
    lines: list[str] = []
    append = lines.append

    def new_var() -> int:
        var_id[0] += 1
        return var_id[0]

    sel: list[list[list[int]]] = []
    tt: list[list[int]] = []
    val: list[list[int]] = []
    for k in range(r):
        na = n_in + k
        sk = [[new_var() for _ in range(na)] for _ in range(3)]
        sel.append(sk)
        for s in range(3):
            sks = sk[s]
            append(" ".join(map(str, sks)) + " 0")
            for i in range(na):
                vi = -sks[i]
                for j in range(i + 1, na):
                    append(f"{vi} {-sks[j]} 0")
        sk0, sk1, sk2 = sk[0], sk[1], sk[2]
        for w in range(na):
            v0, v1 = -sk0[w], -sk1[w]
            for wp in range(w + 1):
                append(f"{v0} {-sk1[wp]} 0")
                append(f"{v1} {-sk2[wp]} 0")
        append(f"{-sk0[na - 2]} 0")
        append(f"{-sk0[na - 1]} 0")
        append(f"{-sk1[0]} 0")
        append(f"{-sk1[na - 1]} 0")
        append(f"{-sk2[0]} 0")
        append(f"{-sk2[1]} 0")
        tt.append([new_var() for _ in range(8)])
        val.append([new_var() for _ in range(n_rows)])

    osel = [[new_var() for _ in range(r)] for _ in range(n_out)]
    is_out = [new_var() for _ in range(r)]
    for k in range(r):
        for o in range(n_out):
            append(f"{-osel[o][k]} {is_out[k]} 0")
        append(f"{-is_out[k]} " + " ".join(str(osel[o][k]) for o in range(n_out)) + " 0")
        append(f"{is_out[k]} {-tt[k][0]} 0")
        append(f"{is_out[k]} " + " ".join(str(v) for v in tt[k][1:]) + " 0")
    for o in range(n_out):
        if ess_cnts[o] >= 4:
            append(f"{-osel[o][0]} 0")
            for k in range(1, r):
                for w in range(n_in):
                    append(f"{-osel[o][k]} {-sel[k][2][w]} 0")
        append(" ".join(map(str, osel[o])) + " 0")
        for i in range(r):
            for j in range(i + 1, r):
                append(f"{-osel[o][i]} {-osel[o][j]} 0")
        for k in range(r):
            okv = osel[o][k]
            ott = out_tts[o]
            vk = val[k]
            for x in range(n_rows):
                append(f"{-okv} {vk[x]} 0" if ott[x] else f"{-okv} {-vk[x]} 0")
    for k in range(r):
        for o1 in range(n_out):
            for o2 in range(o1 + 1, n_out):
                append(f"{-osel[o1][k]} {-osel[o2][k]} 0")
    append(f"{is_out[r - 1]} 0")
    for k in range(r - 1):
        uses = [is_out[k]] + [sel[k2][s][n_in + k] for k2 in range(k + 1, r) for s in range(3)]
        append(" ".join(map(str, uses)) + " 0")
    for k in range(r):
        na = n_in + k
        inp = [[new_var() for _ in range(n_rows)] for _ in range(3)]
        for s in range(3):
            inps = inp[s]
            sks = sel[k][s]
            for w in range(na):
                nsv = f"{-sks[w]} "
                if w < n_in:
                    for x in range(n_rows):
                        append(f"{nsv}{inps[x]} 0" if ((x >> w) & 1) else f"{nsv}{-inps[x]} 0")
                else:
                    gv = val[w - n_in]
                    for x in range(n_rows):
                        append(f"{nsv}{-gv[x]} {inps[x]} 0")
                        append(f"{nsv}{gv[x]} {-inps[x]} 0")
        i0s, i1s, i2s = inp[0], inp[1], inp[2]
        tv = tt[k]
        ovs = val[k]
        for x in range(n_rows):
            i0, i1, i2, ov = i0s[x], i1s[x], i2s[x], ovs[x]
            ni0, ni1, ni2, nov = -i0, -i1, -i2, -ov
            for idx, (p0, p1, p2) in enumerate((
                (i0, i1, i2), (i0, i1, ni2), (i0, ni1, i2), (i0, ni1, ni2),
                (ni0, i1, i2), (ni0, i1, ni2), (ni0, ni1, i2), (ni0, ni1, ni2),
            )):
                tvi = tv[idx]
                append(f"{p0} {p1} {p2} {-tvi} {ov} 0")
                append(f"{p0} {p1} {p2} {tvi} {nov} 0")
    hdr = f"p cnf {var_id[0]} {len(lines)}\n"
    return var_id[0], len(lines), (hdr + "\n".join(lines) + "\n").encode("ascii")


def _expected_inv16_cnfs() -> dict[str, tuple[int, int, str]]:
    nb_inv = (0, 4, 12, 8, 1, 10, 14, 13, 3, 11, 5, 9, 2, 7, 6, 15)
    b_nb = [[(nb_inv[x] >> i) & 1 for x in range(16)] for i in range(4)]
    out6_tts = [
        b_nb[0],
        b_nb[1],
        b_nb[2],
        b_nb[3],
        [b_nb[0][x] ^ b_nb[1][x] for x in range(16)],
        [b_nb[2][x] ^ b_nb[3][x] for x in range(16)],
    ]
    out: dict[str, tuple[int, int, str]] = {}
    for fn, k_out, r_test in (("inv16_5out_r7_unsat", 5, 7), ("inv16_6out_r8_unsat", 6, 8)):
        vn, cn, raw = _build_sym4_vpt_cnf(out6_tts[:k_out], r_test)
        out[fn] = (vn, cn, hashlib.sha256(raw).hexdigest())
    return out


def _verify_hqc_pascal_involution(root: int = 0x03) -> None:
    """Verify HQC 0x11d <-> 0x11b Pascal involution (T^2 = I, 65,536/65,536 pairs)."""
    # Enumerate all 8 roots of x^8 + x^4 + x^3 + x^2 + 1 (0x11d) in GF(2^8)/(0x11b)
    roots: list[int] = []
    for y in range(256):
        y2 = _gf256_mul(y, y, 0x11B)
        y3 = _gf256_mul(y2, y, 0x11B)
        y4 = _gf256_mul(y2, y2, 0x11B)
        y8 = _gf256_mul(y4, y4, 0x11B)
        if (y8 ^ y4 ^ y3 ^ y2 ^ 1) == 0:
            roots.append(y)
    assert roots == [0x03, 0x05, 0x11, 0x1A, 0x4C, 0x5F, 0xE5, 0xFB]

    def build_map_tbl(r: int) -> list[int]:
        pows = [1]
        for _ in range(7):
            pows.append(_gf256_mul(pows[-1], r, 0x11B))
        tbl = [0] * 256
        for x in range(256):
            acc = 0
            for bit in range(8):
                if (x >> bit) & 1:
                    acc ^= pows[bit]
            tbl[x] = acc
        return tbl

    # Prove 0x03 is the UNIQUE involutory root among all 8 roots
    invol_roots = [r for r in roots if all(build_map_tbl(r)[build_map_tbl(r)[x]] == x for x in range(256))]
    assert invol_roots == [0x03]

    t_tbl = build_map_tbl(root)
    # Verify Pascal matrix entry T_{ij} = comb(j, i) mod 2 and GFNI qword 0xffaacc88f0a0c080
    qword = 0
    for row in range(8):
        byte_val = 0
        for col in range(8):
            bit = (t_tbl[1 << col] >> row) & 1
            assert bit == (math.comb(col, row) & 1), f"Non-Pascal entry at ({row},{col}) for root 0x{root:02x}"
            byte_val |= bit << col
        qword |= byte_val << (8 * (7 - row))
    assert qword == 0xFFAACC88F0A0C080

    # Verify T^2 == I across all 256 bytes
    for x in range(256):
        assert t_tbl[t_tbl[x]] == x, f"Not an involution at x=0x{x:02x} for root 0x{root:02x}"

    # Verify T(T(a) *_11b T(b)) == a *_11d b across ALL 65,536 byte pairs (fast lookup)
    mul11b = [[_gf256_mul(a, b, 0x11B) for b in range(256)] for a in range(256)]
    mul11d = [[_gf256_mul(a, b, 0x11D) for b in range(256)] for a in range(256)]
    for a in range(256):
        ta = t_tbl[a]
        row_b = mul11b[ta]
        row_d = mul11d[a]
        for b in range(256):
            assert t_tbl[row_b[t_tbl[b]]] == row_d[b]


def _mlkem_plantard_check(c: int) -> tuple[int, bool, bool]:
    qinv = pow(Q_MLKEM, -1, 1 << 32)
    u_mod = (c * qinv) & 0xFFFFFFFF
    u = u_mod - (1 << 32) if u_mod >= (1 << 31) else u_mod
    assert ((u * Q_MLKEM - c) & 0xFFFFFFFF) == 0
    ret = (((u >> 16) + 8) * Q_MLKEM) >> 16
    return ret, (-1665 <= ret <= 1664), ((ret << 32) + c == u * Q_MLKEM)


def _babybear_mont_step(x: int) -> tuple[int, int]:
    t = ((x << 31) - (x << 27) - x) & 0xFFFFFFFF
    tq = (t << 31) - (t << 27) + t
    return (x + tq) >> 32, tq


def _pr2609_from_monty(x: int, p: int) -> int:
    neg_mu = p - 2
    m = (x * neg_mu) & 0xFFFFFFFF
    return ((m * p) + 0xFFFFFFFF) >> 32


def _old_from_monty(x: int, p: int, mu: int) -> int:
    t = (x * mu) & 0xFFFFFFFF
    u = t * p
    if x < u:
        return (((x - u) >> 32) + p) & 0xFFFFFFFF
    return ((x - u) >> 32) & 0xFFFFFFFF


def verify_arithmetic_invariants() -> None:
    """Exhaustive exact integer, GF(2^8), and sharp boundary invariant checks."""
    # 1. STARK M31 / QM31 / BabyBear^4 Rank-7 bounds (< 2^63)
    assert 2 * P_M31 * P_M31 < (1 << 63)
    assert 2 * P_BB * P_BB < (1 << 63)
    for a, b in [(0, 0), (1, P_M31 - 1), (P_M31 - 1, P_M31 - 1), (123456789, 987654321)]:
        p = a * b
        s = (p & P_M31) + (p >> 31)
        r = (s & P_M31) + (s >> 31)
        if r >= P_M31:
            r -= P_M31
        assert r == (a * b) % P_M31

    # Exact signed worst-case bounds matching qm31_rank7_bound & babybear4_rank7_bound
    m31_max = P_M31 - 1
    qm_coeffs = (-7, -55, 30, 10, 25, -3, 1080)
    qm_min = sum(c * m31_max for c in qm_coeffs if c < 0)
    qm_max = sum(c * m31_max for c in qm_coeffs if c > 0)
    assert qm_min == -139586436990 and qm_max == 2458868774670
    assert (1 + 7 + 3 + 21) * m31_max == 68719476672
    assert -(1 << 63) < qm_min and qm_max < (1 << 63)

    bb_max = P_BB - 1
    bb4_coeffs = (11, -44, 90, -44, 11, -1320)
    bb4_min = sum(c * bb_max for c in bb4_coeffs if c < 0)
    bb4_max = sum(c * bb_max for c in bb4_coeffs if c > 0)
    assert bb4_min == -2834678415360 and bb4_max == 225485783040
    assert (1 + 3 + 9 + 27) * bb_max == 80530636800
    assert -(1 << 63) < bb4_min and bb4_max < (1 << 63)

    # 2. BabyBear sharp Montgomery step x < P_BB * (2^32 + 1) = 8,646,911,290,859,585,537
    bb_sharp = P_BB * ((1 << 32) + 1)
    assert bb_sharp == 8646911290859585537
    for x in (0, 1, P_BB - 1, P_BB, P_BB * P_BB, bb_sharp - 1):
        ret, tq = _babybear_mont_step(x)
        assert ret < 2 * P_BB and (ret << 32) == x + tq
    ret_at_sharp, _ = _babybear_mont_step(bb_sharp)
    assert ret_at_sharp == 2 * P_BB  # 1-integer-sharp!

    # 3. Exhaustive 65,536-input i16 ML-KEM Barrett reduction
    for a in range(-32768, 32768):
        t = ((a * 20159) + 33554432) >> 26
        r = a - t * Q_MLKEM
        assert -1664 <= r <= 1664 and (a - r) % Q_MLKEM == 0

    # ML-KEM Montgomery congruence boundaries
    for a in (-109084671, -32768 * 3329 + 1, 0, 1, 3329, 109088000):
        t = (a * (-3327)) & 0xFFFF
        if t >= 32768:
            t -= 65536
        assert (a - t * Q_MLKEM) % 65536 == 0
        ret = (a - t * Q_MLKEM) >> 16
        assert ((ret << 16) - a) % Q_MLKEM == 0

    # 4. 1-integer-sharp ML-KEM Plantard [-1,527,254,272, 2,549,612,543]
    pl_lo, pl_hi = -1527254272, 2549612543
    for c in (pl_lo, pl_lo + 1, -3329, -1, 0, 1, 3329, pl_hi - 1, pl_hi):
        _, ok_rng, ok_id = _mlkem_plantard_check(c)
        assert ok_rng and ok_id, f"Plantard failed at in-range c={c}"
    assert not _mlkem_plantard_check(pl_lo - 1)[2], "Plantard lo-1 must fail"
    assert not _mlkem_plantard_check(pl_hi + 1)[2], "Plantard hi+1 must fail"

    # 5. FIPS 204 ML-DSA 8-layer deferred bound
    assert 2 * 128 * (Q_MLDSA - 1) == 2145386496 < (1 << 31)

    # 6. AES-66 (256/256 FIPS 197 + inv16 sub-DAG) & HQC 0x03 Pascal involution (65,536/65,536)
    _verify_aes66_dag()
    _verify_hqc_pascal_involution(0x03)

    # 7. Plonky3 PR #2609 universal 2^16 | (P - 1) & 1-bit sharp v_2(P-1)=15 + {P, 2P} alias
    for k in range(1, 32768):
        p = (k << 16) + 1
        assert ((p * (p - 2) + 1) & 0xFFFFFFFF) == 0
    for j in range(32768):
        p = (((j << 1) + 1) << 15) + 1
        assert ((p * (p - 2) + 1) & 0xFFFFFFFF) == (1 << 30)

    for p, mu in ((P_BB, 2281701377), (P_KB, 2164260865)):
        assert (p * mu) & 0xFFFFFFFF == 1
        assert (-mu) & 0xFFFFFFFF == p - 2
        assert 2 * p < (1 << 32) < 3 * p
        # Algebraic bijection proof: ((m*p + 2^32 - 1) >> 32) == p iff m in {2^32-1, 2^32-2},
        # which under m = x*(p-2) mod 2^32 corresponds uniquely to x in {p, 2*p}!
        assert (p * (p - 2)) & 0xFFFFFFFF == (1 << 32) - 1
        assert ((2 * p) * (p - 2)) & 0xFFFFFFFF == (1 << 32) - 2
        assert ((3 * p) * (p - 2)) & 0xFFFFFFFF == (1 << 32) - 3
        for x in (0, 1, 2, p - 2, p - 1, p + 1, 2 * p - 1, 2 * p + 1, (1 << 32) - 1):
            new_v = _pr2609_from_monty(x, p)
            old_v = _old_from_monty(x, p, mu)
            assert new_v == old_v < p
        for x_alias in (p, 2 * p):
            assert _pr2609_from_monty(x_alias, p) == p
            assert _old_from_monty(x_alias, p, mu) == 0


# ---------------------------------------------------------------------------
# Offline Manifest, Module, Obligation & Raw-CNF Verifier
# ---------------------------------------------------------------------------


def verify_offline(
    manifest_override: dict[str, Any] | None = None,
    module_bytes_override: dict[str, bytes] | None = None,
    run_arithmetic: bool = True,
) -> dict[str, Any]:
    manifest = _load_manifest() if manifest_override is None else manifest_override
    assert manifest["schema_version"] == "2.0"
    assert manifest["axiom_version"] == "12.2.0"
    assert manifest["tcb_kernel"] == "axiom-bv-lrat-tcb+axiom-lrat-tcb"
    assert manifest["z3_invocations"] == 0
    assert manifest["total_rat"] == 0

    kernels = manifest["kernels"]
    assert len(kernels) == EXPECTED_TOTAL_KERNELS == manifest["total_kernels"]

    # 1. Verify every .axiom module source file matches pinned byte length, pure LF, and SHA-256.
    mod_hashes: dict[str, tuple[int, str]] = {}
    assert len(manifest["modules"]) == 5
    for mod_name, info in manifest["modules"].items():
        if module_bytes_override is not None and mod_name in module_bytes_override:
            raw = module_bytes_override[mod_name]
        else:
            fp = BUNDLE_DIR / info["path"]
            raw = fp.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {mod_name}"
        digest = hashlib.sha256(raw).hexdigest()
        assert len(raw) == info["bytes"], f"Byte mismatch on {mod_name}"
        assert digest == info["sha256"], f"SHA-256 mismatch on {mod_name}"
        mod_hashes[mod_name] = (len(raw), digest[:16])

    # 2. Deterministically compute expected inv16 raw-CNF digests
    inv16_cnfs = _expected_inv16_cnfs()

    # 3. Verify every kernel entry and EVERY obligation 0..k-1.
    seen_fns: set[str] = set()
    sum_obligs = 0
    sum_vars = 0
    sum_clauses = 0
    sum_rup = 0
    sum_rat = 0
    sum_tcb_us = 0
    live_count = 0
    raw_cnf_count = 0

    for rec in kernels:
        fn = rec["fn"]
        assert fn not in seen_fns, f"Duplicate kernel: {fn}"
        seen_fns.add(fn)
        assert rec["vars"] > 0 and rec["clauses"] > 0 and rec["rup"] > 0
        assert rec["rat"] == 0
        assert rec["tcb_us"] >= 0
        obs = rec["obligations"]
        assert isinstance(obs, list) and len(obs) >= 1
        assert len(obs) == rec["obligations_certified"], f"Obligation count mismatch on {fn}"

        if rec["live_replayable"]:
            live_count += 1
            assert rec["mode"] in ("BV-LRAT", "BILINEAR")
            mod_len, mod_sha16 = mod_hashes[rec["module"]]
            assert rec["src_bytes"] == mod_len
            assert rec["src_sha16"] == mod_sha16
            _assert_hex(rec["binwire_b3"], 64, f"{fn}.binwire_b3")
            _assert_hex(rec["receipt_b3"], 64, f"{fn}.receipt_b3")
            if rec["mode"] == "BILINEAR":
                assert isinstance(rec.get("bilinear_spec"), str) and len(rec["bilinear_spec"]) > 0
            for idx, ob in enumerate(obs):
                _assert_hex(ob["vc_hash_hex"], 64, f"{fn}.obligations[{idx}].vc_hash_hex")
                _assert_hex(ob["cnf_hash_hex"], 64, f"{fn}.obligations[{idx}].cnf_hash_hex")
                _assert_hex(ob["lrat_hash_hex"], 64, f"{fn}.obligations[{idx}].lrat_hash_hex")
        else:
            raw_cnf_count += 1
            assert rec["mode"] == "RAW-CNF"
            assert fn in inv16_cnfs, f"Unexpected RAW-CNF kernel: {fn}"
            exp_v, exp_c, exp_sha = inv16_cnfs[fn]
            assert rec["vars"] == exp_v and rec["clauses"] == exp_c
            _assert_hex(rec["cnf_sha256"], 64, f"{fn}.cnf_sha256")
            assert rec["cnf_sha256"] == exp_sha, f"CNF SHA-256 mismatch on {fn}"
            _assert_hex(rec["cnf_b3_prefix16"], 16, f"{fn}.cnf_b3_prefix16")
            _assert_hex(rec["lrat_b3_prefix16"], 16, f"{fn}.lrat_b3_prefix16")
            _assert_hex(rec["commit_b3_prefix16"], 16, f"{fn}.commit_b3_prefix16")
            assert obs[0]["cnf_sha256"] == rec["cnf_sha256"]
            assert obs[0]["lrat_b3_prefix16"] == rec["lrat_b3_prefix16"]

        sum_obligs += len(obs)
        sum_vars += rec["vars"]
        sum_clauses += rec["clauses"]
        sum_rup += rec["rup"]
        sum_rat += rec["rat"]
        sum_tcb_us += rec["tcb_us"]

    assert live_count == EXPECTED_LIVE_KERNELS == manifest["live_axiom_kernels"]
    assert raw_cnf_count == EXPECTED_RAW_CNF_KERNELS == manifest["raw_cnf_kernels"]
    assert sum_obligs == EXPECTED_TOTAL_OBLIGATIONS == manifest["total_obligations"]
    assert sum_vars == EXPECTED_TOTAL_VARS == manifest["total_vars"]
    assert sum_clauses == EXPECTED_TOTAL_CLAUSES == manifest["total_clauses"]
    assert sum_rup == EXPECTED_TOTAL_RUP == manifest["total_rup"]
    assert sum_rat == manifest["total_rat"] == 0
    assert sum_tcb_us == manifest["total_tcb_us"]

    if run_arithmetic:
        verify_arithmetic_invariants()

    return {
        "status": "PASS",
        "total_kernels": len(kernels),
        "live_axiom_kernels": live_count,
        "raw_cnf_kernels": raw_cnf_count,
        "total_obligations": sum_obligs,
        "stark_kernels": sum(1 for r in kernels if r["module"] == "pqc1_stark"),
        "mlkem_kernels": sum(1 for r in kernels if r["module"] == "pqc1_mlkem"),
        "mldsa_kernels": sum(1 for r in kernels if r["module"] == "pqc1_mldsa"),
        "mc9_axiom_kernels": sum(1 for r in kernels if r["module"] == "mc9_unified_f2k"),
        "mc9_raw_cnf_kernels": sum(1 for r in kernels if r["module"] == "mc9_inv16_raw_cnf"),
        "pqc2_pr2609_kernels": sum(1 for r in kernels if r["module"] == "pqc2_plonky3_pr2609"),
        "total_vars": sum_vars,
        "total_clauses": sum_clauses,
        "total_rup": sum_rup,
        "total_rat": sum_rat,
    }


# ---------------------------------------------------------------------------
# Windows-Safe Popen Live AXIOM v12.2.0 Replay (100% Per-Obligation 0..k-1)
# ---------------------------------------------------------------------------


def _windows_temp_dir() -> Path:
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            tdir = Path(local_app) / "Temp"
            tdir.mkdir(parents=True, exist_ok=True)
            return tdir
    return Path(tempfile.gettempdir())


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        proc.kill()
    try:
        proc.wait(timeout=3)
    except Exception:
        pass


def _run_axiom_safe(axiom_exe: Path, args: list[str], timeout_s: int = 60) -> tuple[int, str, str]:
    """Execute axiom.exe via Popen with file-backed I/O, explicit LOCALAPPDATA\\Temp,
    taskkill /T /F process-tree teardown on timeout, and automatic axiom_lrat_* cleanup.
    """
    local_temp = _windows_temp_dir()
    ax_env = dict(os.environ)
    if os.name == "nt":
        ax_env["TEMP"] = str(local_temp)
        ax_env["TMP"] = str(local_temp)

    before_dirs = {p.name for p in local_temp.glob("axiom_lrat_*")} if local_temp.exists() else set()
    io_dir = Path(tempfile.mkdtemp(prefix="zkb_ax_io_", dir=str(local_temp)))
    out_p = io_dir / "stdout.txt"
    err_p = io_dir / "stderr.txt"
    proc: subprocess.Popen[bytes] | None = None
    try:
        with out_p.open("wb") as f_out, err_p.open("wb") as f_err:
            proc = subprocess.Popen(
                [str(axiom_exe)] + args,
                stdin=subprocess.DEVNULL,
                stdout=f_out,
                stderr=f_err,
                env=ax_env,
            )
            try:
                rc = proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                _kill_process_tree(proc)
                raise
            except BaseException:
                _kill_process_tree(proc)
                raise
        out_s = out_p.read_bytes().decode("utf-8", errors="replace")
        err_s = err_p.read_bytes().decode("utf-8", errors="replace")
        return rc, out_s, err_s
    finally:
        if proc is not None and proc.poll() is None:
            _kill_process_tree(proc)
        shutil.rmtree(io_dir, ignore_errors=True)
        if local_temp.exists():
            for p in local_temp.glob("axiom_lrat_*"):
                if p.name not in before_dirs:
                    shutil.rmtree(p, ignore_errors=True)


def _validate_live_axiom_response(rec: dict[str, Any], aj: dict[str, Any]) -> int:
    """Validate every metric AND every obligation hash 0..k-1 on a live AXIOM JSON payload."""
    fn = rec["fn"]
    assert aj.get("ok") is True, f"AXIOM ok!=True on {fn}"
    assert aj.get("status") == "VERIFIED_LRAT", f"Bad status on {fn}: {aj.get('status')}"
    assert aj.get("tcb_kernel") == "axiom-bv-lrat-tcb+axiom-lrat-tcb"
    assert aj.get("total_rat_steps") == 0, f"Non-zero RAT on {fn}"
    assert aj.get("total_rup_steps") == rec["rup"], f"RUP mismatch on {fn}"
    assert aj.get("binwire_fn_hash_hex") == rec["binwire_b3"], f"binwire hash mismatch on {fn}"
    assert aj.get("receipt_blake3_hex") == rec["receipt_b3"], f"receipt hash mismatch on {fn}"

    if rec["mode"] == "BILINEAR":
        assert aj.get("certification_level") == "Tier3CompositionalBilinearBvLratZeroTrust"
        cbr = aj["compositional_bilinear_receipt"]
        rcs = (
            list(cbr["impl_bilinear_receipt"]["receipts"])
            + list(cbr["spec_bilinear_receipt"]["receipts"])
            + list(cbr["basis_agreement_receipt"]["receipts"])
        )
        n_vars = sum(
            int(cbr[k]["total_vars"])
            for k in ("impl_bilinear_receipt", "spec_bilinear_receipt", "basis_agreement_receipt")
        )
        n_cls = sum(
            int(cbr[k]["total_orig_clauses"])
            for k in ("impl_bilinear_receipt", "spec_bilinear_receipt", "basis_agreement_receipt")
        )
    else:
        assert aj.get("certification_level") == "Tier3BvLratZeroTrust"
        rcs = list(aj.get("receipts") or [])
        n_vars = int(aj.get("total_vars", -1))
        n_cls = int(aj.get("total_orig_clauses", -1))

    assert n_vars == rec["vars"], f"Vars mismatch on {fn}: {n_vars} != {rec['vars']}"
    assert n_cls == rec["clauses"], f"Clauses mismatch on {fn}: {n_cls} != {rec['clauses']}"

    pinned_obs = rec["obligations"]
    assert len(rcs) == aj.get("obligations_certified") == rec["obligations_certified"] == len(pinned_obs), (
        f"Obligation count mismatch on {fn}: live={len(rcs)} pinned={len(pinned_obs)}"
    )
    for idx, (live_rc, pinned_ob) in enumerate(zip(rcs, pinned_obs)):
        assert live_rc.get("vc_hash_hex") == pinned_ob["vc_hash_hex"], f"vc_hash_hex mismatch on {fn}[{idx}]"
        assert live_rc.get("cnf_hash_hex") == pinned_ob["cnf_hash_hex"], f"cnf_hash_hex mismatch on {fn}[{idx}]"
        assert live_rc.get("lrat_hash_hex") == pinned_ob["lrat_hash_hex"], f"lrat_hash_hex mismatch on {fn}[{idx}]"
    return len(rcs)


def verify_live_axiom(axiom_bin: str) -> dict[str, Any]:
    ax = Path(axiom_bin)
    if not ax.is_file():
        raise FileNotFoundError(f"AXIOM binary not found: {ax}")

    rc_v, out_v, err_v = _run_axiom_safe(ax, ["--version"], timeout_s=15)
    assert rc_v == 0 and "12.2.0" in (out_v + err_v), f"Expected AXIOM 12.2.0, got rc={rc_v} {out_v}{err_v}"

    manifest = _load_manifest()
    local_temp = _windows_temp_dir()
    pre_dirs = {p.name for p in local_temp.glob("axiom_lrat_*")} if local_temp.exists() else set()
    t0 = time.perf_counter()
    replayed_kernels = 0
    replayed_obligations = 0

    for rec in manifest["kernels"]:
        if not rec["live_replayable"]:
            continue
        mod_path = BUNDLE_DIR / manifest["modules"][rec["module"]]["path"]
        cmd = ["verify-lrat", "-f", rec["fn"], "--timeout-ms", "45000", "--json", str(mod_path)]
        if rec["mode"] == "BILINEAR":
            cmd += ["--bilinear-spec", rec["bilinear_spec"]]
        rc, out_s, err_s = _run_axiom_safe(ax, cmd, timeout_s=60)
        assert rc == 0, f"Live replay failed on {rec['fn']}: rc={rc}\n{out_s}\n{err_s}"
        aj = json.loads(out_s)
        replayed_obligations += _validate_live_axiom_response(rec, aj)
        replayed_kernels += 1

    post_dirs = {p.name for p in local_temp.glob("axiom_lrat_*")} if local_temp.exists() else set()
    leaked = post_dirs - pre_dirs
    assert not leaked, f"Leaked axiom_lrat_* temp dirs: {sorted(leaked)}"
    assert replayed_kernels == EXPECTED_LIVE_KERNELS
    assert replayed_obligations == EXPECTED_LIVE_OBLIGATIONS
    return {
        "status": "LIVE_PASS",
        "replayed_kernels": replayed_kernels,
        "replayed_obligations": replayed_obligations,
        "raw_cnf_kernels": EXPECTED_RAW_CNF_KERNELS,
        "axiom_version": "12.2.0",
        "wall_s": round(time.perf_counter() - t0, 2),
    }


# ---------------------------------------------------------------------------
# Fail-First Mutation Self-Test Suite (--selftest)
# ---------------------------------------------------------------------------


def run_selftest() -> dict[str, Any]:
    """Fail-first mutation suite: every single tamper MUST raise AssertionError (RED)."""
    base_manifest = _load_manifest()
    mutants_caught: list[str] = []

    def expect_red(name: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError:
            mutants_caught.append(name)
            return
        raise RuntimeError(f"MUTANT ESCAPED (did not fail RED): {name}")

    # M01: Tamper manifest total_rup
    m1 = copy.deepcopy(base_manifest)
    m1["total_rup"] -= 1
    expect_red("M01_tamper_manifest_total_rup", lambda: verify_offline(manifest_override=m1, run_arithmetic=False))

    # M02: Tamper 1 byte in .axiom source file
    stark_bytes = (BUNDLE_DIR / base_manifest["modules"]["pqc1_stark"]["path"]).read_bytes()
    expect_red(
        "M02_tamper_axiom_source_byte",
        lambda: verify_offline(
            manifest_override=base_manifest,
            module_bytes_override={"pqc1_stark": stark_bytes[:-1] + b" "},
            run_arithmetic=False,
        ),
    )

    # M03: Inject CR byte into .axiom source
    expect_red(
        "M03_tamper_axiom_cr_byte",
        lambda: verify_offline(
            manifest_override=base_manifest,
            module_bytes_override={"pqc1_stark": stark_bytes.replace(b"\n", b"\r\n", 1)},
            run_arithmetic=False,
        ),
    )

    # M04: Non-zero RAT steps
    m4 = copy.deepcopy(base_manifest)
    m4["kernels"][0]["rat"] = 1
    m4["total_rat"] = 1
    expect_red("M04_tamper_rat_nonzero", lambda: verify_offline(manifest_override=m4, run_arithmetic=False))

    # M05: Non-zero Z3 invocations
    m5 = copy.deepcopy(base_manifest)
    m5["z3_invocations"] = 1
    expect_red("M05_tamper_z3_nonzero", lambda: verify_offline(manifest_override=m5, run_arithmetic=False))

    # M06: Drop last obligation on multi-obligation kernel (qm31_rank7_bound: 8 -> 7)
    m6 = copy.deepcopy(base_manifest)
    qm_rec = next(r for r in m6["kernels"] if r["fn"] == "qm31_rank7_bound")
    qm_rec["obligations"].pop()
    expect_red("M06_tamper_obligation_count", lambda: verify_offline(manifest_override=m6, run_arithmetic=False))

    # M07: Corrupt non-zero-index obligation hash length/hex (index 7 of qm31_rank7_bound)
    m7 = copy.deepcopy(base_manifest)
    qm_rec7 = next(r for r in m7["kernels"] if r["fn"] == "qm31_rank7_bound")
    qm_rec7["obligations"][-1]["lrat_hash_hex"] = "zz" + qm_rec7["obligations"][-1]["lrat_hash_hex"][2:]
    expect_red("M07_tamper_obligation_hex", lambda: verify_offline(manifest_override=m7, run_arithmetic=False))

    # M08: Live-response validator catches mutated NON-FIRST obligation hash (index 7 of 8)
    qm_base = next(r for r in base_manifest["kernels"] if r["fn"] == "qm31_rank7_bound")
    fake_live_qm = {
        "ok": True,
        "status": "VERIFIED_LRAT",
        "certification_level": "Tier3BvLratZeroTrust",
        "tcb_kernel": "axiom-bv-lrat-tcb+axiom-lrat-tcb",
        "total_vars": qm_base["vars"],
        "total_orig_clauses": qm_base["clauses"],
        "total_rup_steps": qm_base["rup"],
        "total_rat_steps": 0,
        "binwire_fn_hash_hex": qm_base["binwire_b3"],
        "receipt_blake3_hex": qm_base["receipt_b3"],
        "obligations_certified": qm_base["obligations_certified"],
        "receipts": copy.deepcopy(qm_base["obligations"]),
    }
    assert _validate_live_axiom_response(qm_base, fake_live_qm) == 8  # GREEN control
    bad_live_qm = copy.deepcopy(fake_live_qm)
    orig_h = bad_live_qm["receipts"][-1]["lrat_hash_hex"]
    bad_live_qm["receipts"][-1]["lrat_hash_hex"] = ("0" if orig_h[0] != "0" else "1") + orig_h[1:]
    expect_red("M08_tamper_live_nonzero_obligation_hash", lambda: _validate_live_axiom_response(qm_base, bad_live_qm))

    # M09: Live-response validator catches mutated obligation 117/118 in compositional BILINEAR receipt
    hqc_base = next(r for r in base_manifest["kernels"] if r["fn"] == "hqc_mul_conj_impl")
    fake_live_hqc = {
        "ok": True,
        "status": "VERIFIED_LRAT",
        "certification_level": "Tier3CompositionalBilinearBvLratZeroTrust",
        "tcb_kernel": "axiom-bv-lrat-tcb+axiom-lrat-tcb",
        "total_rup_steps": hqc_base["rup"],
        "total_rat_steps": 0,
        "binwire_fn_hash_hex": hqc_base["binwire_b3"],
        "receipt_blake3_hex": hqc_base["receipt_b3"],
        "obligations_certified": hqc_base["obligations_certified"],
        "compositional_bilinear_receipt": {
            "impl_bilinear_receipt": {"total_vars": 5974, "total_orig_clauses": 14672, "receipts": copy.deepcopy(hqc_base["obligations"][:87])},
            "spec_bilinear_receipt": {"total_vars": 3283, "total_orig_clauses": 8681, "receipts": copy.deepcopy(hqc_base["obligations"][87:117])},
            "basis_agreement_receipt": {"total_vars": 1, "total_orig_clauses": 2, "receipts": copy.deepcopy(hqc_base["obligations"][117:])},
        },
    }
    assert _validate_live_axiom_response(hqc_base, fake_live_hqc) == 118  # GREEN control
    bad_live_hqc = copy.deepcopy(fake_live_hqc)
    orig_bh = bad_live_hqc["compositional_bilinear_receipt"]["basis_agreement_receipt"]["receipts"][0]["vc_hash_hex"]
    bad_live_hqc["compositional_bilinear_receipt"]["basis_agreement_receipt"]["receipts"][0]["vc_hash_hex"] = (
        ("0" if orig_bh[0] != "0" else "1") + orig_bh[1:]
    )
    expect_red("M09_tamper_live_bilinear_last_obligation", lambda: _validate_live_axiom_response(hqc_base, bad_live_hqc))

    # M10: Tamper raw-CNF inv16_5out SHA-256
    m10 = copy.deepcopy(base_manifest)
    inv5 = next(r for r in m10["kernels"] if r["fn"] == "inv16_5out_r7_unsat")
    inv5["cnf_sha256"] = ("0" if inv5["cnf_sha256"][0] != "0" else "1") + inv5["cnf_sha256"][1:]
    expect_red("M10_tamper_raw_cnf_sha256", lambda: verify_offline(manifest_override=m10, run_arithmetic=False))

    # M11: Duplicate kernel entry
    m11 = copy.deepcopy(base_manifest)
    m11["kernels"][1] = copy.deepcopy(m11["kernels"][0])
    expect_red("M11_tamper_duplicate_fn", lambda: verify_offline(manifest_override=m11, run_arithmetic=False))

    # M12: 1-integer-sharp Plantard boundary failure at lo - 1 and hi + 1
    def _bad_plantard() -> None:
        assert _mlkem_plantard_check(-1527254273)[2]

    expect_red("M12_tamper_plantard_lo_minus_1", _bad_plantard)

    # M13: 1-integer-sharp BabyBear Montgomery failure at P * (2^32 + 1)
    def _bad_bb_mont() -> None:
        ret, _ = _babybear_mont_step(P_BB * ((1 << 32) + 1))
        assert ret < 2 * P_BB

    expect_red("M13_tamper_babybear_mont_sharp", _bad_bb_mont)

    # M14: Flip 1 bit in AES-66 gate imm8 -> caught RED
    bad_gates = list(AES66_GATES)
    a0, b0, c0, imm0 = bad_gates[0]
    bad_gates[0] = (a0, b0, c0, imm0 ^ 1)
    expect_red("M14_tamper_aes66_gate_imm8", lambda: _verify_aes66_dag(tuple(bad_gates), AES66_OUTS))

    # M15: Non-involutory HQC root 0x05 -> caught RED
    expect_red("M15_tamper_hqc_non_involutory_root", lambda: _verify_hqc_pascal_involution(0x05))

    # M16: Plonky3 PR #2609 release-mode non-canonical alias at x = P_BB -> caught RED
    def _bad_pr2609_alias() -> None:
        assert _pr2609_from_monty(P_BB, P_BB) < P_BB

    expect_red("M16_tamper_pr2609_alias_at_P", _bad_pr2609_alias)

    return {"status": "SELFTEST_PASS", "mutants_caught": len(mutants_caught), "names": tuple(mutants_caught)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify AXIOM v12.2.0 PQC + STARK + SIMD BV-LRAT certificates.")
    ap.add_argument("--live-axiom", type=str, default=None, help="Path to axiom.exe 12.2.0 for live replay")
    ap.add_argument("--selftest", action="store_true", help="Run fail-first mutation self-test suite")
    args = ap.parse_args(argv)

    res = verify_offline()
    print(
        f"OFFLINE PASS: {res['total_kernels']} kernels "
        f"(live={res['live_axiom_kernels']}, raw_cnf={res['raw_cnf_kernels']} | "
        f"STARK={res['stark_kernels']}, ML-KEM={res['mlkem_kernels']}, ML-DSA={res['mldsa_kernels']}, "
        f"MC9={res['mc9_axiom_kernels']}+{res['mc9_raw_cnf_kernels']}, PR2609={res['pqc2_pr2609_kernels']}) | "
        f"obligs={res['total_obligations']} vars={res['total_vars']:,} "
        f"clauses={res['total_clauses']:,} rup={res['total_rup']:,} rat={res['total_rat']}"
    )
    if args.selftest:
        st = run_selftest()
        print(f"SELFTEST PASS: {st['mutants_caught']}/{st['mutants_caught']} fail-first RED mutants caught (2/2 GREEN controls)")
    if args.live_axiom:
        live = verify_live_axiom(args.live_axiom)
        print(
            f"LIVE AXIOM v{live['axiom_version']} PASS: "
            f"{live['replayed_kernels']}/{EXPECTED_LIVE_KERNELS} kernels "
            f"({live['replayed_obligations']}/{EXPECTED_LIVE_OBLIGATIONS} obligations 0..k-1 hash-matched + "
            f"{live['raw_cnf_kernels']} raw-CNF pinned) VERIFIED_LRAT "
            f"(0 RAT, 0 Z3, wall={live['wall_s']:.2f}s)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
