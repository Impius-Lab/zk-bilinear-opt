#!/usr/bin/env python3
"""Standalone offline & live verifier for AXIOM v12.2.0 BV-LRAT kernel certificates.

Zero third-party dependencies (Python 3.12+ stdlib only).
Default mode verifies manifest integrity, source SHA-256 digests, aggregate proof
metrics, and exact integer arithmetic boundary invariants for all 19 certified
STARK (M31/QM31/BabyBear^4) and NIST PQC (FIPS 203 ML-KEM, FIPS 204 ML-DSA) kernels.
Pass `--live-axiom <path-to-axiom.exe>` to replay all 19 BV-LRAT proofs live.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any


BUNDLE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BUNDLE_DIR / "pqc_stark_lrat_receipts.json"

P_M31 = (1 << 31) - 1
P_BB = (1 << 31) - (1 << 27) + 1
Q_MLKEM = 3329
Q_MLDSA = 8380417


def _load_manifest() -> dict[str, Any]:
    if not MANIFEST_PATH.is_file():
        raise FileNotFoundError(f"Missing manifest: {MANIFEST_PATH}")
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def verify_offline() -> dict[str, Any]:
    manifest = _load_manifest()
    assert manifest["axiom_version"] == "12.2.0"
    assert manifest["tcb_kernel"] == "axiom-bv-lrat-tcb+axiom-lrat-tcb"
    assert manifest["z3_invocations"] == 0
    assert manifest["total_rat"] == 0

    kernels = manifest["kernels"]
    assert len(kernels) == 19 == manifest["total_kernels"]

    # 1. Verify every .axiom module source file matches pinned byte length and SHA-256.
    mod_hashes: dict[str, tuple[int, str]] = {}
    for mod_name, info in manifest["modules"].items():
        fp = BUNDLE_DIR / info["path"]
        raw = fp.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {fp}"
        digest = hashlib.sha256(raw).hexdigest()
        assert len(raw) == info["bytes"], f"Byte mismatch on {mod_name}"
        assert digest == info["sha256"], f"SHA-256 mismatch on {mod_name}"
        mod_hashes[mod_name] = (len(raw), digest[:16])

    # 2. Verify every kernel entry references a pinned module and has valid BLAKE3/RUP stats.
    seen_fns: set[str] = set()
    sum_vars = 0
    sum_clauses = 0
    sum_rup = 0
    sum_rat = 0
    sum_tcb_us = 0
    for rec in kernels:
        fn = rec["fn"]
        assert fn not in seen_fns, f"Duplicate kernel: {fn}"
        seen_fns.add(fn)
        mod_len, mod_sha16 = mod_hashes[rec["module"]]
        assert rec["src_bytes"] == mod_len
        assert rec["src_sha16"] == mod_sha16
        for hkey in ("binwire_b3", "receipt_b3", "vc_b3", "cnf_b3", "lrat_b3"):
            val = rec[hkey]
            assert isinstance(val, str) and len(val) == 64
            int(val, 16)
        assert rec["vars"] > 0 and rec["clauses"] > 0 and rec["rup"] > 0
        assert rec["rat"] == 0
        assert rec["tcb_us"] >= 0
        sum_vars += rec["vars"]
        sum_clauses += rec["clauses"]
        sum_rup += rec["rup"]
        sum_rat += rec["rat"]
        sum_tcb_us += rec["tcb_us"]

    assert sum_vars == manifest["total_vars"] == 204833
    assert sum_clauses == manifest["total_clauses"] == 657644
    assert sum_rup == manifest["total_rup"] == 836500
    assert sum_rat == manifest["total_rat"] == 0
    assert sum_tcb_us == manifest["total_tcb_us"] == 5040782

    # 3. Verify exact integer arithmetic invariants matching the certified contracts.
    # STARK M31 / QM31 / BabyBear^4 bounds
    assert 2 * P_M31 * P_M31 < (1 << 63)
    assert 2 * P_BB * P_BB < (1 << 63)
    for a, b in [(0, 0), (1, P_M31 - 1), (P_M31 - 1, P_M31 - 1), (123456789, 987654321)]:
        p = a * b
        lo = p & P_M31
        hi = p >> 31
        s = lo + hi
        r = (s & P_M31) + (s >> 31)
        if r >= P_M31:
            r -= P_M31
        assert r == (a * b) % P_M31

    # FIPS 203 ML-KEM Barrett & Montgomery congruence spot checks at extremes
    for a in (-32768, -1665, -1, 0, 1, 1664, 3328, 3329, 32767):
        t = ((a * 20159) + 33554432) >> 26
        r = a - t * Q_MLKEM
        assert -1664 <= r <= 1664 and (a - r) % Q_MLKEM == 0

    for a in (-109084671, -32768 * 3329 + 1, 0, 1, 3329, 109088000):
        t = ((a * (-3327)) & 0xFFFF)
        if t >= 32768:
            t -= 65536
        assert (a - t * Q_MLKEM) % 65536 == 0
        ret = (a - t * Q_MLKEM) >> 16
        assert ((ret << 16) - a) % Q_MLKEM == 0

    # FIPS 204 ML-DSA 8-layer deferred bound: 2 * 128 * (q - 1) < 2^31
    assert 2 * 128 * (Q_MLDSA - 1) == 2145386496 < (1 << 31)

    return {
        "status": "PASS",
        "total_kernels": len(kernels),
        "stark_kernels": sum(1 for r in kernels if r["module"] == "pqc1_stark"),
        "mlkem_kernels": sum(1 for r in kernels if r["module"] == "pqc1_mlkem"),
        "mldsa_kernels": sum(1 for r in kernels if r["module"] == "pqc1_mldsa"),
        "total_vars": sum_vars,
        "total_clauses": sum_clauses,
        "total_rup": sum_rup,
        "total_rat": sum_rat,
    }


def verify_live_axiom(axiom_bin: str) -> dict[str, Any]:
    ax = Path(axiom_bin)
    if not ax.is_file():
        raise FileNotFoundError(f"AXIOM binary not found: {ax}")
    ver = subprocess.run([str(ax), "--version"], capture_output=True, text=True, check=True)
    assert "12.2.0" in (ver.stdout + ver.stderr), f"Expected AXIOM 12.2.0, got: {ver.stdout}{ver.stderr}"

    manifest = _load_manifest()
    replayed = 0
    for rec in manifest["kernels"]:
        mod_path = BUNDLE_DIR / manifest["modules"][rec["module"]]["path"]
        proc = subprocess.run(
            [str(ax), "verify-lrat", "-f", rec["fn"], "--timeout-ms", "45000", "--json", str(mod_path)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"Live replay failed on {rec['fn']}: {proc.stdout}\n{proc.stderr}"
        aj = json.loads(proc.stdout)
        rcs = aj.get("receipts") or []
        assert len(rcs) >= 1 and aj.get("obligations_certified") == len(rcs)
        rc0 = rcs[0]
        assert aj.get("ok") is True
        assert aj.get("status") == "VERIFIED_LRAT"
        assert aj.get("certification_level") == "Tier3BvLratZeroTrust"
        assert aj.get("tcb_kernel") == "axiom-bv-lrat-tcb+axiom-lrat-tcb"
        assert aj.get("total_rat_steps") == 0
        assert aj.get("total_vars") == rec["vars"]
        assert aj.get("total_orig_clauses") == rec["clauses"]
        assert aj.get("total_rup_steps") == rec["rup"]
        assert aj.get("binwire_fn_hash_hex") == rec["binwire_b3"]
        assert aj.get("receipt_blake3_hex") == rec["receipt_b3"]
        assert rc0.get("vc_hash_hex") == rec["vc_b3"]
        assert rc0.get("cnf_hash_hex") == rec["cnf_b3"]
        assert rc0.get("lrat_hash_hex") == rec["lrat_b3"]
        replayed += 1
    return {"status": "LIVE_PASS", "replayed_kernels": replayed, "axiom_version": "12.2.0"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify AXIOM v12.2.0 PQC + STARK BV-LRAT certificates.")
    ap.add_argument("--live-axiom", type=str, default=None, help="Path to axiom.exe 12.2.0 for live replay")
    args = ap.parse_args(argv)

    res = verify_offline()
    print(
        f"OFFLINE PASS: {res['total_kernels']} kernels "
        f"(STARK={res['stark_kernels']}, ML-KEM={res['mlkem_kernels']}, ML-DSA={res['mldsa_kernels']}) | "
        f"vars={res['total_vars']:,} clauses={res['total_clauses']:,} rup={res['total_rup']:,} rat={res['total_rat']}"
    )
    if args.live_axiom:
        live = verify_live_axiom(args.live_axiom)
        print(f"LIVE AXIOM v{live['axiom_version']} PASS: {live['replayed_kernels']}/19 VERIFIED_LRAT (0 RAT, 0 Z3, exact hash match)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
