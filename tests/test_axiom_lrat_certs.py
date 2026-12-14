"""Offline verification, selftest & C99 AES-66 header tests for AXIOM v12.2.0 LRAT certificates."""
from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path

from axiom_lrat_certs.verify_lrat_bundle import (
    AES66_GATES,
    AES66_OUTS,
    AES66_WITNESS_SHA16,
    BUNDLE_DIR,
    MANIFEST_PATH,
    _fips197_sbox_table,
    _gate_active_arity,
    run_selftest,
    verify_offline,
)


class TestAxiomLratCerts(unittest.TestCase):
    def test_manifest_and_source_integrity(self) -> None:
        res = verify_offline()
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["total_kernels"], 63)
        self.assertEqual(res["live_axiom_kernels"], 61)
        self.assertEqual(res["raw_cnf_kernels"], 2)
        self.assertEqual(res["total_obligations"], 314)
        self.assertEqual(res["stark_kernels"], 7)
        self.assertEqual(res["mlkem_kernels"], 8)
        self.assertEqual(res["mldsa_kernels"], 4)
        self.assertEqual(res["mc9_axiom_kernels"], 22)
        self.assertEqual(res["mc9_raw_cnf_kernels"], 2)
        self.assertEqual(res["pqc2_pr2609_kernels"], 20)
        self.assertEqual(res["total_vars"], 337986)
        self.assertEqual(res["total_clauses"], 1093115)
        self.assertEqual(res["total_rup"], 3063400)
        self.assertEqual(res["total_rat"], 0)

    def test_module_and_multi_obligation_coverage(self) -> None:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            set(manifest["modules"].keys()),
            {
                "pqc1_stark",
                "pqc1_mlkem",
                "pqc1_mldsa",
                "mc9_unified_f2k",
                "pqc2_plonky3_pr2609",
            },
        )
        by_fn = {r["fn"]: r for r in manifest["kernels"]}
        # Pin exact multi-obligation counts verified per-obligation (0..k-1)
        self.assertEqual(by_fn["mlkem_butterfly_bound"]["obligations_certified"], 7)
        self.assertEqual(by_fn["mldsa_layer_bound"]["obligations_certified"], 3)
        self.assertEqual(by_fn["qm31_rank7_bound"]["obligations_certified"], 8)
        self.assertEqual(by_fn["babybear4_rank7_bound"]["obligations_certified"], 8)
        self.assertEqual(by_fn["hqc_mul_conj_impl"]["obligations_certified"], 118)
        self.assertEqual(by_fn["p3_wiedemann_t8_mul_impl"]["obligations_certified"], 110)
        self.assertEqual(by_fn["p3_flock_interleave_masks"]["obligations_certified"], 4)
        for rec in manifest["kernels"]:
            self.assertEqual(len(rec["obligations"]), rec["obligations_certified"])

    def test_fail_first_mutation_selftest(self) -> None:
        st = run_selftest()
        self.assertEqual(st["status"], "SELFTEST_PASS")
        self.assertEqual(st["mutants_caught"], 16)

    def test_readme_github_mathjax_and_zero_cr_bytes(self) -> None:
        readme_path = BUNDLE_DIR / "README.md"
        readme_raw = readme_path.read_bytes()
        self.assertNotIn(b"\r", readme_raw)
        readme_txt = readme_raw.decode("utf-8")
        # Strip valid GitHub native $`...`$ spans and verify zero broken `$...$` remain
        stripped = re.sub(r"\$`[^`\n]+`\$", "MATH", readme_txt)
        self.assertNotIn("`$", stripped)
        self.assertNotIn("$`", stripped)
        self.assertNotIn("$", stripped)

        for p in BUNDLE_DIR.rglob("*"):
            if p.is_file() and p.suffix in (".axiom", ".json", ".py", ".md"):
                raw = p.read_bytes()
                self.assertNotIn(b"\r", raw, f"CR byte found in {p}")
                for idx, line in enumerate(raw.decode("utf-8").splitlines(), 1):
                    self.assertFalse(line.endswith((" ", "\t")), f"Trailing whitespace at {p}:{idx}")

    def test_aes66_c99_avx512_header_parsed_and_verified_256_of_256(self) -> None:
        """Parse every gate & output out of simd_kernels/aes66_vpternlogd.h and verify 256/256 FIPS 197."""
        hdr_path = BUNDLE_DIR.parent / "simd_kernels" / "aes66_vpternlogd.h"
        self.assertTrue(hdr_path.is_file(), f"Missing header: {hdr_path}")
        raw = hdr_path.read_bytes()
        self.assertNotIn(b"\r", raw)
        src = raw.decode("utf-8")
        for idx, line in enumerate(src.splitlines(), 1):
            self.assertFalse(line.endswith((" ", "\t")), f"Trailing whitespace at {hdr_path}:{idx}")

        self.assertIn("MIT License", src)
        self.assertIn("Apache License, Version 2.0", src)
        self.assertIn("_mm512_ternarylogic_epi32", src)

        gate_matches = re.findall(
            r"T\s+w(\d+)\s*=\s*VPT\(\s*w(\d+)\s*,\s*w(\d+)\s*,\s*w(\d+)\s*,\s*(\d+)\s*\);",
            src,
        )
        out_matches = re.findall(r"\(out\)\[(\d+)\]\s*=\s*w(\d+);", src)
        self.assertEqual(len(gate_matches), 66)
        self.assertEqual(len(out_matches), 8)

        parsed_gates: list[tuple[int, int, int, int]] = []
        for idx, (dst_s, a_s, b_s, c_s, imm_s) in enumerate(gate_matches):
            self.assertEqual(int(dst_s), 8 + idx)
            parsed_gates.append((int(a_s), int(b_s), int(c_s), int(imm_s)))

        parsed_outs = [0] * 8
        for idx, (o_idx_s, w_idx_s) in enumerate(out_matches):
            self.assertEqual(int(o_idx_s), idx)
            parsed_outs[idx] = int(w_idx_s)

        self.assertEqual(tuple(parsed_gates), AES66_GATES)
        self.assertEqual(tuple(parsed_outs), AES66_OUTS)

        # Verify depth=20, ar_le2=11, canonical SHA-256, and 256/256 FIPS 197 S-box match
        depths = [0] * 8
        ar_le2 = 0
        for a, b, c, imm in parsed_gates:
            depths.append(1 + max(depths[a], depths[b], depths[c]))
            if _gate_active_arity(imm) <= 2:
                ar_le2 += 1
        self.assertEqual(max(depths[o] for o in parsed_outs), 20)
        self.assertEqual(ar_le2, 11)
        canon = "\n".join(f"{a},{b},{c},{i}" for a, b, c, i in parsed_gates) + "|" + ",".join(map(str, parsed_outs))
        self.assertEqual(hashlib.sha256(canon.encode("ascii")).hexdigest()[:16], AES66_WITNESS_SHA16)

        fips = _fips197_sbox_table()
        for x in range(256):
            w = [(x >> bit) & 1 for bit in range(8)]
            for a, b, c, imm in parsed_gates:
                w.append((imm >> ((w[a] << 2) | (w[b] << 1) | w[c])) & 1)
            got = sum(w[parsed_outs[bit]] << bit for bit in range(8))
            self.assertEqual(got, fips[x], f"Header AES-66 mismatch at 0x{x:02x}")

        # Fail-first mutation: flipping 1 bit of final gate imm8 breaks 256/256 parity
        bad_gates = list(parsed_gates)
        a_l, b_l, c_l, imm_l = bad_gates[-1]
        bad_gates[-1] = (a_l, b_l, c_l, imm_l ^ 1)
        mismatches = 0
        for x in range(256):
            w = [(x >> bit) & 1 for bit in range(8)]
            for a, b, c, imm in bad_gates:
                w.append((imm >> ((w[a] << 2) | (w[b] << 1) | w[c])) & 1)
            if sum(w[parsed_outs[bit]] << bit for bit in range(8)) != fips[x]:
                mismatches += 1
        self.assertGreater(mismatches, 0)


if __name__ == "__main__":
    unittest.main()
