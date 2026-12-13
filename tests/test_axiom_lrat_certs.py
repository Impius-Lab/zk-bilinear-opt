"""Offline verification tests for AXIOM v12.2.0 BV-LRAT PQC + STARK certificates."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from axiom_lrat_certs.verify_lrat_bundle import MANIFEST_PATH, verify_offline


class TestAxiomLratCerts(unittest.TestCase):
    def test_manifest_and_source_integrity(self) -> None:
        res = verify_offline()
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["total_kernels"], 19)
        self.assertEqual(res["stark_kernels"], 7)
        self.assertEqual(res["mlkem_kernels"], 8)
        self.assertEqual(res["mldsa_kernels"], 4)
        self.assertEqual(res["total_vars"], 204833)
        self.assertEqual(res["total_clauses"], 657644)
        self.assertEqual(res["total_rup"], 836500)
        self.assertEqual(res["total_rat"], 0)

    def test_stark_kernel_coverage(self) -> None:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        stark_fns = {r["fn"] for r in manifest["kernels"] if r["module"] == "pqc1_stark"}
        expected = {
            "m31_add_branchless",
            "m31_fold_u64",
            "m31_mul_fold",
            "babybear_add_branchless",
            "babybear_mont_step",
            "qm31_rank7_bound",
            "babybear4_rank7_bound",
        }
        self.assertEqual(stark_fns, expected)

    def test_zero_cr_bytes_in_bundle(self) -> None:
        bundle_dir = MANIFEST_PATH.parent
        for p in bundle_dir.rglob("*"):
            if p.is_file() and p.suffix in (".axiom", ".json", ".py", ".md"):
                self.assertNotIn(b"\r", p.read_bytes(), f"CR byte found in {p}")


if __name__ == "__main__":
    unittest.main()
