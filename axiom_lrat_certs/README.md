# `axiom_lrat_certs/` — Zero-Trust `AXIOM v12.2.0` BV-LRAT Hardware Overflow & Modular Congruence Proofs

Complementing the `107` zero-`sorry` Core Lean 4 algebraic proofs in [`../lean4_certs/`](../lean4_certs/README.md), this bundle supplies **19 bit-exact, zero-trust BV-LRAT certificates** generated and checked by `AXIOM v12.2.0` (`axiom-bv-lrat-tcb + axiom-lrat-tcb`, **`0` RAT steps**, **`0` Z3 invocations**) covering **`204,833` CNF variables**, **`657,644` original clauses**, and **`836,500` RUP proof steps** (`5.041 s` total TCB verification time; companion preprint: [Zenodo `10.5281/zenodo.25151348`](https://doi.org/10.5281/zenodo.25151348)).

## Certified Kernel Inventory

### A. Production STARK Small-Field Kernels (`kernels/pqc1_stark.axiom`, `7` Kernels — `504,436` RUP Steps)

Directly certifies the hardware register non-overflow (`< 2^{63}`) and modular reduction invariants backing StarkWare `stwo` (`M31` / `QM31`) and `Plonky3` (`BabyBear` / `BabyBear^4`):

| Function | Field / Schedule | Proved Property | CNF Vars | Clauses | RUP Steps (`RAT = 0`) | TCB (µs) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `m31_add_branchless` | `M31` ($`2^{31}-1`$) | Canonical branchless fold `$a + b \bmod P$` | `2,246` | `7,449` | `1,918` | `5,384` |
| `m31_fold_u64` | `M31` ($`2^{31}-1`$) | `62`-bit Mersenne fold `$x \le P^2 \implies \mathrm{ret} < P$` | `14,007` | `55,793` | `196,654` | `1,156,793` |
| `m31_mul_fold` | `M31` ($`2^{31}-1`$) | Full `31x31 -> 62`-bit product + single fold | `26,263` | `96,274` | `213,545` | `1,190,736` |
| `babybear_add_branchless` | `BabyBear` ($`2^{31}-2^{27}+1`$) | Canonical branchless addition | `1,420` | `4,503` | `1,735` | `4,359` |
| `babybear_mont_step` | `BabyBear` | Montgomery shift-identity reduction step | `1,904` | `6,182` | `19,779` | `35,945` |
| `qm31_rank7_bound` | `QM31` (`u^4 - 4u^2 + 5`) | Rank-7 signed/unsigned non-overflow (`< 2^{63}`) | `62,063` | `188,116` | `36,050` | `136,817` |
| `babybear4_rank7_bound` | `BabyBear^4` (`X^4 - 11`) | Rank-7 signed/unsigned non-overflow (`< 2^{63}`) | `71,450` | `219,314` | `34,755` | `147,937` |

### B. NIST FIPS 203 `ML-KEM` ($`q = 3329`$) & FIPS 204 `ML-DSA` ($`q = 8380417`$) NTT Kernels (`12` Kernels — `332,064` RUP Steps)

| Module / Function | Standard | Proved Property | CNF Vars | Clauses | RUP Steps (`RAT = 0`) | TCB (µs) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `mlkem_add_mod` | FIPS 203 | Canonical `$a + b \bmod 3329$` | `714` | `2,261` | `955` | `2,098` |
| `mlkem_sub_mod` | FIPS 203 | Canonical `$a - b \bmod 3329$` | `659` | `2,067` | `651` | `1,642` |
| `mlkem_barrett_mod` | FIPS 203 | Signed `i16` Barrett `((a*20159)+2^{25})>>26`, `% 3329 == 0` | `3,898` | `14,374` | `6,494` | `50,382` |
| `mlkem_mont_shift_id` | FIPS 203 | Signed Montgomery shift-identity mod `3329` | `1,467` | `4,814` | `65,219` | `255,089` |
| `mlkem_plantard_inv_lo16` | FIPS 203 | Split-limb Plantard low-16 inverse limb | `804` | `2,624` | `1,602` | `3,665` |
| `mlkem_plantard_inv_carry16` | FIPS 203 | Split-limb Plantard high-16 carry limb | `1,710` | `5,718` | `139,538` | `1,579,303` |
| `mlkem_plantard_shift_id` | FIPS 203 | Plantard shift-identity congruence mod `3329` | `2,951` | `9,414` | `68,441` | `302,520` |
| `mlkem_butterfly_bound` | FIPS 203 | `7`-layer deferred NTT butterfly non-overflow | `5,558` | `15,342` | `1,010` | `9,338` |
| `mldsa_add_mod` | FIPS 204 | Canonical `$a + b \bmod 8380417$` | `749` | `2,366` | `829` | `2,469` |
| `mldsa_sub_mod` | FIPS 204 | Canonical `$a - b \bmod 8380417$` | `701` | `2,193` | `655` | `1,788` |
| `mldsa_layer_bound` | FIPS 204 | `8`-layer deferred bound `$2 \cdot 128(q - 1) < 2^{31}$` | `3,749` | `10,626` | `1,175` | `6,690` |
| `mldsa_mont_shift_id` | FIPS 204 | Signed Montgomery shift-identity mod `8380417` | `2,520` | `8,214` | `45,495` | `147,827` |

## Verification

```powershell
# Offline manifest, SHA-256, and exact integer boundary check (zero third-party deps):
.\.venv\Scripts\python.exe axiom_lrat_certs\verify_lrat_bundle.py

# Optional live replay against AXIOM v12.2.0 (re-checks all 19 BLAKE3 receipt/CNF/LRAT hashes):
.\.venv\Scripts\python.exe axiom_lrat_certs\verify_lrat_bundle.py --live-axiom C:\path\to\axiom.exe
```
