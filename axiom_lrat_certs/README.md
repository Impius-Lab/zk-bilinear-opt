# `axiom_lrat_certs/` — Zero-Trust `AXIOM v12.2.0` BV-LRAT Hardware Overflow, SIMD & PQC Proofs

Complementing the `107` zero-`sorry` Core Lean 4 algebraic proofs in [`../lean4_certs/`](../lean4_certs/README.md), this bundle supplies **`63` bit-exact, zero-trust BV-LRAT certificates** (`61` live-replayable `.axiom` functions across `5` modules + `2` raw-CNF `inv16` optimality receipts) generated and verified by `AXIOM v12.2.0` (`axiom-bv-lrat-tcb+axiom-lrat-tcb`, **`0` RAT steps**, **`0` Z3 invocations**) covering **`314` individual obligations** (every obligation `0..k-1` individually BLAKE3-pinned), **`337,986` CNF variables**, **`1,093,115` original clauses**, and **`3,063,400` RUP proof steps** (companion preprint: [Zenodo `10.5281/zenodo.25151348`](https://doi.org/10.5281/zenodo.25151348)).

## Summary by Certificate Suite

| Suite / Module | Mode | Kernels | Obligations | CNF Vars | Original Clauses | RUP Steps (`RAT = 0`) | Source SHA-256 (prefix) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **A. STARK Small Fields** (`kernels/pqc1_stark.axiom`) | `BV-LRAT` | `7` | `21` | `179,353` | `577,631` | `504,436` | `71f30eeb053abca0` |
| **B1. FIPS 203 `ML-KEM`** (`kernels/pqc1_mlkem.axiom`) | `BV-LRAT` | `8` | `14` | `17,761` | `56,614` | `283,910` | `4cfe33671b6fc695` |
| **B2. FIPS 204 `ML-DSA`** (`kernels/pqc1_mldsa.axiom`) | `BV-LRAT` | `4` | `6` | `7,719` | `23,399` | `48,154` | `79d9b1cb3a795196` |
| **C1. `AES-66`, `Plonky3` GFNI/`Flock`, `HQC`** (`kernels/mc9_unified_f2k.axiom`) | `BV-LRAT` + `BILINEAR` | `22` | `251` | `52,875` | `157,385` | `179,463` | `cd03c13d14c11db2` |
| **C2. `inv16_5out`/`inv16_6out` Exactness** (`mc9_inv16_raw_cnf`) | `RAW-CNF` | `2` | `2` | `1,505` | `15,906` | `1,484,910` | `9e9fbbdf` / `aa713642` |
| **D. `Plonky3 PR #2609` Proth-Monty31** (`kernels/pqc2_plonky3_pr2609.axiom`) | `BV-LRAT` | `20` | `20` | `78,773` | `262,180` | `562,527` | `e0feb0e71ce0b85f` |
| **Grand Total** | **`VERIFIED_LRAT`** | **`63`** | **`314`** | **`337,986`** | **`1,093,115`** | **`3,063,400`** | **`0` RAT / `0` Z3** |

## Certified Kernel Inventory

### A. Production STARK Small-Field Kernels (`kernels/pqc1_stark.axiom`, `7` Kernels / `21` Obligations — `504,436` RUP Steps)

Directly certifies hardware register non-overflow ($`< 2^{63}`$) and exact modular reduction invariants backing StarkWare `stwo` (`M31` / `QM31`) and `Plonky3` (`BabyBear` / `BabyBear^4`):

| Function | Field / Schedule | Proved Property | Obligs | CNF Vars | Clauses | RUP Steps (`RAT = 0`) | TCB (µs) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `m31_add_branchless` | `M31` ($`2^{31}-1`$) | Canonical branchless fold $`a + b \bmod P`$ | `1` | `2,246` | `7,449` | `1,918` | `3,788` |
| `m31_fold_u64` | `M31` ($`2^{31}-1`$) | `62`-bit Mersenne fold $`x \le P^2 \implies \mathrm{ret} < P`$ | `1` | `14,007` | `55,793` | `196,654` | `773,863` |
| `m31_mul_fold` | `M31` ($`2^{31}-1`$) | Full `31x31 -> 62`-bit product + single fold | `1` | `26,263` | `96,274` | `213,545` | `1,257,488` |
| `babybear_add_branchless` | `BabyBear` ($`2^{31}-2^{27}+1`$) | Canonical branchless addition | `1` | `1,420` | `4,503` | `1,735` | `3,037` |
| `babybear_mont_step` | `BabyBear` | 1-int-sharp Montgomery shift-identity ($`x < P(2^{32}+1)`$) | `1` | `1,904` | `6,182` | `19,779` | `27,645` |
| `qm31_rank7_bound` | `QM31` ($`u^4 - 4u^2 + 5`$) | Rank-7 signed/unsigned non-overflow ($`< 2^{63}`$) | `8` | `62,063` | `188,116` | `36,050` | `97,812` |
| `babybear4_rank7_bound` | `BabyBear^4` ($`X^4 - 11`$) | Rank-7 signed/unsigned non-overflow ($`< 2^{63}`$) | `8` | `71,450` | `219,314` | `34,755` | `105,854` |

### B. NIST FIPS 203 `ML-KEM` ($`q = 3329`$) & FIPS 204 `ML-DSA` ($`q = 8380417`$) NTT Kernels (`12` Kernels / `20` Obligations — `332,064` RUP Steps)

| Function | Standard | Proved Property | Obligs | CNF Vars | Clauses | RUP Steps (`RAT = 0`) | TCB (µs) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `mlkem_add_mod` | FIPS 203 | Canonical $`a + b \bmod 3329`$ | `1` | `714` | `2,261` | `955` | `1,567` |
| `mlkem_sub_mod` | FIPS 203 | Canonical $`a - b \bmod 3329`$ | `1` | `659` | `2,067` | `651` | `1,190` |
| `mlkem_barrett_mod` | FIPS 203 | Exhaustive signed `i16` Barrett $`((a \cdot 20159) + 2^{25}) \gg 26`$ | `1` | `3,898` | `14,374` | `6,494` | `33,184` |
| `mlkem_mont_shift_id` | FIPS 203 | Signed Montgomery shift-identity mod `3329` | `1` | `1,467` | `4,814` | `65,219` | `190,771` |
| `mlkem_plantard_inv_lo16` | FIPS 203 | Split-limb Plantard low-16 inverse limb | `1` | `804` | `2,624` | `1,602` | `2,848` |
| `mlkem_plantard_inv_carry16` | FIPS 203 | Split-limb Plantard high-16 carry limb | `1` | `1,710` | `5,718` | `139,538` | `1,103,427` |
| `mlkem_plantard_shift_id` | FIPS 203 | 1-int-sharp Plantard congruence on $`[-1527254272, 2549612543]`$ | `1` | `2,951` | `9,414` | `68,441` | `223,173` |
| `mlkem_butterfly_bound` | FIPS 203 | `7`-layer deferred NTT butterfly non-overflow | `7` | `5,558` | `15,342` | `1,010` | `6,811` |
| `mldsa_add_mod` | FIPS 204 | Canonical $`a + b \bmod 8380417`$ | `1` | `749` | `2,366` | `829` | `1,712` |
| `mldsa_sub_mod` | FIPS 204 | Canonical $`a - b \bmod 8380417`$ | `1` | `701` | `2,193` | `655` | `1,261` |
| `mldsa_layer_bound` | FIPS 204 | `8`-layer deferred bound $`2 \cdot 128(q - 1) < 2^{31}`$ | `3` | `3,749` | `10,626` | `1,175` | `4,872` |
| `mldsa_mont_shift_id` | FIPS 204 | Signed Montgomery shift-identity mod `8380417` | `1` | `2,520` | `8,214` | `45,495` | `109,429` |

### C. Wave 45 `AES-66`, `Plonky3` `GFNI`/`PCLMULQDQ`/`Flock`, `HQC` Pascal Involution & `inv16` Exactness (`24` Kernels / `253` Obligations — `1,664,373` RUP Steps)

Covers flat `AES-66` (`66`-gate, `depth = 20`, matching [`../simd_kernels/aes66_vpternlogd.h`](../simd_kernels/aes66_vpternlogd.h)), all `6` production `Plonky3` binary-field SIMD Rust files (`clmul`, `binary-dft`, `byteslice`, `fold_rows`, `flock`), `HQC` $`\mathtt{0x11d} \leftrightarrow \mathtt{0x11b}`$ unique Pascal involution ($`T_{ij} = \binom{j}{i} \bmod 2`$, $`T^2 = I`$, `VGF2P8AFFINEQB` qword `0xffaacc88f0a0c080`), plus the `2` raw-CNF `inv16_5out = 8` / `inv16_6out = 9` exactness proofs (whose deterministic DIMACS CNF SHA-256 digests are re-derived and verified offline in `verify_lrat_bundle.py`):

| Function | Target | Mode | Proved Property | Obligs | CNF Vars | Clauses | RUP Steps (`RAT = 0`) |
| :--- | :--- | :---: | :--- | ---: | ---: | ---: | ---: |
| `aes66_vpt_vs_fips197_equiv` | `AES-66` | `BV-LRAT` | Flat `66`-gate depth-`20` `VPTERNLOGD` S-box == FIPS 197 (`256/256`) | `1` | `7,867` | `25,458` | `9,376` |
| `hqc_iso_roundtrip` | `HQC` | `BV-LRAT` | Unique Pascal root `0x03` involution $`T^{-1}(T(x)) = x`$ | `1` | `89` | `278` | `479` |
| `hqc_iso_inv_roundtrip` | `HQC` | `BV-LRAT` | Unique Pascal root `0x03` involution $`T(T^{-1}(x)) = x`$ | `1` | `89` | `278` | `479` |
| `hqc_mul_conj_impl` | `HQC` | `BILINEAR` | Compositional bilinear $`T(T(a) \odot_{\mathtt{0x11b}} T(b)) = a \odot_{\mathtt{0x11d}} b`$ | `118` | `9,258` | `23,355` | `13,491` |
| `p3_wiedemann_t8_roundtrip` | `Plonky3` `clmul` | `BV-LRAT` | Wiedemann $`\mathcal{T}_3 \to P_3 \to \mathcal{T}_3`$ roundtrip | `1` | `82` | `250` | `383` |
| `p3_wiedemann_p8_roundtrip` | `Plonky3` `clmul` | `BV-LRAT` | Polynomial $`P_3 \to \mathcal{T}_3 \to P_3`$ roundtrip | `1` | `82` | `250` | `586` |
| `p3_wiedemann_t8_mul_impl` | `Plonky3` `clmul` | `BILINEAR` | Compositional bilinear Wiedemann $`\mathcal{T}_3`$ multiplication iso | `110` | `8,852` | `22,222` | `12,776` |
| `p3_clmul_reduce32_step` | `Plonky3` `clmul` | `BV-LRAT` | Folded `PCLMULQDQ` reduction mod $`x^{32} + x^7 + x^3 + x^2 + 1`$ | `1` | `1,386` | `4,420` | `5,168` |
| `p3_clmul_reduce64_step` | `Plonky3` `clmul` | `BV-LRAT` | Folded `PCLMULQDQ` reduction mod $`x^{64} + x^4 + x^3 + x + 1`$ | `1` | `1,145` | `3,742` | `4,537` |
| `p3_clmul_reduce128_step` | `Plonky3` `clmul` | `BV-LRAT` | Folded `PCLMULQDQ` reduction mod $`x^{128} + x^7 + x^2 + x + 1`$ | `1` | `1,967` | `6,454` | `12,055` |
| `p3_clmul_xor3_vpternlogq` | `Plonky3` `clmul` | `BV-LRAT` | `VPTERNLOGQ` 3-way XOR associativity | `1` | `513` | `1,346` | `910` |
| `p3_dft_d1_gfni_equiv` | `Plonky3` `binary-dft` | `BV-LRAT` | $`D=1`$ (`GF(2^8)`) `GFNI` affine matrix == tower multiply | `1` | `1,504` | `4,958` | `2,107` |
| `p3_dft_d1_butterfly_inv` | `Plonky3` `binary-dft` | `BV-LRAT` | $`D=1`$ additive NTT butterfly forward/inverse roundtrip | `1` | `3,025` | `9,938` | `15,248` |
| `p3_tower8_mul_alpha_equiv` | `Plonky3` `binary-dft` | `BV-LRAT` | Recursive `mul_alpha` == tower multiply by $`X_2`$ | `1` | `1,532` | `5,001` | `1,624` |
| `p3_dft_d2_gfni_equiv` | `Plonky3` `binary-dft` | `BV-LRAT` | $`D=2`$ (`GF(2^{16})`) `GFNI` block matrix == Karatsuba tower mul | `1` | `11,975` | `39,646` | `95,259` |
| `p3_dft_d4_mul_alpha32_equiv` | `Plonky3` `binary-dft` | `BV-LRAT` | $`D=4`$ (`GF(2^{32})`) recursive `mul_alpha32` == linear matrix | `1` | `664` | `1,743` | `913` |
| `p3_flock_to_qwords_invol` | `Plonky3` `Flock` | `BV-LRAT` | `TO_QWORDS` `64`-lane permutation involution ($`\mathrm{ord} = 2`$) | `1` | `33` | `76` | `26` |
| `p3_flock_to_quads_order4` | `Plonky3` `Flock` | `BV-LRAT` | `TO_QUADS` `64`-lane permutation order-`4` identity | `1` | `69` | `168` | `58` |
| `p3_flock_transpose_8x8_invol` | `Plonky3` `Flock` | `BV-LRAT` | Hacker's Delight `8x8` bit-matrix transpose involution | `1` | `2,216` | `6,536` | `3,591` |
| `p3_flock_weight_mat_gfni` | `Plonky3` `Flock` | `BV-LRAT` | Branchless `weight_matrices` `GFNI` linear evaluation equivalence | `1` | `410` | `1,060` | `311` |
| `p3_flock_interleave_masks` | `Plonky3` `Flock` | `BV-LRAT` | Disjoint complete `INTERLEAVE2_MASK` (`0x24`, `0x49`, `0x92`) partition | `4` | `75` | `154` | `76` |
| `p3_flock_poly192_lane_pack` | `Plonky3` `Flock` | `BV-LRAT` | `Poly192` (`OUT_BYTES = 24`) masked lane-pack lossless extraction | `1` | `42` | `52` | `10` |
| `inv16_5out_r7_unsat` | `inv16` (`RAW-CNF`) | `RAW-CNF` | Exact optimality $`\mathrm{VPT}(\mathrm{inv16\_5out}) = 8`$ (`r=7` UNSAT, `113.4 MB` LRAT) | `1` | `693` | `7,046` | `508,960` |
| `inv16_6out_r8_unsat` | `inv16` (`RAW-CNF`) | `RAW-CNF` | Exact optimality $`\mathrm{VPT}(\mathrm{inv16\_6out}) = 9`$ (`r=8` UNSAT, `231.4 MB` LRAT) | `1` | `812` | `8,860` | `975,950` |

### D. Wave 46 `Plonky3 PR #2609` Proth-Monty31 Byte-Split NAF & Release-Mode Dichotomy (`kernels/pqc2_plonky3_pr2609.axiom`, `20` Kernels / `20` Obligations — `562,527` RUP Steps)

Certifies the universal Proth-Monty31 identity $`P(P - 2) + 1 = (P - 1)^2 \equiv 0 \pmod{2^{32}} \iff 2^{16} \mid (P - 1)`$ (1-bit sharp at $`v_2(P - 1) = 15`$ with residue $`2^{30}`$), all `14` byte-split NAF shift-equivalence bridges for `BabyBear` ($`2^{31} - 2^{27} + 1`$) and `KoalaBear` ($`2^{31} - 2^{24} + 1`$), canonical $`[0, P - 1]`$ safety, and the exact full-$`2^{32}`$ dichotomy proving PR #2609's branch-free `from_monty` returns non-canonical $`P`$ on literally `{P, 2P}` when `debug_assert!(x < P)` is stripped in release builds:

| Function | Scope | Proved Property | Obligs | CNF Vars | Clauses | RUP Steps (`RAT = 0`) | TCB (µs) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `proth_monty31_neg_mu_id` | Universal Proth | $`P = k \cdot 2^{16} + 1 \implies P(P-2) + 1 \equiv 0 \pmod{2^{32}}`$ | `1` | `12,609` | `41,678` | `77,366` | `915,233` |
| `proth_monty31_k15_sharp` | 1-bit sharp | $`v_2(P-1) = 15 \implies (P(P-2) + 1) \bmod 2^{32} = 2^{30}`$ | `1` | `12,546` | `41,488` | `86,398` | `1,434,671` |
| `bb_mul_p_lo16_equiv` | `BabyBear` bridge | Low-16 `m * P` NAF shift equivalence | `1` | `1,244` | `4,033` | `3,621` | `15,229` |
| `bb_mul_p_hi16_equiv` | `BabyBear` bridge | High-16 `(m_hi << 16) * P` NAF shift equivalence | `1` | `748` | `2,321` | `3,639` | `14,248` |
| `bb_mul_neg_mu_b0_equiv` | `BabyBear` bridge | Byte-0 `b0 * (-mu)` NAF shift equivalence mod $`2^{32}`$ | `1` | `7,609` | `25,667` | `8,203` | `30,918` |
| `bb_mul_neg_mu_b1_equiv` | `BabyBear` bridge | Byte-1 `(b1 << 8) * (-mu)` NAF shift equivalence mod $`2^{32}`$ | `1` | `6,361` | `21,411` | `6,682` | `23,604` |
| `bb_mul_neg_mu_hi16_equiv` | `BabyBear` bridge | High-16 `(x_hi << 16) * (-mu)` NAF shift equivalence mod $`2^{32}`$ | `1` | `5,097` | `17,107` | `75,704` | `1,167,643` |
| `bb_mul_mu_lo16_equiv` | `BabyBear` bridge | Low-16 `x_lo * mu` NAF shift equivalence mod $`2^{32}`$ | `1` | `830` | `2,570` | `781` | `2,882` |
| `bb_mul_mu_hi16_equiv` | `BabyBear` bridge | High-16 `(x_hi << 16) * mu` NAF shift equivalence mod $`2^{32}`$ | `1` | `1` | `2` | `1` | `258` |
| `kb_mul_p_lo16_equiv` | `KoalaBear` bridge | Low-16 `m * P` NAF shift equivalence | `1` | `1,844` | `6,079` | `27,235` | `138,632` |
| `kb_mul_p_hi16_equiv` | `KoalaBear` bridge | High-16 `(m_hi << 16) * P` NAF shift equivalence | `1` | `1,108` | `3,551` | `30,501` | `143,212` |
| `kb_mul_neg_mu_b0_equiv` | `KoalaBear` bridge | Byte-0 `b0 * (-mu)` NAF shift equivalence mod $`2^{32}`$ | `1` | `7,603` | `25,646` | `7,588` | `34,714` |
| `kb_mul_neg_mu_b1_equiv` | `KoalaBear` bridge | Byte-1 `(b1 << 8) * (-mu)` NAF shift equivalence mod $`2^{32}`$ | `1` | `6,355` | `21,390` | `7,022` | `24,024` |
| `kb_mul_neg_mu_hi16_equiv` | `KoalaBear` bridge | High-16 `(x_hi << 16) * (-mu)` NAF shift equivalence mod $`2^{32}`$ | `1` | `5,091` | `17,086` | `76,127` | `1,096,072` |
| `kb_mul_mu_lo16_equiv` | `KoalaBear` bridge | Low-16 `x_lo * mu` NAF shift equivalence mod $`2^{32}`$ | `1` | `845` | `2,621` | `814` | `2,004` |
| `kb_mul_mu_hi16_equiv` | `KoalaBear` bridge | High-16 `(x_hi << 16) * mu` NAF shift equivalence mod $`2^{32}`$ | `1` | `1` | `2` | `1` | `248` |
| `bb_from_monty_pr2609_canon` | `BabyBear` PR #2609 | Canonical $`x < P \implies \mathrm{ret} < P`$ & exact Montgomery shift identity | `1` | `1,735` | `5,609` | `15,551` | `29,063` |
| `kb_from_monty_pr2609_canon` | `KoalaBear` PR #2609 | Canonical $`x < P \implies \mathrm{ret} < P`$ & exact Montgomery shift identity | `1` | `1,783` | `5,768` | `17,116` | `48,529` |
| `bb_from_monty_pr2609_all_u32` | `BabyBear` all `u32` | Exact dichotomy across all $`2^{32}`$ inputs: non-canonical `P` iff $`x \in \{P, 2P\}`$ | `1` | `2,620` | `8,870` | `63,744` | `252,461` |
| `kb_from_monty_pr2609_all_u32` | `KoalaBear` all `u32` | Exact dichotomy across all $`2^{32}`$ inputs: non-canonical `P` iff $`x \in \{P, 2P\}`$ | `1` | `2,743` | `9,281` | `54,433` | `244,616` |

## Verification

```powershell
# 1. Offline manifest, SHA-256, 314-obligation schema, raw-CNF & exhaustive arithmetic invariants (zero third-party deps):
.\.venv\Scripts\python.exe axiom_lrat_certs\verify_lrat_bundle.py

# 2. Fail-first 16-mutant tamper & sharp-boundary self-test suite:
.\.venv\Scripts\python.exe axiom_lrat_certs\verify_lrat_bundle.py --selftest

# 3. Live replay of all 61 .axiom kernels (312/312 obligations 0..k-1 BLAKE3-verified) against AXIOM v12.2.0:
.\.venv\Scripts\python.exe axiom_lrat_certs\verify_lrat_bundle.py --live-axiom C:\path\to\axiom.exe
```
