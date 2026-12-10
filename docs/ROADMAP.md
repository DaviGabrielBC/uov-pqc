# UOV Round 3, from the ground up: roadmap

**You write the code. This file is the map.** Keep §6 (status) current as modules turn green.

Sources:
- **spec**: `../../UOV_Specification_R3.pdf` (v3.0, 30 Aug 2026). The Round-2 spec (`../../UOV-specification-round2-NIST.pdf`, v2.0) is only needed for the diff.
- **pqov**: `../../pqov`, the official implementation, Round-3 commit `f82ec0a`. Compare with it *after* your own version passes its tests (§2.1); don't copy it.
- **uov-py**: <https://github.com/mjosaarinen/uov-py>, a compact, independent Python implementation that pqov cross-checks its KATs against (`../../pqov/crosscheck-uovpy.py`). It's the most readable "answer key" for intermediate values.

What changed from Round 2 to Round 3, plus the byte-exact traps: [R3_NOTES.md](R3_NOTES.md).
How to implement each module, with effort estimates and a two-day plan: [GUIDE.md](GUIDE.md).
Ideas and upgrades for later (helpers, speed, safety, tooling): [IMPROVEMENTS.md](IMPROVEMENTS.md).

**Finish line:** for all 12 instances (4 parameter sets × 3 variants), the SHA-256 of the NIST KAT `.rsp` file your code generates equals the matching line of `../../pqov/SHA256SUMS`.

---

## 1. The whole algorithm on one page

Field `F_q`, `q ∈ {16, 256}`. There are `n = v + m` variables: `v` vinegar and `m` oil, with `v > m` (that's the "unbalanced" part).

**Public key.** `m` quadratic forms `p_i(x) = xᵀ P_i x`, each `P_i` upper-triangular `n×n`:

```
P_i = [ P1_i  P2_i ]     P1_i : v×v upper-triangular
      [  0    P3_i ]     P2_i : v×m
                         P3_i : m×m upper-triangular
```

**Secret key.** A matrix `O ∈ F_q^{v×m}`. The *oil space* is the column space of `[O ; I_m]` (n×m).

**KeyGen** draws `P1, P2` at random (from `seed_pk`) and then *defines*

```
P3_i = Upper( Oᵀ P1_i O + Oᵀ P2_i )        (the spec writes "−"; in characteristic 2, −a = a)
```

`Upper(M)` folds M onto its upper triangle: `Upper(M)_jj = M_jj`, `Upper(M)_jk = M_jk + M_kj` for j < k, and 0 below the diagonal.
Key fact: `xᵀ Upper(M) x = xᵀ M x` for every `x`.

**Why signing is easy.** Take a candidate `s = [ v + O·x ; x ]` (v is chosen freely). Expanding `sᵀ P_i s` gives

```
sᵀ P_i s =  vᵀ P1_i v                                  constant         → y_i
         +  vᵀ [ (P1_i + P1_iᵀ) O + P2_i ] x           linear in x      → vᵀ S_i x
         +  xᵀ [ Oᵀ P1_i O + Oᵀ P2_i + P3_i ] x        quadratic in x   → 0
```

The last line vanishes because `xᵀ P3_i x = xᵀ (OᵀP1O + OᵀP2) x`, and `a + a = 0` in characteristic 2.
So `P(s) = t` becomes the **m×m linear system `L x = t − y`**, where row i of L is `vᵀ S_i`.
L is invertible with probability ≈ `1 − 1/q`. If it isn't, pick a new `v` (counter `ctr = 0…255`) and retry.

**Verify** recomputes `t = Hash(M‖salt)` and checks `sᵀ P_i s == t_i` for every i. No secrets are involved.

**Symmetric parts** (spec §3.2.2, Fig. 2):

| object | how it's made | primitive |
|---|---|---|
| `seed_sk` | 32 random bytes | randombytes |
| `(seed_pk, O) = Expand_sk(seed_sk)` | one SHAKE256 output: 16 bytes of `seed_pk`, then the bytes of `O` | SHAKE256 |
| `(P1, P2) = ExpandP(seed_pk)` | AES-128-CTR, key = `seed_pk`, zero IV: P1 bytes, then P2 bytes | AES-128 |
| `salt` | 16 random bytes, stored in the signature | randombytes |
| `t = Hash(M‖salt)` | m field elements | SHAKE256 |
| `v = Expand_v(M‖salt‖seed_sk‖ctr)` | v field elements; `ctr` is 1 byte | SHAKE256 |

**Three variants.** The maths is the same and signatures interoperate (spec Fig. 3):

| variant | public key | secret key | Sign does | Verify does |
|---|---|---|---|---|
| classic | `epk = {P_i}` | `esk = (seed_sk, O, P1, S)` | Sign | Verify |
| pkc | `cpk = (seed_pk, P3)` | `esk` | Sign | ExpandPK + Verify |
| pkc+skc | `cpk` | `csk = seed_sk` | ExpandSK + Sign (R3: S kept implicit) | ExpandPK + Verify |

---

## 2. Modules

Each module has three parts: you write it, you write its test, and it counts as **done** only when the test passes *and* a bug you plant on purpose (a mutation) makes the test fail.

| # | Module | What you write | Spec | Compare with afterwards (§2.1) | Done when |
|---|---|---|---|---|---|
| **M0** | Parameters & sizes | `params.h`: n, m, v, q, the byte length of every object; one instance picked at compile time | §3.2.1, §3.3, Table 4 | `src/params.h` | all 12 instances' sizes match Table 4 |
| **M1** | Field elements | GF(16) and GF(256): add, mul, square, inverse, is_nonzero, all branch-free | §3.3 | `src/gf16.h` (scalar half) | exhaustive check against a slow model; FIPS-197 vectors |
| **M2** | Vectors | packed get/set (nibbles), vector add, scalar·vector, **madd** (`acc += a·b`), zero test | §3.3 | `src/blas_comm.h`, `src/ref/blas_u32.h` | match per-element M1 loops on random data, including odd lengths |
| **M3** | Matrices | matrix×vector, constant-time Gaussian elimination + back-substitution (Alg. 1) | §5.1.1 | `src/ref/blas_matrix_ref.c` | `A·x == b` on random systems; singular matrices detected; no secret branches |
| **M4** | Batched (Macaulay) ops | ops on all m polynomials at once: `P1·O`, `(P1+P1ᵀ)·O`, `Upper(Oᵀ·M)`, `xᵀ P1 x` | §3.3, §5.1.3 | `src/parallel_matrix_op.c` | match the unbatched model; trapdoor and signing-identity tests pass (GUIDE.md, M4) |
| **M5** | Symmetric primitives | Keccak-f[1600] → SHAKE256 (incremental, with state copy), AES-128 + CTR | §3.2.2 | `utils/fips202.c`, `utils/utils_prng.c` | match Python `hashlib.shake_256` and `openssl enc -aes-128-ctr` |
| **M6** | Key generation | Expand_sk, ExpandP, P3, S; CompactKeyGen / ExpandSK / ExpandPK; key encodings | Fig. 2, §3.3 | `src/ov_keypair.c`, `src/ov_keypair_computation.c` | **`P(O·x, x) = 0` for random x**; sizes |
| **M7** | Verify | public map `P(s)` (naive first), compare with `Hash(M‖salt)` | Fig. 2, §5.1.2 | `src/ov_publicmap.c`, `src/ov.c` (`_ov_verify`) | matches naive `sᵀP_i s` |
| **M8** | Sign | salt, t, vinegar loop, L, y, solve, s, encoding; the pkc+skc implicit-S path | Fig. 2, §5.1.3 | `src/ov.c` (`ov_sign_core`, `l1_mat_from_p2`) | `Verify(Sign(M))` for 1000 messages; any flipped bit rejected |
| **M9** | API + 3 variants | `crypto_sign_keypair / _signature / _verify`, `crypto_sign / _open`, randombytes (32 bytes in KeyGen, 16 in Sign; moved here from M5, since only these wrappers draw randomness) | Fig. 3 | `src/api.h`, `src/sign.c` | each variant verifies the others' signatures |
| **M10** | KATs | NIST AES-256 CTR_DRBG + `PQCgenKAT_sign` | — | `utils/nistkat/`, `nist-submission-project/` | sha256 of the `.rsp` matches `SHA256SUMS`, ×12 |
| M11 | Speed (optional) | SWAR u32/u64 kernels, verify accumulators, 4-round AES, lazy sampling, AVX2/GFNI | §5.1.2, §5.2 | `src/ref/blas_u32.h`, `src/avx2/` | same KATs, fewer cycles |

```
M0 → M1 → M2 → M3 → M4 ──┐
M0 → M5 ─────────────────┴→ M6 → M7 → M8 → M9 → M10 → (M11)
```

M5 doesn't depend on any of the field maths, so you can do it whenever you want a change of scenery.

Suggested layout (one `.c/.h` pair per module, one test per module):

```
uov-ground-up/
  docs/       ROADMAP.md, R3_NOTES.md
  src/        params.h, gf.h, vec.[ch], mat.[ch], batch.[ch], shake.[ch], aes.[ch],
              randombytes.[ch], keygen.[ch], verify.c, sign.c, api.[ch]
  test/       test_params.c, test_gf.c, test_vec.c, ...
  scripts/    build script
```

### 2.1 How to work on a module

pqov is a **reviewer you consult afterwards**, not a template. Once you've read a solution it's very hard to think of a different one, so read it last.

**What must match pqov, and what's yours.**
- Only what the spec fixes has to be byte-identical: the encodings of keys and signatures, what goes into SHAKE256 and AES and in which order, and the order of the randombytes calls. They're all listed in [R3_NOTES.md](R3_NOTES.md) §3, so you don't need pqov for them.
- Everything else is your choice: algorithms, loop order, function boundaries, names, file structure and constant-time techniques.

**The loop, for every module:**
1. **Spec and paper, pqov closed.** Read the spec section, §1 here and the module's section of [GUIDE.md](GUIDE.md). Work a tiny example by hand.
2. **Design.** In 3–5 lines, write down your function signatures, your internal layout, and how you'll test.
3. **Slow, obvious version first.** It's yours by construction, since pqov contains no slow versions.
4. **Test it** (§4.5): comparison with a model, identities, and a planted bug that must be caught.
5. **Now compare** with the files in the "compare with afterwards" column. What did pqov do differently, and why: speed, constant time, or just taste? Adopt an idea only after re-deriving it, then rewrite it from your own understanding.
6. **Design log.** A few lines per module in `docs/DESIGN.md`: my approach / pqov's / why. It records where ideas came from, and it's material for the MC030 report.

**When you're stuck:** give it 30–60 minutes, then ask for a hint at a specific level. Each level gives away more:

| level | you get |
|---|---|
| 1 | the spec section or piece of maths you're missing |
| 2 | the idea, in words |
| 3 | pseudocode |
| 4 | the exact pqov file and line |

Level 1 or 2 is usually enough, and the code stays yours.

**Where your version can legitimately differ** (examples):

| module | pqov does | valid alternatives |
|---|---|---|
| M1 multiply | shift-and-add, selecting with `bit * value` | masks; full product first, then reduce; for GF(16), a lookup inside a register (never a memory table) |
| M1 inverse, GF(256) | constant-time extended GCD | Fermat a²⁵⁴ (7 squarings + 6 multiplications); GF(256) built as GF(16)² |
| M3 elimination | conditionally add the rows below, then a separate back-substitution | constant-time row swap with masks; Gauss–Jordan (clear above and below in one pass) |
| M4 batched ops | reuse matrix × vector on row blocks | direct loops using the slot-index formulas; a different loop order |
| M5 Keccak | compact public-domain code (TweetFIPS202 style) | straight from the FIPS 202 pseudocode (θ ρ π χ ι) |
| M5 AES | fixsliced AES | straight from FIPS-197, with the S-box computed from your own `gf256_inv` |
| structure | `#if` macros for every variant | a parameter struct, one file per module, your own names |

---

## 3. Where to start

**Not with matrix multiplication.** A matrix product over GF(256) is just loops of field multiplications and XORs, so you can't write one until you have the field multiply.

**Step 0: M0 `params.h` (about an hour).** Every buffer size later on comes from it, and the spec gives you a free, independent oracle (Table 4).
Example: `|epk|` for uov-Ip = `m · n(n+1)/2` bytes = `45 · 119·120/2` = **321 300**. For GF(16), divide element counts by 2.

**Step 1: M1, the field multiply. This is the real start.**
- GF(256) = F₂[x]/(x⁸+x⁴+x³+x+1), the AES field. A byte is a polynomial: add = XOR; multiply = carry-less multiply, then reduce using `x⁸ = x⁴+x³+x+1` (0x1B).
- GF(16) = F₂[x]/(x⁴+x+1): `x⁴ = x+1`.
- Inverse via Fermat: `a⁻¹ = a^(q−2)`, i.e. a¹⁴ in GF(16) and a²⁵⁴ in GF(256). It's a fixed chain of squarings and multiplications with no branches, and it gives `inv(0) = 0` for free.
- Test values: FIPS-197 §4.2 gives `{57}·{83} = {c1}` and `{57}·{13} = {fe}`; the textbook AES S-box example has `{53}⁻¹ = {ca}`. In GF(16): `8·2 = 3` (x³·x = x⁴ = x+1) and `inv(2) = 9`.
- Test exhaustively: all 65 536 pairs against a deliberately slow "textbook" model (schoolbook polynomial product, then reduce bit by bit), plus the field axioms.
- Compare with afterwards: `../../pqov/src/gf16.h` lines 34 (`gf16_mul`), 80 (`gf256_mul`), 55 (`gf16_inv`).

---

## 4. Ground rules

### 4.1 Language: C (C11)
- The NIST API, the KAT harness and pqov are all C, so you can compare against pqov function by function and byte by byte.
- The spec *is* a byte layout. C gives you exact control over it.
- C has no runtime adding timing you can't see: no garbage collector, no exceptions, no bounds-check branches, no bignums.
- The same code runs on x86, ARM and Cortex-M4.
- Rust would be defensible (memory safety), but you'd lose the 1:1 comparison with pqov. Use Python for oracles and scratch maths only. Leave assembly/intrinsics for M11.
- C's traps, and how to avoid them: use fixed-width **unsigned** types (`uint8_t`, `uint32_t`, `uint64_t`); never cast `uint8_t*` to `uint32_t*` (strict aliasing plus misalignment; use `memcpy`); don't shift by ≥ the type width; don't use signed overflow.

### 4.2 Constant time: the one rule that really matters
Secrets are `seed_sk`, `O`, `S`, the vinegar `v`, `x` and every intermediate of signing.
- **CT-1** No `if`, `?:`, `&&`, `||`, `break` or early `return` whose condition depends on a secret.
- **CT-2** No array index or pointer offset computed from a secret. That rules out log/exp tables for field multiplication, because cache timing leaks the index.
- **CT-3** No `/` or `%` on secrets (variable-time on many CPUs).
- **CT-4** Select with masks: `mask = 0 − bit` (all ones or all zeros), then `r ^= a & mask`.
- **CT-5** Branches on **public** data are fine. Mark each one `/* PUBLIC: reason */` so a `grep if` audit stays readable. Examples: retrying when L is singular (spec §5.1.1 says leaking that is harmless), Verify skipping zero entries (signatures are public), loop bounds n and m.
- **CT-6** ExpandP's inputs and outputs are public (spec §3.2.2), so a table-based AES is acceptable *there*, and only there.

Compilers sometimes turn branch-free C back into branches. Inspect the hot functions with `-S` occasionally. pqov checks this mechanically by marking secrets "undefined" for Valgrind (`../../pqov/src/ov.c:103`, the TIMECOP technique), but that needs Linux or WSL.

### 4.3 "Keep it in registers": what that tip really means
You can't place variables in registers from C (`register` is ignored), and you shouldn't try. The real lessons behind the tip:
1. **Pack several field elements into one machine word (SWAR).** A `uint64_t` holds 8 GF(256) or 16 GF(16) elements, and one XOR adds all of them. That's how pqov's portable code works (`src/ref/blas_u32.h`), and SIMD (AVX2 = 32 bytes per register) is the same idea, wider.
2. **Memory layout beats micro-tuning.** UOV's batched layout makes every heavy loop the same contiguous kernel, `acc[0..m) += scalar · vec[0..m)`. Make that one function (M2's `madd`) fast and everything is fast.
3. **Wipe secrets** (`seed_sk`, `O`, vinegar, an expanded `esk`) when you're done, using a zeroize the compiler can't optimize away (`SecureZeroMemory` on Windows, or `memset` through a `volatile` function pointer).
4. **Never put keys on the stack.** uov-III's epk is 1.35 MB and uov-V's is 3.23 MB. Use `malloc` or caller-provided buffers.
   - Stack size depends on the toolchain: 1 MB for MSVC/MinGW, 8 MB on Linux, a few KB on a microcontroller.
   - **Careful on this machine:** zig-built executables get ~16 MB (measured: 15 MB of locals ran fine). A key on the stack *works here* and crashes on every other toolchain, so the bug hides.

### 4.4 Toolchain (this machine)
- There's no native compiler: `scripts/build.ps1` uses clang or gcc if present, otherwise `python -m ziglang cc` (zig 0.13).
- Run it with `powershell -ExecutionPolicy Bypass -File scripts/build.ps1`. Options: `-Test params`, `-Instance Ip-*`, `-Release`, `-Werror`.
  - It compiles every `test/test_*.c` with every `src/*.c`, once per instance (12), and prints a summary.
  - A test containing `// build: once` in its first lines runs only once.
  - The 12 `-D` macro names (pqov's) sit at the top of the script. Rename them there if your `params.h` uses others.
- Test harness: `test/check.h` (`CHECK`, `CHECK_EQ`, `CHECK_MEM_EQ`, `check_summary`). A test that runs zero checks reports **EMPTY**, never PASS.
- Flags: `-std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wshadow`. Debug builds add `-fsanitize=undefined -fsanitize-trap=undefined`, so undefined behaviour stops the program with `CRASH 0xC000001D` (illegal instruction). Treat it as a gift.
- `-Wconversion` is noisy on `uint8_t` arithmetic, but it's the warning that catches `259` being stuffed into a `uint8_t`.
- Oracles you have: Python `hashlib` (SHAKE256), the `openssl` CLI (AES-128-CTR), and uov-py.

### 4.5 Testing ladder (climb it for every module)
1. A **slow, obviously-correct model** (in C or Python). Keep it forever.
2. **Exhaustive or randomized** comparison against the model, including odd lengths and edge values (0, 1).
3. **Algebraic invariants**: field axioms; `A·solve(A,b) = b`; `P(O·x, x) = 0`.
4. **Round trips**: `Verify(Sign(M))`, interop between the three variants.
5. **Cross-check** intermediate values with uov-py for a fixed seed.
6. **KATs**: `SHA256SUMS`.
7. **Mutation**: break one line on purpose and watch a test go red.

---

## 5. Where the time goes (bottlenecks)

Counts are in field multiplications, naive implementation, computed from the parameters:

| | KeyGen (P3 + S) | Sign, per attempt | pkc+skc "build L": R2 → R3 | Verify (naive) | ExpandP output |
|---|---|---|---|---|---|
| uov-Is | 5.1·10⁷ | 7.8·10⁵ | 3.9·10⁷ → 1.4·10⁶ | 8.2·10⁵ | 346 KB |
| uov-Ip | 1.5·10⁷ | 3.1·10⁵ | 1.1·10⁷ → 5.5·10⁵ | 3.2·10⁵ | 275 KB |
| uov-III | 9.9·10⁷ | 1.3·10⁶ | 7.7·10⁷ → 2.3·10⁶ | 1.3·10⁶ | 1.16 MB |
| uov-V | 3.2·10⁸ | 3.1·10⁶ | 2.5·10⁸ → 5.6·10⁶ | 3.2·10⁶ | 2.79 MB |

What this tells you:
- **KeyGen** is the heavy part: it's O(v²m²), dominated by `P1·O` and `Oᵀ(P1·O + P2)`. With naive byte-at-a-time maths, uov-V keygen takes **seconds**. That's normal; it runs once per key. It's the main place where M11 (SWAR/SIMD `madd`) pays off.
- **Sign** is cheap: L, y and an m×m Gaussian elimination. The elimination is O(m³) and must be constant time. Its optional "early stop" trick (spec §5.1.1) is off by default; keep it off.
- **pkc / pkc+skc Verify** spends its time in **AES** expanding P1 and P2 (up to 174 084 AES blocks for uov-V). That's why the spec offers 4-round AES (§5.2: it improves pkc verification time by 41–49 %) and "lazy sampling". Both are optional and stay out of the KATs.
- **Classic Verify**: the accumulator trick (§5.1.2) groups monomials `sᵢsⱼ` by value, so the multiplications happen 15 (GF16) or 2×15 (GF256) times instead of n²/2 times. It's leaky but allowed, because the signature is public.
- **pkc+skc Sign**: Round 3's reordering (see R3_NOTES §1.2) cuts the L-building work 21–44×. Re-expanding the key (mostly AES) then becomes the main cost.

---

## 6. Status

| # | Module | Status |
|---|---|---|
| M0 | Parameters & sizes | **done** 2026-10-24: `src/params.h` (uov-Is only; other sets stop with `#error`) + `test/test_params.c`: 14/14 checks pass for Is-classic, Is-pkc and Is-pkc-skc; a mutated n = 162 fails 4 checks |
| M1 | Field elements | **done** 2026-10-24: `src/gf16-ops.h` (add, mul, squ, inv = a¹⁴, is_nonzero; GF(16) only) + `test/test_gf16.c`: 140 325 checks pass (all byte inputs, field laws on all triples); branch-free, no tables, no multiply instructions; mutations in mul / squ / is_nonzero fail 30 844 / 374 / 112 checks |
| M2 | Vectors | **done** 2026-10-25: `src/gf16-vec-ops.h` (packed, spec §3.3 low nibble first: get, set, add, scale, scadd, is_nonzero) + `test/test_gf16v.c`: 27 908 checks pass (known answers, every set position × every byte, random vectors of 0–80 bytes × all 16 scalars, aliasing); 5 reintroduced bugs each caught; only loop-control branches. 4 warnings left (casts on lines 10/15/32, final newline) |
| M3 | Matrices + Gaussian elimination | **done** 2026-10-25: `src/gf16-mat-ops.h`, with matrices stored column by column: `gf16m_mulv`, `gf16m_transpose`, `gf16m_solve`. `solve` takes the matrix as rows, uses a textbook elimination (divide by the pivot) with the constant-time pivot fix of Algorithm 1 done through `scadd`, and returns 1 = solvable / 0 = singular. `test/test_gf16m.c`: 3 831 checks pass (known answers incl. a zero pivot and a singular case; 1 600 random systems where the flag must match an independent singularity check; transpose on every shape); 5 + 5 reintroduced bugs caught; no branches or tables on values |
| M4 | Batched (Macaulay) ops | **done**: `src/gf16-batch-ops.h` with `gf16b_tri_idx`, `gf16b_quad_eval`, `gf16b_trimat_madd`, `gf16b_trimatT_madd`, `gf16b_upper_OTM`, `gf16b_vT_mat`. `test/test_gf16b.c`: 500 checks pass, including the trapdoor P(O·x, x) = 0 and the signing identity P(vin + O·x, x) = y + L·x at v = 96, m = 64 |
| M5 | SHAKE256, AES-128-CTR | **done** 2026-11-04. SHAKE256 done 2026-11-02: `src/shake256.[ch]` (`keccak_f1600` straight from FIPS 202 θ ρ π χ ι; incremental `init` / `absorb` / `finalize` / `squeeze`; state copy = plain struct assignment). `test/test_shake256.c`: 48 checks pass (zero-state permutation ×1 and ×2, hashlib answers at lengths around the 136-byte block, every absorb split of 273 bytes, squeeze in pieces, 3 072-byte output, two contexts at once); 14 reintroduced bugs each caught. AES-128 done 2026-11-04: `src/aes.[ch]` (`aes128_key_expansion`, `aes_encrypt_block` with `nr` so AES-256 only needs a second key expansion, `aes128_ctr` = ExpandP's stream; S-box as a table, fine since ExpandP's inputs are public). `test/test_aes.c`: 52 checks pass (FIPS-197 A.1 round keys, B, C.1, SP 800-38A ECB, in place, CTR prefixes + no write past `len`, 345 600-byte ExpandP stream against openssl); 11 reintroduced bugs each caught. randombytes moved to M9 (KeyGen and Sign take `seed_sk` and `salt` as inputs; only the API wrappers call randombytes); AES-256 waits for M10 |
| M6 | Key generation | **done** 2026-11-11: `src/keygen.[ch]` has `expand_sk`, `expand_P`, `calc_S_P3`, `compact_keygen`, `expand_esk`, `expand_epk` (keys are byte buffers; each piece is written at its offset). `test/test_keygen.c`: 63 checks pass for two seeds (hashlib / openssl bytes for seed_pk, O, P1, P2; P3 and S recomputed entry by entry by a naive model on 4 polynomials; trapdoor P(O·x, x) = 0 and the signing identity on all 64; every key = its pieces, nothing written past the end, inputs untouched, same seed = same key); 11 reintroduced bugs each caught. Timing (`-O2`): compact_keygen 11 ms, classic (all three) 23 ms, expand_epk 2.1 ms |
| M7 | Verify | **done** 2026-11-16: `src/verify.[ch]` has `hash_msg` (SHAKE256(M ‖ salt), 32 B), `eval_public_map` (P1 part with `quad_eval`, P2 part with `bilinear_madd`, P3 part added) and `verify` (1 = valid, 0 = invalid since 2026-11-21; it was 0 / −1). New in `gf16-batch-ops.h`: `gf16b_quad_madd` (y += xᵀPx; `quad_eval` = memset + madd) and `gf16b_bilinear_madd`. `test/test_verify.c`: 95 checks (hashlib bytes incl. the 136-byte rate edge; P(s) vs a naive model; real signatures from a model signer using O and S are accepted for 8 message lengths; every message bit, one bit of every signature byte, one slot of P1/P2/P3, another key, s = 0 and near misses off on a single polynomial all rejected). `test_gf16b.c` gained `quad_madd` / `bilinear_madd` blocks (583 checks). 16 reintroduced bugs each caught. Timing (`-O2`): `eval_public_map` 0.096 ms |
| M8 | Sign | **classic path done** 2026-11-21: `src/sign.[ch]` has `expand_v` (SHAKE256(M ‖ salt ‖ seed_sk ‖ ctr), 48 B), `solve_o` (x = t + vᵀP1v with `quad_madd`, L = vᵀS with `vT_mat`, transpose, `gf16m_solve`; returns 1 if L is invertible) and `sign` (first ctr of 0..255 that works, s = (v + O·x) ‖ x ‖ salt; returns 1 = signed, 0 = failed, `uint8_t`). `test/test_sign.c`: 95 checks (hashlib bytes for expand_v incl. the 136-byte block edge; solve_o flag and x vs a naive Gauss-Jordan model; sign byte-for-byte equal to a model of the spec's signer, incl. two salts that need ctr = 1 and ctr = 2; 40 messages up to 3 299 B accepted by verify; deterministic; failure path with S = 0 returns 0 and writes nothing); 16 of 17 reintroduced bugs caught (the survivor, 255 instead of 256 attempts, is unobservable). Timing (`-O2`): sign 0.104 ms. **pkc+skc path done** 2026-11-22: `gf16b_sym_mulv` (w = (P1 + P1ᵀ)·v, triangle loop with both updates), `calc_L_csk` (L = vᵀP2 + wᵀO, equal to the classic vᵀS in all 2 048 bytes) and `sign_csk` (from the 32-byte seed_sk: expand_sk + expand_P once, then the same loop). Byte-for-byte equal to the classic `sign` on the checkpoint, both retry salts and 40 random messages (scratch check). **Measured** (`-O2`): sign_csk 2.24 ms vs 8.16 ms for the Round 2 way (expand_esk + sign), 3.6× faster. Full suite: 12 of 12 runs pass. **Refactor** 2026-11-23: shared helpers `solve_L` (x = t + vᵀP1v, transpose, solve, wipe; L comes in by columns) and `build_sig` (s = (v + O·x) ‖ x ‖ salt); `solve_o` folded into `sign`, so `sign` and `sign_csk` differ only in the line that builds L. `test_sign.c` now 128 checks (solve_L, build_sig, calc_L_csk == vT_mat(v, S), sign_csk == sign incl. retry salts) and `test_gf16b.c` 648 (sym_mulv block); 14 of 14 reintroduced bugs in the new code caught. **M8 done.** |
| M9 | API + 3 variants + randombytes | **done** 2026-12-08: `src/randombytes.[ch]` (Windows `BCryptGenRandom`, NIST's prototype, 0 = ok / −1 = failed, refuses > 4 GB; build.ps1 links `-lbcrypt`), `src/api.h` (`CRYPTO_*` sizes per variant, `CRYPTO_ALGNAME` = `OV(16,160,64)-classic` / `-pkc` / `-pkc-skc`, the 5 prototypes) and `src/api.c`: `crypto_sign_keypair` (32 random bytes → compact_keygen, + expand_epk / expand_esk per variant), `crypto_sign_signature` (16-byte random salt → `sign` or `sign_csk`), `crypto_sign_verify` (classic: `verify(pk)`; pkc / pkc+skc: `expand_epk` into a heap buffer first), `crypto_sign` (`sm = m ‖ sig`, signature written at `sm + mlen` first, then `memmove`) and `crypto_sign_open` (split, verify, copy the message out only if valid). Internal 1/0 results translated to NIST's 0/−1 in api.c only. `test/test_api.c`, the first test built **per variant**: 72 / 71 / 71 checks (sizes and name; keys equal to what the stored seed regenerates; detached and attached round trips for mlen 0, 33, 1000, 3 300 and in place; every tampering rejected; a rejected message is not handed out); 16 of 16 reintroduced bugs caught. Full suite: 15 of 15 runs pass |
| M10 | KATs | — |
| M11 | Speed (optional) | — |

---

## 7. Module guides

The per-module implementation guide (spec procedures re-expressed, pseudocode, pitfalls, tests, effort estimates and the two-day plans) lives in **[GUIDE.md](GUIDE.md)**. The M4 guide that used to be here is now its M4 section.
