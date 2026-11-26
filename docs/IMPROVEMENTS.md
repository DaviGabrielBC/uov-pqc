# Improvements backlog

Ideas, helpers and upgrades that would make the implementation faster, safer or cleaner, but that aren't needed **yet**. Nothing here is required to finish a module unless an item says "needed by Mx".

**How to use it:**
- When you implement an item, move it to the "Done" section at the bottom, with the date.
- New ideas get added here as they come up.

**Legend:**
- **Kind:** speed · safety · quality · tooling
- **Effort:** S (minutes) · M (an hour or two) · L (a day or more)
- **When:** now · at a given module (Mx) · M11 (the optional speed module)

---

## 1. Quick fixes in existing files

| # | Idea | Why | Kind | Effort | When |
|---|---|---|---|---|---|
| 1.2 | `params.h`: delete `_HASH_LEN` | Nothing uses it (not even pqov) | quality | S | now |
| 1.3 | `params.h`: add `_Static_assert`s for "n, m, v even" and "v > m" | The test checks them, but a compile-time assert documents the assumption right where it's made | safety | S | now |
| 1.4 | Comment above `gf16v_is_nonzero`: "assumes any padding nibble is zero" | With an odd number of elements, the unused high nibble is also checked. UOV never has odd lengths, but the assumption should be written down | quality | S | now |
| 1.5 | Rename `gf16_bit_mul` to something like `mask4_from_bit0` | It doesn't multiply; it turns bit 0 into a `0x0`/`0xF` mask | quality | S | now |
| 1.6 | Comment on `gf16m_mulv`: "res must not be the same array as x or M" | `res` is zeroed first, so if it shared memory with `x`, the input would be wiped before it's read | safety | S | now |
| 1.7 | In `gf16m_mulv`, write `M + (2*i+1)*(nrows/2)` instead of `M + (2*i+1)*nrows/2` | Same value (nrows is even), but it reads as "column 2i+1, each column nrows/2 bytes" | quality | S | now |
| 1.8 | `gf16m_solve`: fix the comment before back-substitution (it says `x_n = inv(a_nn) + b_n`, but it's **×**, and it's a loop, not recursion) and delete the leftover `// gf16_is_nonzero(aii)` | Outdated comments mislead more than no comments | quality | S | now |
| 1.9 | `gf16m_solve`: drop the `& gf16_bit_mul(solvable)` and `x &= …solvable…` masking | Not needed: when `solvable` is 0 the caller discards the result anyway. Removing it saves work in every elimination step | quality | S | any time |
| 1.10 | Doc comment on `gf16m_solve`: "A given as rows and destroyed; b replaced by x; returns 1 if solvable, 0 if singular" | The function's contract is non-obvious (rows, not columns; in-place) | quality | S | now |
| 1.11 | Comment above `gf16_is_nonzero`: "field elements only: it looks at the low 4 bits" | `gf16_is_nonzero(i ^ k)` says "equal" for 0 and 16, so it can't compare loop counters. Use `(i == k)` for those | safety | S | now |
| 1.12 | `gf16b_upper_OTM`: zero P3 with `memset`, as `quad_eval` does, instead of `gf16v_scale(.., 0x0, ..)` | `scale` reads P3 before it's written, and a fresh buffer holds uninitialized memory. Same speed at `-O2` (0.001 ms), 2.7 ms against 0.001 ms at `-O0` | quality | S | now |
| 1.14 | `shake256.[ch]`: delete the unused `idx` / `offset` in `shake256_finalize`; add the final newline to both files; `size_t i` in `shake256_absorb` (to match `len`); tag the two `if (c->pos == 136)` with `// PUBLIC` | Clears the last 4 warnings of the SHAKE256 build; the tags follow rule 4.6 | quality | S | now |
| 1.15 | `aes.[ch]`: final newline in both files; tag the `SBOX[...]` lookups, `if (i % 4 == 0)` and the CTR `if (len - i > 16)` with `// PUBLIC`; drop the `(uint8_t)` casts in `rk + (uint8_t)(round << 4)`; the comment on `mix_columns`' `k` loop says "column", it's the output row | Clears the last 2 warnings; the casts would silently cut offsets above 255 | quality | S | now |
| 1.16 | `compact_keygen`: pass `cpk + LEN_PKSEED` to `calc_S_P3` instead of a separate `P3` buffer; check every `malloc` in keygen.c for `NULL` (return an `int`) | One `malloc` and one 66 560-byte `memcpy` less. The time saved is tiny next to `P1·O`; the `NULL` checks are the part that matters | quality | S | any time |
| 1.17 | `eval_public_map`: add the P3 block with `gf16b_quad_madd(y, P3, s_o, _O, _PUB_M)` instead of `quad_eval` into `temp` + `gf16v_add` | One 32-byte buffer and one add less, and it reads as "y = P1 part, += P2 part, += P3 part". Speed is the same (nanoseconds against 0.095 ms) | quality | S | any time |
| 1.18 | `verify.h`: add the final newline | The rest of 1.18 is done (see Done) | quality | S | now |

## 2. Helpers worth adding

| # | Helper | What it does | Why | Effort | When |
|---|---|---|---|---|---|
| 2.1 | `gf16v_add_masked(res, v, mask, nbytes)` | `res ^= v & mask`, with mask `0x00` or `0xFF` | A constant-time "add only if" for whole vectors. **No longer needed for M3:** your `solve` does the pivot fix with `scadd` and a scalar of 0 or 15 instead. Optional | S | optional |
| 2.2 | `byte_mask(bit)` | 0/1 → `0x00`/`0xFF` | `gf16_bit_mul` only gives `0x0F`; whole-byte operations (2.1, the trick in 3.1) need a full-byte mask | S | M3 |
| 2.4 | `gf16_mul_byte(byte, x)` | both elements of a byte × x | `scale` becomes `v[i] = mul_byte(v[i], x)` and `scadd` becomes `res[i] ^= mul_byte(v[i], x)`. One place to test, and **one place to drop in the fast trick (3.1)** | S | any time |
| 2.5 | Three-argument `gf16v_add(S, a, b, nbytes)` | `S = a + b` (S may be the same array as a or b) | Saves a copy whenever a result is "the sum of two other vectors", e.g. `rhs = t + y`, `s = v + O·x` in Sign | S | any time |
| 2.6 | `gf16v_print(v, nbytes)` (test/debug only) | prints a vector as elements, `[1 2 3 4]` | Never read raw hex nibbles again (`0x21` = elements 1, 2) | S | any time |

## 3. Speed

| # | Idea | Why / evidence | Effort | When |
|---|---|---|---|---|
| 3.1 | **Packed "× x" trick** for `scale`/`scadd`: multiply both nibbles of a byte by x in one go (recipe below) | **Measured**, 32-byte `scadd`, `-O2`, identical results: 3.9 → 1.6 ns on this CPU (**2.5× faster**), 13.9 → 2.2 ns on generic x86-64 (**6.3×**). `scadd` is the hottest function in UOV. Re-measured 2026-10-30 inside `gf16b_upper_OTM`, after the new `gf16_mul`: whole function only 1.05× faster on this CPU and 1.2× on generic x86-64 at `-O2` (3.3× at `-O0`), so the gain there is much smaller than the 32-byte `scadd` figures. Re-measure before relying on them | M | M11, or as soon as 2.4 exists |
| 3.2 | Same trick on a `uint32_t` (8 elements) or `uint64_t` (16) | The masks just repeat: `0xEEEEEEEE`, `0x11111111`. The compiler already auto-vectorizes the byte loop here, so this mostly helps on compilers/CPUs that don't. pqov does this (`gf16v_mul_u32`) | M | M11 |
| 3.3 | Fused matrix × vector: keep the result in registers across several columns | M3's `mat_vec` writes `res` back after every column; processing 4–8 columns per pass cuts memory traffic | M | M11 |
| 3.4 | Verify "accumulator" trick (spec §5.1.2) | Group the monomials `sᵢsⱼ` by value: n²/2 multiplications become 15. Leaks the signature's values through memory access patterns, which is OK because signatures are public | M | M11 (after M7) |
| 3.5 | Lazy sampling in pkc Verify (spec §5.1.2) | Skip AES blocks whose coefficients would be multiplied by a zero entry of s. For GF(16), about 1/16 of entries are zero. Outputs unchanged | M | M11 (after M7) |
| 3.6 | AVX2 / GFNI | `vpshufb` does 32 table lookups per instruction, constant time because they happen in a register. Your CPU also has GFNI (`GF2P8AFFINEQB` multiplies all GF(16) elements of a register by a constant) | L | M11 |
| 3.8 | `gf16b_quad_eval`: walk a pointer forward `m/2` bytes per slot instead of calling `tri_idx`, and read `x_j` once per row (outside the inner loop) | The loops visit slots in memory order, so the index arithmetic and repeated `get`s are unnecessary. Small gain; Sign calls it once per attempt, Verify twice | S | any time |
| 3.7 | Release builds for timing: `-Release` (`-O2`); `-mcpu=baseline` for executables you share | Debug builds are 5–20× slower. zig targets this CPU (AVX-512) by default, so an executable may crash with `0xC000001D` on older CPUs | S | when benchmarking |
| 3.9 | `gf16b_upper_OTM`: two k loops (`k = i..m-1` for M[i][k], `k = i+1..m-1` for M[k][i]) instead of one loop with the size masked | No `if`, no mask, no zero-length `scadd`s; passes all 373 checks. **Measured**, v = 96, m = 64, `-O2`: 2.2 ms against 2.8 ms on this CPU, 4.1 against 4.8 on generic x86-64, about equal to the `if` version. KeyGen only, so this is about readability more than speed | S | any time |
| 3.10 | Classic KeyGen in **one pass** (expand_sk, expand_P, calc_S_P3 once, then fill epk and esk), instead of `compact_keygen` + `expand_esk` + `expand_epk` | The three-call version runs AES and `P1·O` twice. **Measured** (`-O2`, this CPU): 23.0 ms against about 11 ms. pqov's `generate_keypair` does the one-pass version | S | M9 |
| 3.11 | Table-free bitsliced or AES-NI AES for ExpandP | The byte-wise table AES takes 2.7 ms for the 345 600-byte stream (about 128 MB/s). It runs in every pkc Verify (expand_epk), so it matters more than KeyGen's maths | M | M11 |
| 3.12 | `gf16b_bilinear_madd`: put the row loop (`k < v`) outside and the column loop (`j < m`) inside, and read `x_k` once per row | The inner loop then walks P2 slot after slot in memory order, instead of jumping 64 slots (2 KB) per step. **Measured** (`-O2`): 0.045 → 0.034 ms. Runs once per Verify | S | any time |
| 3.13 | Verify-only: skip the `scadd` when its coefficient is 0 (`x_j·x_k` in the P1/P3 parts, `x_k·z_j` in the P2 part) | About 1/16 of the values of `s` are 0, so roughly 6–12 % of the `scadd`s do nothing. Allowed **only** in code that sees public data: Sign calls `gf16b_quad_eval` with the secret vinegar, so the shared functions must stay branch-free; this needs a separate Verify copy | S | M11 (after M7) |
| 3.14 | Sign: absorb `M ‖ salt` once, copy the state (`shake256_ctx c = h;`) to finalize `t`, absorb `seed_sk` into the other copy, then per attempt copy it again and absorb only `ctr` (this is what pqov's `ov_sign` does) | `expand_v` as written re-absorbs the whole message on every attempt, and `hash_msg` absorbs it once more. It matters only for long messages: ~1.07 attempts on average for GF(16), so about 2× the hashing of M | S | M11 |
| 3.15 | `gf16b_sym_mulv`: start the inner loop at `j = i + 1` instead of `j = i` | The diagonal slot is added twice into `w_i` and cancels (a + a = 0), so those 192 `scadd`s are wasted. **Measured** (`-O2`, v = 96, m = 64): 0.045 → 0.037 ms. The triangle-with-both-updates loop itself is already the fastest layout measured (row by row: 0.052 ms) | S | any time |

**Recipe for 3.1**, for one byte `t` holding `[high | low]`:

```
xt(t) = ((t << 1) & 0xEE)  ^  y  ^  (y << 1)        where  y = (t >> 3) & 0x11
        └ shift, cut the 2 stray bits ┘  └ re-add x+1 (0011) where a nibble overflowed ┘

b · t :  r = 0;  for round i = 0..3:  r ^= t & byte_mask(bit i of b);  t = xt(t)
```

Check: `xt(0x8B) = 0x35`.

## 4. Safety and constant time

| # | Idea | Why | Effort | When |
|---|---|---|---|---|
| 4.1 | Make the wipes ones the compiler can't remove (`SecureZeroMemory`, or `memset` through a `volatile` function pointer): one helper, e.g. `wipe(p, n)`, used everywhere sign.c and keygen.c clear secrets | sign.c now clears `v`, `x`, `Lcol`, `Lrow`, `w` and `O` with plain `memset` (2026-11-23), but a `memset` right before `return` is often deleted by the optimizer because nothing reads the buffer afterwards. Still missing in keygen.c (`O`, `S`, the hash state that absorbed `seed_sk`) | S | M9 or M11 |
| 4.2 | Keys always on the heap (`malloc`) | zig executables have a ~16 MB stack, so a 3 MB key on the stack *works here*, but crashes with MSVC/MinGW (1 MB). The bug would hide | S | M6 |
| 4.3 | A script that checks the compiled hot functions contain **no conditional jumps** except loop control | Today we check the assembly by hand; automate it so it runs every build | M | after M3 |
| 4.4 | Constant-time tooling: Valgrind "secret = undefined" (TIMECOP) or dudect-style timing | Catches data-dependent branches and memory accesses mechanically. Valgrind needs Linux/WSL | M–L | M11 |
| 4.5 | `-Werror` once the build is warning-free | A new warning then stops the build instead of scrolling past | S | after 1.1 |
| 4.6 | Grep audit of `src/`: no `if`, `?:` or table index on secrets; tag every legitimate `if` with `/* PUBLIC: reason */` | Constant-time rules CT-1…CT-6 (ROADMAP §4.2) | S | every module |
| 4.7 | Never use a mask as a size or loop length on secret data (`mask*m/2` passed as `nbytes`) | The `i < nbytes` loop test is itself a branch, so the time depends on the mask. Fine in `gf16b_upper_OTM`, where the mask comes from public counters; a leak if it ever came from a secret. For secrets, mask the **scalar** and keep the length fixed (costs about 2× there: 4.8 ms against 2.2 ms) | S | keep in mind |

## 5. Code quality and originality

| # | Idea | Why | Effort | When |
|---|---|---|---|---|
| 5.1 | Rename reserved identifiers (`_PUB_N`, `_O`, `_V`, `_GFSIZE`, …) to your own prefix, e.g. `UOV_N` | Names starting with `_` + a capital letter are reserved for the compiler and C library. Also update the macro table in `scripts/build.ps1` if you rename the selection macros | M | the earlier the cheaper |
| 5.2 | Rewrite `params.h` comments and names in your own words | It's the file closest to pqov's text; the numbers are spec-fixed, but the wording doesn't have to be | S | before handing in |
| 5.3 | One consistent naming scheme for sizes, e.g. everything that counts bytes ends in `_BYTES` | Today: `_EPK_BYTE`, `_PK_P1_BYTE`, `_O_MATRIX_BYTE`, `_PK_SIZE` | S | with 5.1 |
| 5.4 | A short design log (`docs/DESIGN.md`): "my approach / pqov's / why" per module | Honest attribution, and material for the MC030 report (ROADMAP §2.1 step 6) | S per module | every module |
| 5.6 | A separate status for "out of memory" in `sign_csk` (and later the keypair / verify wrappers), distinct from "all 256 attempts singular" | Both return 0 today. A distinct value can't share the 1 = signed / 0 = failed convention (any nonzero value reads as success, so `0xFF` would be taken for "signed"); it needs its own convention, e.g. negative error codes with 0 = success, as NIST uses. Only useful for debugging: the NIST API only reports 0 / −1 | S | optional |

## 6. Tests and tooling

| # | Idea | Why | Effort | When |
|---|---|---|---|---|
| 6.1 | Fix warnings hidden by zig's cache in `build.ps1` | zig prints a file's warnings only on its first compile, so "PASS (warnings)" can silently become "PASS". `-fsyntax-only` prints them but also fails with a bogus "FileNotFound" in zig 0.13, so a different approach is needed | M | soon |
| 6.2 | Shared test helpers: `test/rng.h` (a small generator) and `test/models.h` (`model_mul`, `model_get`) | Both are copy-pasted between test files today; M3 and M4 will need them too. **The generator must not be xorshift for matrix tests:** xorshift is linear over bits, so every matrix built from it has rank ≤ 32 over GF(16) (found 2026-10-25: 20 000 of 20 000 random 64×64 systems came out "singular"). Use a multiply-based generator (LCG, splitmix) | S | M3 (before the solve test) |
| 6.3 | Automated mutation testing: a script that re-runs a test with one constant or operator flipped, expecting it to fail | We've been doing this by hand for every module | M | any time |
| 6.4 | Cross-check intermediate values with uov-py for a fixed seed | Independent oracle for M4–M8 before the full KATs exist | M | M6 |
| 6.5 | KAT harness on Windows: write the `.req` / `.rsp` files with `"wb"` | `"w"` writes CRLF line endings, so the SHA-256 would never match `SHA256SUMS`. NIST's own `PQCgenKAT_sign.c` (pqov's copy in `nist-submission-project/`) opens them with `"w"`, so this needs changing if we use it | S | M10 |

## 7. Later modules: things to keep in mind

| # | Idea | Note | When |
|---|---|---|---|
| 7.2 | GF(256) arithmetic | Only needed for your own AES (S-box = `gf256_inv` + an affine map) or for the other parameter sets | M5, if writing AES yourself |
| 7.3 | Support the other three parameter sets (Ip, III, V) | `params.h` currently `#error`s on them; they need GF(256), and Ip has odd m (45) | after M10 |
| 7.5 | The four NIST functions (`crypto_sign`, `crypto_sign_signature`, `crypto_sign_open`, `crypto_sign_verify`) must return **0 on success** and −1 on failure, but `sign()` and `verify()` return 1 = success, 0 = failure (`uint8_t`): translate in each wrapper with `return sign(...) ? 0 : -1;` / `return verify(...) ? 0 : -1;` | NIST's `PQCgenKAT_sign` stops at the first message whose `crypto_sign` or `crypto_sign_open` returns anything but 0. Forgetting one translation makes every valid signature look like a failure | M9 |
| 7.6 | `randombytes` in its own file (`src/randombytes.c`) with NIST's exact prototype `int randombytes(unsigned char *x, unsigned long long xlen);` (returns 0 on success) | M10 builds the KAT generator with NIST's AES-256 CTR_DRBG `randombytes` **instead of** this file, so nothing else may define or depend on it. build.ps1 links every `src/*.c` into every test, so the KAT build must leave this one out | M9 |
| 7.8 | The classic `crypto_sign_keypair` is where 3.10 (one-pass KeyGen) pays off: `compact_keygen` + `expand_epk` + `expand_esk` runs ExpandP and the P1·O products twice | 23 → about 11 ms per key pair; the KAT generator makes 100 of them | M9 or M10 |

## 8. Considered and rejected (and why)

| Idea | Why not |
|---|---|
| Gaussian-elimination "early stop" (spec §5.1.1: only add the next 7–15 rows when fixing a pivot) | Changes outputs with probability ~2⁻⁵⁷, complicates verification; the spec itself leaves it off |
| 4-round AES for ExpandP | Faster pkc Verify, but **changes the keys**: not compatible with the KATs (pqov keeps it off) |
| Log/exp tables or a 16-entry table for multiplication and inverse | Table index = secret value, which leaks through cache timing (rule CT-2) |
| Using `*` to select (`bit * value`) | Fine on desktop CPUs, but some embedded CPUs multiply faster for small operands, a timing leak. Masks are constant time everywhere |
| Nibble order "first element in the high nibble" | Self-consistent but incompatible with the spec: every SHAKE/AES/key/signature byte would need a nibble swap, and a forgotten swap passes round-trip tests silently |
| Unpacked representation (one element per byte inside) | Simpler code, but you chose packed to match the spec and pqov. Still a valid alternative |
| pkc+skc Sign: build S once per signature, then take L with `gf16b_vT_mat(v, S)` (0.022 ms) instead of `calc_L_csk` (0.074 ms, both measured at `-O2`) | The 0.022 ms holds only once S exists, and pkc+skc doesn't store S (that's the point of the variant). Building S = (P1 + P1ᵀ)·O + P2 costs ≈ 2.9 ms per signature (`trimat_madd` 1.4 + `trimatT_madd` 1.5, M6 timings), while `calc_L_csk`'s extra ≈ 0.05 ms is paid ≈ 1.07 times per signature, so it would take ~55 attempts to break even. Classic and pkc store S in the esk, and `sign()` already uses `vT_mat(v, S)` there |
| `calc_L_csk` part A as one long `scadd` per vinegar row (`gf16v_scadd(Lcol, P2 + i*m*(m/2), v_i, m*(m/2))`, since row i of P2 is 64 neighbouring slots) | **Measured** (`-O2`): 0.072–0.079 ms against 0.075–0.082 ms for the explicit `j` loop, within the noise |
| `calc_L_csk` written with `gf16b_vT_mat(v, P2)` + one `gf16m_mulv` per column of O instead of explicit loops | **Measured** (`-O2`): about 0.082 ms against 0.074 ms, slightly *slower*. Same result; only a readability choice |

---

## Done

| # | Item | Date |
|---|---|---|
| — | `gf16v_is_nonzero` ORs whole bytes and tests once at the end (instead of element by element) | 2026-10-25 |
| — | Final newline and `(uint8_t)` cast on line 32 of `gf16-vec-ops.h` | 2026-10-25 |
| 1.1 | Casts on `gf16-vec-ops.h` lines 10 and 15 written as `(uint8_t)(0xF << s)`, so the warnings are gone | 2026-10-25 |
| 2.3 | `gf16_high(a)` added to `gf16-ops.h`, used in `scale` and `scadd` | 2026-10-25 |
| — | `gf16_mul` reduces x⁴, x⁵, x⁶ in one step: high part h becomes h·(x+1) = `h ^ (h << 1)`. 41 → 32 instructions at `-O2`; still passes all 140 325 M1 checks (your own idea). Left: a `(uint8_t)` cast on `h << 1` to silence the warning | 2026-10-27 |
| 1.13 | `gf16b_vT_mat`: removed the `for` loop around `gf16m_mulv`, so L is computed once per Sign attempt | 2026-11-01 |
| 1.16 (part) | `expand_epk`: `expand_P` writes straight into `epk`, no `P1P2` buffer or `memcpy`: 2.7 → 2.1 ms at `-O2` | 2026-11-11 |
| 5.5 | Sign helpers: `solve_L` (rhs, transpose, solve, wipe) and `build_sig` (assemble s), shared by `sign` and `sign_csk`; `solve_o` folded into `sign`. Outputs unchanged (test_sign 128 checks, 14 planted bugs caught) | 2026-11-23 |
| 7.1 | Round-3 pkc+skc signing without S: `gf16b_sym_mulv` (w = (P1 + P1ᵀ)·v), `calc_L_csk` (L = vᵀP2 + wᵀO) and `sign_csk` (from the 32-byte seed_sk). Byte-for-byte equal to the classic `sign`; **measured** 2.24 ms against 8.16 ms for `expand_esk` + `sign` (3.6×) | 2026-11-22 |
| 7.4 | Sign's right-hand side built in place: `memcpy(x, t)` + `gf16b_quad_madd(x, P1, v)` inside `solve_L`, so no separate `y` and no `gf16v_add` | 2026-11-23 |
| — | `calc_L_csk`: `w` on the stack (`uint8_t w[_V * _O_BYTE]`) instead of `malloc`, so no 3 KB leak per attempt and the wipe covers all 3 072 bytes | 2026-11-23 |
| — | `sign_csk`: `NULL` check on the `P1P2` `malloc`; on failure it wipes `O` and `seed_pk` and returns 0 | 2026-11-23 |
| — | sign.c clears its secrets before returning: `v`, `x`, `Lcol` (sign, sign_csk), `Lrow` (solve_L, after solving), `w` (calc_L_csk), `O` (sign_csk). Plain `memset` for now, see 4.1 | 2026-11-23 |
| 1.18 (part) | verify.c includes `<string.h>`; `hash_msg` and `verify` take `size_t mlen` | 2026-11-23 |
| 7.7 | build.ps1 links `-lbcrypt` (Windows' crypto API, home of `BCryptGenRandom`), after the source files; full suite still 12 of 12 | 2026-11-26 |
