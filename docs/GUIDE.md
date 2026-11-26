# UOV Round 3: implementation guide

One section per module, in build order. Each section covers:
- **Spec:** what the specification asks for. It's re-expressed in my own notation; the § and Fig. numbers point to the original in `../../UOV_Specification_R3.pdf`, so read them side by side.
- **Idea:** the maths behind it.
- **Data:** what's stored, and how.
- **Steps:** pseudocode you translate into C yourself.
- **Pitfalls**, **Tests**, and **Compare afterwards** (pqov, only once yours works; see [ROADMAP §2.1](ROADMAP.md)).

How the facts here were checked:
- Byte layouts and input orders were read from pqov's source (commit `f82ec0a`).
- The Keccak, AES and DRBG descriptions in M5/M10 were checked by implementing them literally, exactly as written here, in a scratch script. They match `hashlib`, OpenSSL and the FIPS test vectors.

---

## 0. Effort, and what fits in two days

| # | Module | Complexity | Focused hours | Where the time goes |
|---|---|---|---|---|
| M0 | Parameters & sizes | ★☆☆☆☆ | 1–2 | — |
| M1 | Field elements | ★★☆☆☆ | 2–4 | constant-time inverse, exhaustive tests |
| M2 | Vectors, pack/unpack | ★★☆☆☆ | 1–3 | GF(16) nibbles |
| M3 | Matrices + Gaussian elimination | ★★★☆☆ | 3–5 | constant-time pivoting, back-substitution |
| M4 | Batched (Macaulay) operations | ★★★★☆ | 5–8 | index bookkeeping, final tests |
| M5 | SHAKE256, AES-128-CTR, randombytes | ★★★☆☆ | 6–10 | bit and byte order in Keccak and AES |
| M6 | Keys: CompactKeyGen, ExpandSK, ExpandPK, 3 KeyGens | ★★★☆☆ | 3–5 | byte layouts |
| M7 | Verify | ★★☆☆☆ | 1.5–3 | — |
| M8 | Sign (+ the pkc+skc path) | ★★★☆☆ | 3–5 (+1–2) | hash-state reuse, constant time |
| M9 | NIST API + 3 variants | ★★☆☆☆ | 1–2 | — |
| M10 | Known-answer tests (KATs) | ★★★☆☆ | 4–8 | AES-256 DRBG, hunting down one wrong byte |
| M11 | Speed | ★★★★★ | open-ended | — |

**Totals:** M0–M9 ≈ 27–47 h; with KATs ≈ 31–55 h. This assumes you're comfortable in C, have this guide open, and write tests as you go. These are estimates; the biggest variable is debugging byte-level mismatches.

**Two days** (2 × 8–10 focused hours) isn't enough for the whole scheme from scratch. There are two realistic targets.

**Plan A, the full foundation (≈ 12–22 h).** M0–M4 for both fields, ending with M4's tests 5 and 6. At that point the *mathematics* of UOV works: the trapdoor, and signing reduced to a linear system.

**Plan B, KeyGen + Sign + Verify working (≈ 16–22 h, tight).** A "vertical slice": one thin path through every layer.
- **Scope:** uov-Ip (GF(256)) only, classic variant only.
- **Simplifications:** the unpacked representation (§1), only M4 operations #1, #2, #4, #5, and no KATs.
- **Borrowed primitives:** SHAKE256 and AES are taken temporarily from pqov: `utils/fips202.[ch]` and `utils/aes128_4r_ffs.[ch]`. Both are CC0 / Apache-2.0, so this is allowed with attribution. Wrap them behind *your* interface and replace them in M5 later.
- **Goal for the end of day 2:** `Verify(Sign(M))` succeeds and every tampered byte is rejected.

| | Day 1 | Day 2 |
|---|---|---|
| morning | M0 (1 h) · M1 GF(256) (2 h) · M2 (1 h) | M4 #2, #4 + trapdoor test (2–3 h) |
| afternoon | M3 matrix×vector + solver (3 h) | M5 wrappers + oracle checks (1–2 h) · M6 classic KeyGen (2 h) |
| evening | M4 layout + #1, #5 (2 h) | M7 Verify (1 h) · M8 Sign (2–3 h) → round trip |

After Plan B, widen out: GF(16) / uov-Is, then pkc and pkc+skc, then your own SHAKE256/AES (M5), then M9 and M10.
If you need to *show* keygen and sign working, choose B. If you'd rather have a deeper base, choose A.

---

## 1. Three decisions that make everything simpler

**1. Unpacked inside, packed at the edges.**
- Inside your code, store **one field element per byte**, for GF(16) as well.
- Pack two GF(16) elements per byte only where the spec's byte strings appear: SHAKE/AES output (unpack), and key/signature encodings (pack/unpack).
- What you gain: one code path for both fields (only `mul` and `inv` differ), no nibble offsets anywhere in M3/M4, and the GF(16) traps disappear.
- The cost is 2× memory and speed for uov-Is only. That's irrelevant until M11.
- pqov keeps GF(16) packed everywhere, so this is a genuine design difference of yours.

**2. Deterministic cores plus thin random wrappers.**
- `keygen_from_seed(seed_sk, …)` and `sign_with_salt(…, salt)` do all the work.
- `keygen()` / `sign()` only call `randombytes` and then the core.
- Tests become reproducible, and the KATs (M10) only replace `randombytes`.

**3. Keys on the heap; spec bytes only at the boundary.**
- Keep an internal struct with the unpacked arrays (`O`, `P1`, `P2`/`S`, `P3`, the seeds).
- Write `encode`/`decode` functions to and from the exact spec byte strings (M6).
- uov-V's arrays reach ~3 MB, so allocate them with `malloc`.

**Notation used throughout:**
- `q ∈ {16, 256}`, `n` variables, `m` equations, `v = n − m`.
- Indices are **0-based**.
- `T(k) = k(k+1)/2`.
- `bytes(k)` = the size of k packed elements = `k·log₂q/8`.
- A **slot** is m field elements, one per polynomial: m bytes when unpacked.
- Characteristic 2: `−a = a`, so every "−" in the spec is a "+" (XOR).

**Secret vs public:**

| secret (constant-time rules apply, ROADMAP §4.2) | public |
|---|---|
| `seed_sk`, `O`, `S`, the vinegar `v`, `L`, `y`, `t + y`, `x`, every hash state that has absorbed `seed_sk` | `seed_pk`, `P1`, `P2`, `P3`, `M`, `salt`, `t`, the final signature `s`, "is L singular?", all dimensions |

---

## M0: Parameters & sizes ★☆☆☆☆ (1–2 h)

**Spec:** §3.2.1 (the parameter tuple), §3.3 (encodings and size formulas), §3.4 Table 4 (the four sets).

| set | q | n | m | v = n − m |
|---|---|---|---|---|
| uov-Ip | 256 | 119 | 45 | 74 |
| uov-Is | 16 | 160 | 64 | 96 |
| uov-III | 256 | 193 | 72 | 121 |
| uov-V | 256 | 259 | 96 | 163 |

Always: salt = 16 bytes, seed_pk = 16 bytes, seed_sk = 32 bytes.

**Element counts:**
- O: `v·m`
- P1: `m·T(v)`
- P2: `m·v·m` (S is the same size)
- P3: `m·T(m)`
- the signature vector s: `n`
- a slot: `m`

**Byte sizes:**
- epk = `bytes(m·T(n))`. This equals P1 + P2 + P3, because `T(n) = T(v) + v·m + T(m)`.
- esk = `32 + bytes(v·m) + bytes(m·T(v)) + bytes(m·v·m)`
- cpk = `16 + bytes(m·T(m))`
- csk = `32`
- signature = `bytes(n) + 16`

Per variant:

| variant | public key | secret key |
|---|---|---|
| classic | epk | esk |
| pkc | cpk | esk |
| pkc+skc | cpk | csk |

**Expected values** (Table 4, bytes):

| set | epk | esk | cpk | csk | sig |
|---|---|---|---|---|---|
| Ip | 321 300 | 278 087 | 46 591 | 32 | 135 |
| Is | 412 160 | 348 704 | 66 576 | 32 | 96 |
| III | 1 347 912 | 1 167 440 | 189 232 | 32 | 209 |
| V | 3 232 320 | 2 801 024 | 446 992 | 32 | 275 |

**Steps:**
1. Select one set and one variant with `-D` macros. The names are in the table at the top of `scripts/build.ps1`.
2. Derive v, the element counts and the byte sizes as macros.
3. Add a compile-time guard: if `q = 16`, then n, m and v must be even (`#error` or `_Static_assert`).

**Pitfalls:**
- Parenthesize every macro.
- Products like `m·v·m` fit in 32 bits, but use `unsigned long` / `size_t` for anything that's a size.

**Tests (`test_params.c`):**
- Every Table 4 value, for all 12 instances.
- The identity `T(n) == T(v) + v·m + T(m)`.
- Mutation: change one n and watch it fail.

**Compare afterwards:** `pqov/src/params.h`.

---

## M1: Field elements ★★☆☆☆ (2–4 h)

**Spec:** §3.3. `F₂₅₆ = F₂[x]/(x⁸+x⁴+x³+x+1)` (the AES field) and `F₁₆ = F₂[x]/(x⁴+x+1)`. Bit i of an element is the coefficient of xⁱ. A GF(16) element uses only the low 4 bits.

**Idea:**
- An element is a polynomial over F₂ of degree < k (k = 8 or 4).
- **add** = XOR (coefficients add mod 2).
- **mul** = polynomial product, then the remainder modulo f(x). Because `f(x) ≡ 0`, you have `x⁸ = x⁴+x³+x+1` (0x1B) in GF(256) and `x⁴ = x+1` (0x3) in GF(16).
  - One branch-free way to compute it (the "interleaved" form):
    ```
    r = 0
    for i in 0 … k−1:
        r ^= a & mask(bit i of b)               // mask(bit) = 0 − bit : all ones or all zeros
        a  = (a << 1, truncated to k bits) ^ (low_poly & mask(top bit of a))    // a·x mod f
    ```
    `low_poly` is 0x1B or 0x3.
  - Alternatively: full schoolbook product into a `uint16_t`, then reduce from the top bit down. That's also fine, and a different design from pqov's.
- **square:** `mul(a, a)` is fine. (In characteristic 2, squaring is linear: `(Σ aᵢxⁱ)² = Σ aᵢx²ⁱ`. A cheaper variant if you want one.)
- **inverse:** the nonzero elements form a group of order q−1, so `a^(q−1) = 1` and `a⁻¹ = a^(q−2)`.
  - GF(16): `a¹⁴ = a⁸·a⁴·a²`.
  - GF(256): `a²⁵⁴ = a²·a⁴·a⁸·a¹⁶·a³²·a⁶⁴·a¹²⁸`, i.e. 7 squarings and 6 multiplications.
  - Both give `inv(0) = 0` for free, with no branches.
- **is_nonzero(a)**, branch-free: compute `(0 − (uint32_t)a) >> 31`. That's 1 if a ≠ 0 and 0 if a = 0.

**Test vectors** (✔):
- GF(256): `{57}·{83} = {c1}`, `{57}·{13} = {fe}`, `{53}⁻¹ = {ca}`.
- GF(16): `8·2 = 3`, `inv(2) = 9`.

**Pitfalls:**
- Integer promotion: `a << 1` on a `uint8_t` is an `int` holding up to 9 bits. Truncate it explicitly.
- No lookup tables indexed by secret values (CT-2), so no log/exp tables, not even "for speed".

**Tests (`test_gf.c`, `// build: once`):**
- `mul` against a slow textbook model for **all** q² pairs.
- Commutativity; associativity on all 16³ triples, and 10⁶ random triples for GF(256); distributivity.
- `a·inv(a) = 1` for all a ≠ 0; `inv(0) = 0`; `square(a) = mul(a, a)`.
- The vectors above.

**Compare afterwards:** `pqov/src/gf16.h:34, 55, 80, 117`.

---

## M2: Vectors, pack/unpack ★★☆☆☆ (1–3 h)

**Spec:** §3.3, GF(16) packing. Two elements per byte, the **first element in the low nibble**. A vector of length ℓ (ℓ even) takes ℓ/2 bytes.

**What to write**, with all lengths counted in elements:

| function | meaning |
|---|---|
| `vec_add(acc, a, len)` | `acc[i] ^= a[i]` (the same for both fields) |
| `vec_scale(a, b, len)` | `a[i] = a[i]·b` |
| `vec_madd(acc, a, b, len)` | `acc[i] ^= a[i]·b`, **the hot kernel of the whole scheme** |
| `vec_is_zero(a, len)` | constant time: OR all bytes together, then test once |
| `pack16(out, in, len)` | `out[j] = in[2j] | (in[2j+1] << 4)` |
| `unpack16(out, in, len)` | `out[2j] = in[j] & 0xF`, `out[2j+1] = in[j] >> 4` |

Choose the field via the public `q`: a macro that selects `gf16_mul` or `gf256_mul`, or one `#if` (tag it PUBLIC).

**Tests:**
- Each function against an element-by-element loop of M1 calls.
- Lengths 0, 1, 45 (odd, as in uov-Ip) and 96.
- `unpack16(pack16(x)) == x`, and pack of {1, 2, 3, 4} gives bytes {0x21, 0x43}.

**Compare afterwards:** `pqov/src/blas_comm.h`, and `src/ref/blas_u32.h` (the SWAR version, which is M11 material).

---

## M3: Matrices + Gaussian elimination ★★★☆☆ (3–5 h)

### Matrix × vector: one function, used everywhere

**Convention:** a matrix with w columns of h elements each, stored column after column.

```
mat_vec(c[h], A, h, w, b[w]):   c = Σ_{i<w} b[i] · column_i(A)      // = w calls of vec_madd
```

This one function covers:
- `O·x` (O has m columns of v elements);
- `vᵀS` (S's v rows, each m slots long, act as v "columns");
- every row-block product in M4.

Think of A·b as "a linear combination of A's columns, weighted by b".

### Solving `A·x = b`: spec §5.1.1, Algorithm 1

**Idea:**
- Gaussian elimination on the augmented matrix `[A | b]` (m rows, m+1 columns, stored row by row).
- Row operations (adding one row to another, scaling a row) don't change the solution set.
- The **constant-time** twist is in the pivot. Instead of searching for a nonzero pivot and swapping rows (both branches and indices that depend on secrets), *always* loop over every row below. Add that row into the pivot row **only while the pivot is still zero**, using a mask.

**Steps:**
```
solve(aug[m][m+1]) -> ok:
  ok = 1
  for i in 0 … m−1:
      for j in i+1 … m−1:                              // pivot fix, constant time
          z = mask( is_zero(aug[i][i]) )               // recomputed every j
          aug[i][i..m] ^= aug[j][i..m] & z
      ok &= is_nonzero(aug[i][i])
      vec_scale(aug[i][i..m], inv(aug[i][i]))          // inv(0)=0 keeps a singular case harmless
      for j in i+1 … m−1:
          vec_madd(aug[j][i..m], aug[i][i..m], aug[j][i])   // char 2: "−" is "+"
  // now unit upper-triangular: back-substitution on the last column
  for i in m−1 down to 1:
      for j in 0 … i−1:
          aug[j][m] ^= aug[j][i] · aug[i][m]
  x = aug[·][m];   return ok
```

Notes on these steps:
- Columns left of i are already zero, so each row operation only needs columns `i…m`.
- Algorithm 1 returns ⊥ immediately when a pivot stays zero. That's a branch on "L is singular", which is **public**: the spec says leaking it is harmless, because that matrix is thrown away. Running to the end and returning `ok` (as pqov does) is fully constant time. Either is fine.
- With the unpacked representation, **one** solver serves both fields.

**Tests:**
1. A random A and random x, `b = A·x`; `solve` returns x whenever `ok = 1`.
2. A forced singular matrix (row 2 = row 0 + row 1) gives `ok = 0`.
3. **Statistics** (nice maths): the probability that a random m×m matrix is singular is `1 − ∏_{i≥1}(1 − q⁻ⁱ)`. That's ≈ **0.0039** for q = 256 and ≈ **0.0664** for q = 16. Count the failures over 10 000 random matrices and compare. This is also exactly the retry rate of Sign.
4. Constant-time audit: no `if` on matrix values.

**Compare afterwards:** `pqov/src/ref/blas_matrix_ref.c:198` (`gf256mat_prod_ref`), `:238` (elimination), `:266` (back-substitution).

---

## M4: Batched (Macaulay) operations ★★★★☆ (5–8 h)

**Why "batched".** The key holds m matrices `P1_i`, `P2_i`, `P3_i`, one per polynomial. Every operation UOV needs applies the *same* algebra to all m of them, with the *same* other operand (`O`, `v` or `s`).
- So the spec stores them interleaved (§3.3): for each matrix position, the m entries of the m polynomials sit side by side in one **slot**.
- A step "for every polynomial i: `C_i[j][c] += P1_i[j][k] · O[k][c]`" is then a single `vec_madd` on slots:
  ```
  C[j][c]  +=  O[k][c] · P1[j][k]          slot += scalar · slot
  ```
- The scalars come from `O`, `v` or `s`; the slots run over the polynomials. That's why `vec_madd` is the hot kernel.

**Layout** (0-based; with the unpacked representation, element index = slot index × m + polynomial i):

| object | shape | storage | where (j,k) lives |
|---|---|---|---|
| P1 | v×v upper-triangular | rows of the upper triangle, one after another | slot `j·v − j(j−1)/2 + (k − j)`, for j ≤ k |
| P3 | m×m upper-triangular | same, with m in place of v | slot `j·m − j(j−1)/2 + (k − j)` |
| P2, S | v×m | row by row | slot `j·m + k` |
| O | v×m, a single matrix (**not** batched) | column by column | element `c·v + j` for (j, c) |

**Row j of P1 is a contiguous block of v − j slots.** That block is a small matrix whose columns are slots. So "row j of P1 times rows j…v−1 of column c of O" is exactly `mat_vec` from M3. Column c of O is contiguous too, which is why O is stored column by column.

**The five operations.** All of them *accumulate* (`+=`), like `vec_madd`. That's deliberate: KeyGen starts S′ as a copy of P2 and adds `P1·O` onto it.

| # | operation | definition (all polynomials at once) | used in |
|---|---|---|---|
| 1 | trimat_madd | `C[j][c] += Σ_{k=j..v−1} P1[j][k] · O[k][c]` | KeyGen |
| 2 | trimatTr_madd | `C[j][c] += Σ_{k=0..j} P1[k][j] · O[k][c]` | KeyGen (S) |
| 3 | 2trimat_madd | `C[j][c] += Σ_{k≠j} P1[min(j,k)][max(j,k)] · O[k][c]` | ExpandSK; with `v` in place of `O`: pkc+skc Sign |
| 4 | upper_matTr_x_mat | `N = Oᵀ·M`, then `P3 = Upper(N)`: `P3[a][a] = N[a][a]`, `P3[a][c] = N[a][c] + N[c][a]` (a < c) | KeyGen (P3) |
| 5 | quad_trimat_eval | `y = Σ_{j≤k} x_j·x_k · P1[j][k]`, one slot holding `xᵀP1_i x` for every i | Sign (y), Verify |

How to compute each one:
- **#1:** for each (j, c), one `mat_vec` over row j's block, using column c of O from row j.
- **#2:** column j of the triangle isn't contiguous. Gather its j+1 slots into a temporary buffer, or loop with the index formula.
- **#3 is #1 followed by #2** into the same accumulator. Both include the diagonal term `k = j`, and `x + x = 0` in characteristic 2, so it cancels. You don't need a separate function unless you want one.
- **#4:** row a of N (m slots) = `Σ_j O[j][a] · (row j of M)`. That's one `mat_vec` with column a of O as the vector. Then fold it into the triangle.
- **#5, row by row:** `y = Σ_j x_j · (row-j block of P1 · x[j..v−1])`, i.e. v `mat_vec`s and v `vec_madd`s.

**L needs nothing new.**
- Row i of L is `vᵀS_i`. Column c of L, over all polynomials, is `Σ_j v_j · S[j][c]`, one slot.
- So `L = mat_vec(S's v rows as columns, v)`, which comes out **column by column**.
- To fill the solver's augmented matrix (row by row), transpose: `aug[i][c] = slot_c[i]`.

**Design tips:**
- Pass the dimensions as parameters (v, m), not the compile-time constants. Then you can test with v = 3, m = 2 by hand.
- S has v·m slots: uov-V's is 163·96·96 bytes ≈ 1.5 MB, so it goes on the heap.
- `O` is secret, but every loop runs over public dimensions only. The scalar multiplications are constant time as long as M1 is.

**Tests (`test_batch.c`):**
1. **Unbatched model.** Extract polynomial i into an ordinary matrix, do schoolbook matrix maths with M1, and compare with polynomial i of your output, for every i.
2. **Tiny by hand.** v = 3, m = 2.
3. **Real sizes.** The (v, m) of all four sets, including the odd ones: m = 45, v = 121, v = 163.
4. **What Upper means.** For random `x`: `xᵀ P3_i x == xᵀ N_i x` for every i.
5. **The trapdoor.** Random P1 (upper), P2 and O; P3 via the KeyGen order (M6). For random `x ∈ F_q^m` and `s = (O·x, x)`: **`P(s) = 0` for all m polynomials.**
6. **The signing identity.** Also compute S. For random `v`, `x` and `s = (v + O·x, x)`: **`P(s) = y + L·x`**, with y from #5 and L as above.
   - For 5 and 6, evaluate `P(s)` with a **naive evaluator**: for each polynomial, sum `P_i[j][k]·s_j·s_k` over all `j ≤ k < n`.
   - The entry `P_i[j][k]` comes from P1 if both indices are `< v`, from P2 (`[j][k−v]`) if `j < v ≤ k`, and from P3 (`[j−v][k−v]`) if `v ≤ j`.
   - Keep this evaluator: M7 is checked against it.
7. **Mutation.** Drop the `N[c][a]` fold in Upper, or keep the diagonal in #3. Test 5 or 6 must turn red.

**Done when** tests 1–6 pass for all four parameter sets and the mutation in 7 is caught.

**Compare afterwards:** `pqov/src/parallel_matrix_op.c` (GF256 / GF16 line numbers):
- #1 trimat_madd: 337 / 59
- #2 trimatTr_madd: 353 / 90
- #3 2trimat_madd: 378 / 113
- #4 upper_matTr_x_mat: 407 / 142
- #5 quad_trimat_eval: 430 / 164

---

## M5: Symmetric primitives ★★★☆☆ (6–10 h; ~1 h if borrowed for Plan B)

**Spec:** §3.2.2.
- `Hash`, `Expand_v` and `Expand_sk` use **SHAKE256**.
- `ExpandP` uses **AES-128 in CTR mode**: the seed is the key, the nonce is zero.
- Inputs and outputs of ExpandP are public, so it needn't resist side channels. That's why a table-based AES is acceptable *there*.
- The 4-round AES is optional and **off** in the KATs.

### SHAKE256 (FIPS 202) (✔ checked against `hashlib`)

**State and byte order:**
- 25 lanes of 64 bits, `A[x][y]` with x, y ∈ 0…4; lane index `x + 5y`.
- State byte k is byte `k mod 8` (little-endian) of lane `k div 8`.

**The permutation Keccak-f[1600]** is 24 rounds of:
- **θ:** `C[x] = A[x][0]^…^A[x][4]`; `D[x] = C[x−1] ^ rotl(C[x+1], 1)`; `A[x][y] ^= D[x]` (indices mod 5).
- **ρ, π:** `B[y][(2x+3y) mod 5] = rotl(A[x][y], r[x][y])`.
- **χ:** `A[x][y] = B[x][y] ^ (~B[x+1][y] & B[x+2][y])`.
- **ι:** `A[0][0] ^= RC[round]`.

**Compute the constants yourself, rather than copying tables:**
- **Rotation offsets:** `r[0][0] = 0`. Start at `(x, y) = (1, 0)`; for `t = 0…23`, set `r[x][y] = ((t+1)(t+2)/2) mod 64`, then move to `(x, y) = (y, (2x+3y) mod 5)`.
  - Check: `r[1][0] = 1`, `r[0][2] = 3`, `r[4][4] = 14`.
- **Round constants:** an 8-bit LFSR `R = 1`. For each round, for `j = 0…6`: if `R & 1`, set bit `2ʲ − 1` of `RC`; then `R = (R << 1) ^ (R & 0x80 ? 0x71 : 0)`, truncated to 8 bits.
  - Check: `RC[0] = 0x1`, `RC[1] = 0x8082`, `RC[23] = 0x8000000080008008`.

**The sponge:** rate 136 bytes (capacity 512 bits).
- **absorb:** XOR input bytes into state bytes 0, 1, 2, …; after byte 135, permute and start again at 0.
- **finalize:** XOR `0x1F` into the current position and `0x80` into byte 135, then permute.
- **squeeze:** output state bytes 0…135; permute whenever all 136 have been used.

**API to write:** `init`, `absorb(data, len)` (callable many times), `finalize`, `squeeze(out, len)` (callable many times). Keep the state in a plain struct, so **copying a hash state is just a struct assignment**. Sign needs that.

**Tests:**
- `SHAKE256("")` → `46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f` (32 bytes).
- `SHAKE256("abc")` → `483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739`.
- Message lengths 135, 136, 137 and 272 (block boundaries) and output lengths 136, 137 and 300, against `python -c "import hashlib; print(hashlib.shake_256(bytes(136)).hexdigest(137))"`.
- Absorbing in pieces (split at every position) must equal absorbing all at once.

### AES-128 and AES-256 (FIPS-197) (✔ checked)

AES-256 is only needed for the KAT DRBG (M10).

**State:** 4×4 bytes, `s[row][col] = in[row + 4·col]`.

**S-box from your own field code:** `b = gf256_inv(a)`, then `S(a) = b ^ rotl8(b,1) ^ rotl8(b,2) ^ rotl8(b,3) ^ rotl8(b,4) ^ 0x63`.
- Check: `S(00)=63`, `S(01)=7c`, `S(53)=ed`.
- Build the 256-entry table once at start-up. A table is acceptable here: AES inputs are public in ExpandP and in the KAT DRBG.

**Key expansion:**
- The key gives Nk words (4 for AES-128, 8 for AES-256). There are Nr = Nk + 6 rounds and `4(Nr+1)` words in total.
- For `i ≥ Nk`: `t = w[i−1]`.
  - If `i mod Nk == 0`: `t = SubWord(RotWord(t)) ^ (Rcon, 0, 0, 0)`.
  - Else, only for AES-256: if `i mod 8 == 4`, `t = SubWord(t)`.
  - Then `w[i] = w[i−Nk] ^ t`.
- `Rcon` = 01, 02, 04, …, 80, 1b, 36: successive multiplications by `{02}`.

**Rounds:**
- First, AddRoundKey(0).
- Then rounds 1…Nr−1: SubBytes, ShiftRows (row r rotated left by r), MixColumns, AddRoundKey(round).
- The last round has no MixColumns.
- MixColumns maps a column `(a0, a1, a2, a3)` to `(2a0⊕3a1⊕a2⊕a3, a0⊕2a1⊕3a2⊕a3, a0⊕a1⊕2a2⊕3a3, 3a0⊕a1⊕a2⊕2a3)`, using `gf256_mul`.

**Tests:**
- FIPS-197 C.1: key `000102…0f`, plaintext `00112233445566778899aabbccddeeff` → `69c4e0d86a7b0430d8cdb78070b4c55a`.
- FIPS-197 Appendix B: key `2b7e1516…`, plaintext `3243f6a8…` → `3925841d02dc09fbdc118597196a0b32`.
- AES-256, FIPS-197 C.3: key `00…1f`, same plaintext → `8ea2b7ca516745bfeafc49904b496089`.

### ExpandP = AES-128-CTR (✔ format read from pqov)

- Keystream block i (i = 0, 1, 2, …) = `AES128(seed_pk, 12 zero bytes ‖ i as a big-endian 32-bit number)`.
- The stream is **continuous**: P1's `bytes(m·T(v))` bytes first, then P2's `bytes(m·v·m)`.
- If you produce them in two calls, the second must continue mid-block where the first stopped.
- **Oracle:** `head -c N /dev/zero | openssl enc -aes-128-ctr -K <seed hex> -iv 00000000000000000000000000000000 | xxd -p` (✔ identical).

### randombytes

- On Windows: `BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)` from `<bcrypt.h>`. It needs `-lbcrypt` on the link line; ask me and I'll add that to the build script.
- Every call goes through this one function, so M10 can swap it out.

**Compare afterwards:** `pqov/utils/fips202.c`, `utils/aes128_4r_ffs.c` (fixsliced, very different), `utils/utils_prng.c:197–280` (CTR).

---

## M6: Keys ★★★☆☆ (3–5 h)

**Spec:** Fig. 2 (CompactKeyGen, ExpandSK, ExpandPK), Fig. 3 (the three KeyGens), §3.3 (encodings).

### Building blocks

```
Expand_sk(seed_sk) -> (seed_pk, O):
    out     = SHAKE256(seed_sk), length 16 + bytes(v·m)
    seed_pk = out[0..15]
    O       = unpack(out[16..])        // column by column: column c = elements c·v … c·v+v−1

ExpandP(seed_pk) -> (P1, P2):
    stream = AES128-CTR(seed_pk)       // M5
    P1 = unpack(next bytes(m·T(v)) bytes)    // slots in upper-triangle order
    P2 = unpack(next bytes(m·v·m)  bytes)    // slots row by row (v rows × m columns)
```

### The core maths (in this order: the expensive product is shared)

```
S′ = P2;   S′ += P1·O                  // M4 #1          (cost O(v²m²): the heaviest step of UOV)
P3 = Upper(Oᵀ·S′)                      // M4 #4          = Upper(OᵀP1O + OᵀP2)
S  = S′;   S += P1ᵀ·O                  // M4 #2          = (P1 + P1ᵀ)O + P2
```

Why these three formulas are right:
- `P3` makes every `p_i` vanish on the oil space (ROADMAP §1).
- `S` is the matrix whose row-products give L in Sign.
- In the spec, P3 has minus signs; in characteristic 2 they're plus signs.

### The five procedures and three KeyGens

```
CompactKeyGen(seed_sk):                         // = pkc+skc KeyGen
    (seed_pk, O) = Expand_sk(seed_sk);  (P1, P2) = ExpandP(seed_pk)
    P3 as above (S′ is temporary)
    cpk = seed_pk ‖ pack(P3);   csk = seed_sk

ExpandSK(seed_sk) -> esk:
    (seed_pk, O) = Expand_sk(seed_sk);  (P1, P2) = ExpandP(seed_pk)
    S = P2;  S += (P1 + P1ᵀ)·O                  // #3, or #1 then #2
    esk = seed_sk ‖ pack(O) ‖ pack(P1) ‖ pack(S)

ExpandPK(cpk) -> epk:
    (P1, P2) = ExpandP(seed_pk from cpk)
    epk = pack(P1) ‖ pack(P2) ‖ P3 bytes from cpk

classic KeyGen(seed_sk): everything above at once -> (epk, esk)
pkc KeyGen(seed_sk):     -> (cpk, esk)
```

The wrapper `keygen()` draws `seed_sk = randombytes(32)` and nothing else. The order of `randombytes` calls matters for the KATs.

**Encodings** (✔ pqov's structs):
- **esk** = `seed_sk(32) ‖ O ‖ P1 ‖ S`
- **epk** = `P1 ‖ P2 ‖ P3`
- **cpk** = `seed_pk(16) ‖ P3`
- **csk** = `seed_sk`
- Packing follows memory order: slot by slot, polynomial 0…m−1 within a slot. O is column by column. In GF(256), pack = copy.

**Pitfalls:**
- `seed_pk` is public, but `O` is secret, and so is the whole SHAKE256 output before you split it. Wipe the buffers when you're done.
- Allocate S, P1 and P2 on the heap.

**Tests (`test_keygen.c`):**
1. Encoded sizes equal M0's sizes.
2. **The trapdoor with real keys:** for random `x`, `P(O·x, x) = 0` using the decoded epk. Reuse the naive evaluator from M4.
3. **Consistency across variants from one `seed_sk`:**
   - classic epk == `ExpandPK`(pkc's cpk);
   - classic esk == pkc esk == `ExpandSK`(csk);
   - the P3 inside cpk == the P3 inside classic epk.
4. `decode(encode(k)) == k`.
5. Optional, strong: the same seed in [uov-py](https://github.com/mjosaarinen/uov-py) gives the same bytes.

**Compare afterwards:** `pqov/src/ov_keypair.c:30` (`generate_keypair`), `:113` (`derive_sk_from_seed`), `pqov/src/ov_keypair_computation.c:60` (`calculate_F2_P3`).

---

## M7: Verify ★★☆☆☆ (1.5–3 h)

**Spec:** Fig. 2 (`UOV.Verify`), §5.1.2. Recompute `t = Hash(M ‖ salt)` and check that `P(s) = t`. No secrets are involved, so branches are fine.

**Steps:**
```
verify(epk, M, sig) -> accept/reject:
    if sig length ≠ bytes(n) + 16: reject                     /* PUBLIC */
    s    = unpack(sig[0 .. bytes(n)−1]);   salt = sig[bytes(n) ..]
    t    = unpack(SHAKE256(M ‖ salt), m elements)
    sv = s[0..v−1],  so = s[v..n−1]
    y  = quad_eval(P1, sv)                                     // M4 #5
       + Σ_j Σ_k sv_j · so_k · P2[j][k]                        // the "mixed" part
       + quad_eval(P3, so)                                     // #5 with dimension m
    accept iff y == t
```

The three terms come from splitting `sᵀPs` along the blocks of P: `[P1 P2; 0 P3]`. The middle term is one `mat_vec` per row j (row j of P2 · `so`), then a `vec_madd` by `sv_j`.

For pkc and pkc+skc, verify first runs `epk = ExpandPK(cpk)`, then the steps above.

**Tests:**
1. `P(s)` equals the naive evaluator for random s.
2. After M8, the round trip and the tampering tests.

**Compare afterwards:** `pqov/src/ov_publicmap.c:440`, `pqov/src/ov.c` (`_ov_verify`). Their accumulator trick (§5.1.2) is M11 material.

---

## M8: Sign ★★★☆☆ (3–5 h, +1–2 h for pkc+skc)

**Spec:** Fig. 2 (`UOV.Sign`), §3.1 (why it's linear), §5.1.1 (the solver), §5.1.3 (pkc+skc).

**Idea** (ROADMAP §1):
- Choose a vinegar `v`. Every candidate `s = (v + O·x, x)` makes `P(s)` *linear* in x: `P(s) = y + L·x`.
- Solve `L·x = t + y`. If L is singular, try another v: a new counter, a new vinegar.

**Steps:**
```
sign_with_salt(esk, M, salt) -> sig | FAIL:
    h  = SHAKE256 state;  absorb(h, M);  absorb(h, salt)
    hv = copy(h)                                    // BEFORE finalizing h
    t  = unpack(squeeze(finalize(h), bytes(m)))     // t = Hash(M ‖ salt)
    absorb(hv, seed_sk)                             // hv = state of M ‖ salt ‖ seed_sk
    for ctr = 0 … 255:
        c   = copy(hv);  absorb(c, one byte ctr)
        vin = unpack(squeeze(finalize(c), bytes(v)))     // vinegar = Expand_v(M‖salt‖seed_sk‖ctr)
        L   = vinᵀ S          (column by column, M4)
        y   = quad_eval(P1, vin)
        rhs = t + y
        transpose L into aug, append rhs;  ok = solve(aug)
        if !ok: continue                                 /* PUBLIC: L singular, spec §5.1.1 */
        x   = aug[·][m]
        s   = (vin + O·x) ‖ x                            // n elements; O·x by mat_vec
        return pack(s) ‖ salt
    return FAIL                                          // probability ≈ q^−256

sign(esk, M):  salt = randombytes(16);  return sign_with_salt(esk, M, salt)
```

**The pkc+skc path** (Round 3, spec §5.1.3):
- The secret key is only `seed_sk`. Re-derive `seed_pk`, `O`, `P1` and `P2`, but **don't build S**.
- Inside the loop, build L directly:
  ```
  u          = (P1 + P1ᵀ)·vin           // M4 #3 with the single column vin (or #1 then #2): v slots
  L column c = Σ_j vin_j · P2[j][c]  +  Σ_k O[k][c] · u[k]
  ```
- This works because `vᵀS_i = vᵀP2_i + (vᵀ(P1_i + P1_iᵀ))·O`, and `(P1+P1ᵀ)` is symmetric, so the row vector `vᵀ(P1+P1ᵀ)` is the column `(P1+P1ᵀ)·v`.
- Cost: O(v²m + vm²) per attempt, instead of building S at O(v²m²).
- The signatures are identical to the classic path's.

**Pitfalls:**
- Copy the hash state *before* `finalize`. After squeezing, it can't absorb any more.
- `ctr` is **one byte**.
- `t` is computed once, outside the loop. Only the vinegar changes per attempt.
- Wipe `vin`, `L`, `aug`, `x` and the hash copies (they've absorbed `seed_sk`) before returning.

**Tests (`test_sign.c`):**
1. 1000 random messages, lengths 0…3300: `verify(sign(M)) == accept`.
2. Flip any one bit of M, of s, or of the salt → reject.
3. Same salt (via `sign_with_salt`) → same signature (deterministic core).
4. **The two ways to build L must agree:** for random keys and a random vin, L from S equals L from the pkc+skc path.
5. Count the retries over many signatures: about 0.4 % for GF(256) and 6.6 % for GF(16) (see M3, test 3).

**Compare afterwards:** `pqov/src/ov.c:97` (`ov_sign_core`), `:43` (`l1_mat_from_p2`).

---

## M9: NIST API + 3 variants ★★☆☆☆ (1–2 h)

**Sizes** (M0, per variant): `CRYPTO_PUBLICKEYBYTES`, `CRYPTO_SECRETKEYBYTES`, `CRYPTO_BYTES` (signature).

**Name:** `CRYPTO_ALGNAME` = `"OV(" q "," n "," m ")-" variant`, e.g. `"OV(256,119,45)-classic"`, `"OV(16,160,64)-pkc"`, `"OV(256,259,96)-pkc-skc"`. It goes into the KAT file header, so it must match exactly.

**Functions** (return 0 on success, −1 on failure):

| function | does |
|---|---|
| `crypto_sign_keypair(pk, sk)` | the variant's KeyGen; draws 32 random bytes |
| `crypto_sign_signature(sig, &siglen, m, mlen, sk)` | classic/pkc: Sign(esk); pkc+skc: the implicit-S path from csk |
| `crypto_sign_verify(sig, siglen, m, mlen, pk)` | classic: Verify(epk); pkc and pkc+skc: ExpandPK, then Verify |
| `crypto_sign(sm, &smlen, m, mlen, sk)` | `sm = m ‖ sig`: write the signature at `sm + mlen` *first*, then `memmove` the message to the front |
| `crypto_sign_open(m, &mlen, sm, smlen, pk)` | split `sm` into message (the first `smlen − CRYPTO_BYTES` bytes) and signature; on success copy the message out |

Lengths are `unsigned long long` in the NIST API.

**Tests:**
- All 9 cross-checks between the 3 variants: each variant's signature verifies under every variant's public key, all generated from the same `seed_sk`.
- `crypto_sign_open` rejects anything shorter than `CRYPTO_BYTES`.

**Compare afterwards:** `pqov/src/sign.c`, `pqov/src/api.h`.

---

## M10: Known-answer tests ★★★☆☆ (4–8 h)

**Goal:** the `.rsp` file your harness generates has the same SHA-256 as the matching line of `pqov/SHA256SUMS`. For example, `0ff65c22…` belongs to uov-Ip classic (`3 1 KAT/Ip`); pqov's `check-vector.sh` compares `sha256sum *.rsp`.

### The DRBG: NIST's AES-256 CTR_DRBG (✔ reproduced)

`V` is a 16-byte counter; increment it as a 128-bit big-endian number.

```
update(data or NULL, Key, V):
    temp = 48 bytes: three times { V += 1;  append AES256(Key, V) }
    if data: temp ^= data
    Key = temp[0..31];   V = temp[32..47]

randombytes_init(entropy[48]):  Key = 0³², V = 0¹⁶;  update(entropy, Key, V)

randombytes(out, len):
    repeat until len bytes:  { V += 1;  append AES256(Key, V) }   // truncate the last block
    update(NULL, Key, V)                                           // once per call, not per block
```

**Check:** after `randombytes_init(0, 1, …, 47)`, the first `randombytes(48)` returns
`061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1`.
That's the `seed` of `count = 0` in every NIST KAT file.

### The harness

**What it does:**
1. Seed the DRBG with 0…47. For i = 0…99, draw `seed = randombytes(48)` and `msg = randombytes(33·(i+1))`.
2. For each entry: `randombytes_init(seed)`, then `crypto_sign_keypair`, `crypto_sign`, `crypto_sign_open`.
3. Write the results.

**Reuse NIST's file:** `pqov/nist-submission-project/PQCgenKAT_sign.c` is NIST's own harness, not UOV code. Keep its notice, and provide `rng.c` with *your* AES-256 in place of OpenSSL.

**File format:**
- First line: `# <CRYPTO_ALGNAME>`, followed by an empty line.
- Each entry: `count = i`, `seed = …`, `mlen = …`, `msg = …`, `pk = …`, `sk = …`, `smlen = …`, `sm = …`, then an empty line.
- Hex is **uppercase**.

**Windows pitfalls:**
- `fopen(…, "w")` writes **CRLF** line endings in text mode, so the SHA-256 will never match (pqov's sums were made on Linux). Open the `.rsp` with `"wb"`, and note the change as NIST's notice asks.
- The harness declares `pk` and `sk` **on the stack**: 6 MB for uov-V classic. That works with zig's ~16 MB stack, but would crash with MSVC/MinGW (1 MB).

**Run it:** `sha256sum PQCsignKAT_*.rsp` in Git Bash, or `Get-FileHash -Algorithm SHA256` in PowerShell. Compare with `SHA256SUMS`, all 12 instances.

**When a hash doesn't match:** diff the first entry against uov-py, field by field:
- `pk` wrong → M6 (ExpandP, the P3 order, packing).
- `pk` right but `sm` wrong → M8 (the hash order, ctr, the signature layout).

---

## M11: Speed (optional, open-ended)

These never change an output byte, so the KATs stay the same:
- SWAR `vec_madd` (4 or 8 elements per `uint32_t`/`uint64_t`).
- The verify accumulator trick (§5.1.2).
- 4-round AES and lazy sampling (pkc verify).
- AVX2 `vpshufb` multiplication.
- Your CPU has **GFNI**: `GF2P8MULB` multiplies 32 pairs of GF(256) elements in one instruction (spec §5.2).

Measure in `-Release` mode. Remember that zig targets this CPU by default.
