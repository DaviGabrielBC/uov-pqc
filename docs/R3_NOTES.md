# Round 2 → Round 3: what changed, and what it means for the code

Sources: R3 spec changelog (p. 2), §3.4, §4.6–4.7 and §5.1.3; R2 spec Tables 1 and 4; the pqov commit `f82ec0a` "Round 3 update".

## 1. What changed

### 1.1 Three of the four parameter sets grew (uov-Is is untouched)

| set | NIST level | q | R2 (n, m, v) | **R3 (n, m, v)** | sig R2 → R3 | epk R2 → R3 | esk R2 → R3 | cpk |
|---|---|---|---|---|---|---|---|---|
| uov-Is | 1 | 16 | (160, 64, 96) | (160, 64, 96) | 96 | 412 160 | 348 704 | 66 576 |
| uov-Ip | 1 | 256 | (112, 44, 68) | **(119, 45, 74)** | 128 → 135 | 278 432 → 321 300 | 237 896 → 278 087 | 43 576 → 46 591 |
| uov-III | 3 | 256 | (184, 72, 112) | **(193, 72, 121)** | 200 → 209 | 1 225 440 → 1 347 912 | 1 044 320 → 1 167 440 | 189 232 |
| uov-V | 5 | 256 | (244, 96, 148) | **(259, 96, 163)** | 260 → 275 | 2 869 440 → 3 232 320 | 2 436 704 → 2 801 024 | 446 992 |

`csk` stays at 32 bytes, and `salt` / `seed_pk` / `seed_sk` stay at 16 / 16 / 32 bytes.

**Why.** The new *wedge attack* (Ran 2025, generalized by Jin et al. and by Furue–Ikematsu, spec §4.6), together with a sharper direct-attack estimate, became the cheapest known attack on Ip, III and V. In R3 Table 5 the wedge attack costs 2¹⁴⁴, 2²¹³ and 2²⁷² bit operations respectively, right at the level-1/3/5 targets. Adding vinegar variables (n up, m almost unchanged) restores the margin.
The spec also adds a memory-aware cost model (MEM-2D, §4.7). It's only a sensitivity analysis: the parameters are chosen to meet the targets in the plain RAM model.

### 1.2 pkc+skc signing no longer builds S (Amagasa–Ueno–Homma)
In pkc+skc the secret key is just `seed_sk`, so R2 rebuilt every `S_i = (P1_i + P1_iᵀ)O + P2_i` on every signature, at a cost of O(v²m²). But Sign only ever needs the row `vᵀS_i`, so R3 reorders it:

```
vᵀ S_i = vᵀ P2_i + ( vᵀ (P1_i + P1_iᵀ) ) · O
         └ v×m ┘   └── a vector, O(v²) ──┘ └ O(vm) ┘       total O(v²m + vm²) instead of O(v²m²)
```

- Signatures are **identical** (it's the same number, computed in a different order), so the KATs don't move.
- Measured effect (Haswell): pkc+skc Sign gets ~4–6× faster, e.g. uov-V 27.6 M → 4.5 M cycles, uov-Ip 2.23 M → 0.57 M.
- Trade-off: R2 computed S once outside the retry loop. R3 redoes the whole O(v²m + vm²) on each failed attempt, which happens with probability ≈ 1/q (1/16 for uov-Is). It's still far cheaper.
- In pqov: `l1_mat_from_p2` in `src/ov.c` and `expand_sk_implicit_s` in `src/ov_keypair.c`.

### 1.3 What did *not* change
The Fig. 2 algorithms, the encodings (§3.3), both fields, SHAKE256 and AES-128-CTR, the optional 4-round AES (already in R2), the three variants and the 1-byte retry counter.
The Round 1 → Round 2 change (`seed_pk` derived from `seed_sk` inside `Expand_sk`, which shrank `csk` from 48 to 32 bytes) is in both R2 and R3.

**KAT impact:** the three uov-Is lines of `pqov/SHA256SUMS` are byte-for-byte the same in R2 and R3. The nine Ip/III/V lines changed only because the parameters did.

## 2. What it means for the implementation

**Problems it solves:** security margin against the wedge attack; much faster pkc+skc signing.

**New problems it creates:**
1. **Odd dimensions.** In R2 every n, m, v was even. In R3: Ip has m = 45, n = 119; III has v = 121, n = 193; V has v = 163, n = 259.
   - In GF(256) one element is one byte, so there's no packing issue. But vector lengths like 45 bytes aren't multiples of 4, 8 or 32, so every word-at-a-time (SWAR/SIMD) kernel needs a **tail loop** and **unaligned loads**. pqov had to add `_load_u32` / `_store_u32` via `memcpy` in this very commit (`src/ref/blas_u32.h`).
   - Test every vector kernel with odd lengths.
   - GF(16) still requires even n, m, v (two elements per byte). uov-Is satisfies this; add a compile-time check.
2. **n = 259 > 255.** Any `uint8_t` loop index or variable counter silently wraps on uov-V. Use `unsigned` / `size_t`.
3. **Bigger keys.** uov-V's epk is now 3.23 MB and its esk 2.80 MB. Both must live on the heap, not the stack (1 MB is the usual Windows default).
4. **Two ways to build L.** The classic/pkc path (`vᵀ·S`, S stored) and the pkc+skc path (S never formed) must give the same L. That's a free test: compute both and compare.
   - pqov stores P2 in the `sk->S` field on the pkc+skc path, so one buffer means two different things depending on the variant. Give yours its own name or type.

## 3. Byte-exact traps (the usual reasons KATs fail)

1. **Signs.** Every "−" in the spec is "+" (characteristic 2). pqov computes `P3 = Upper(Oᵀ·(P1·O + P2))`, which is the same thing.
2. **Batched layout of P1, P2, P3 and S.** Each matrix *position* stores an **m-vector**: one element per polynomial, `m` elements, `m/2` bytes in GF(16).
   - P1 and P3: positions run over the upper triangle row by row: (1,1), (1,2), …, (1,v), (2,2), ….
   - P2 and S: v×m, row by row.
   - For P1, the 0-based upper-triangle index of (j,k) is `j·v − j(j−1)/2 + (k−j)`. Multiply by `m·log₂q/8` to get the byte offset.
3. **O is a single plain matrix, stored column-major:** m columns of v elements each, so column c starts at byte `c · (v·log₂q/8)`.
4. **GF(16) packing.** Two elements per byte, with the **first element in the low nibble**. In GF(256), bit 7 is the x⁷ coefficient.
5. **ExpandP** is one continuous AES-128-CTR keystream (key = `seed_pk`, all-zero IV, big-endian block counter starting at 0): P1's bytes first, then P2's.
   - Oracle: `openssl enc -aes-128-ctr -K <seed_pk hex> -iv 00000000000000000000000000000000` applied to zero bytes.
   - 4-round AES is **off** in pqov's `params.h` (`//#define _4ROUND_AES_`); the KATs use the full 10 rounds.
6. **Expand_sk** is a single SHAKE256 output: the first 16 bytes are `seed_pk`, the rest is O.
7. **Hash and Expand_v** share the prefix `M ‖ salt`. Expand_v then appends `seed_sk` and the 1-byte ctr. Output lengths: m elements for t, v elements for the vinegar.
8. **Signature** = encode(`s`) ‖ salt, with `s = (v + O·x) ‖ x`: the v vinegar coordinates first, then the m oil coordinates.
9. **NIST API:** the signed message is `sm = M ‖ signature`.
10. **randombytes call order** is part of the KATs: KeyGen draws 32 bytes (`seed_sk`) and Sign draws 16 bytes (salt), nothing else.
11. **Retry counter:** ctr goes 0…255. After 256 failures Sign returns an error, though with probability ≈ q⁻²⁵⁶ that never happens in practice.
