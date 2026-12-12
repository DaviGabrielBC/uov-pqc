#!/usr/bin/env bash
# scripts/bench.sh -- speed, memory and sizes of our UOV-Is against pqov (ref, avx2, gfni),
# for the three variants (classic, pkc, pkc+skc).
#
# Run from WSL, inside uov-ground-up:
#   bash scripts/bench.sh          everything (ours + the 3 pqov builds)
#   bash scripts/bench.sh ours     only our implementation
#   bash scripts/bench.sh pqov     only pqov
#   bash scripts/bench.sh report   only rebuild docs/results/bench.md from the saved results
#
# Every build uses the same compiler (gcc), the same flags (-O3 -march=native) and the same
# benchmark program (bench/bench.c). pqov is built from a copy in build/bench/pqov-src, with its
# own Makefile settings for each version; the pqov folder itself is not touched.
# Results: build/bench/csv/<impl>-<variant>.csv and docs/results/bench.md.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PQOV=${PQOV:-$(cd "$ROOT/../pqov" && pwd)}
OUT=$ROOT/build/bench
WHICH=${1:-all}
mkdir -p "$OUT/csv" "$ROOT/docs/results"

OPT="-O3 -march=native"
WRAP="-Wl,--wrap=malloc,--wrap=free,--wrap=calloc,--wrap=realloc"
BENCHFLAGS="-std=gnu11 -fno-stack-protector -fno-stack-clash-protection"
ulimit -s 131072 2>/dev/null || ulimit -s unlimited 2>/dev/null || true

# One core, no address-space randomization (as pqov's README does for its numbers).
RUN="taskset -c 2"
if command -v setarch >/dev/null 2>&1; then RUN="setarch $(uname -m) -R $RUN"; fi

VARIANTS="classic pkc pkc-skc"
def_of() { case $1 in classic) echo _OV_CLASSIC ;; pkc) echo _OV_PKC ;; pkc-skc) echo _OV_PKC_SKC ;; esac; }
num_of() { case $1 in classic) echo 1 ;; pkc) echo 2 ;; pkc-skc) echo 3 ;; esac; }

run_one() {   # impl variant executable
    local f="$OUT/csv/$1-$2.csv"
    : > "$f"
    for mode in time mem rss rss0; do
        $RUN "$3" "$mode" | sed "s/^/$1,$2,/" >> "$f"
    done
    echo "  $1 $2: done ($(grep -c . "$f") values)"
}

if [ "$WHICH" = "all" ] || [ "$WHICH" = "ours" ]; then
    echo "== ours"
    SRCS=$(ls "$ROOT"/src/*.c | grep -v '/randombytes\.c$')
    for v in $VARIANTS; do
        d="$OUT/ours-$v"
        mkdir -p "$d"
        (cd "$d" && gcc $OPT -std=gnu11 -D"$(def_of "$v")" -I "$ROOT/src" -c $SRCS "$ROOT/bench/randombytes_linux.c" 2> "$OUT/ours-$v.log")
        gcc $OPT $BENCHFLAGS -D"$(def_of "$v")" -I "$ROOT/src" -c "$ROOT/bench/bench.c" -o "$d/bench.o"
        gcc "$d"/*.o $WRAP -o "$d/bench"
        run_one ours "$v" "$d/bench"
    done
fi

if [ "$WHICH" = "all" ] || [ "$WHICH" = "pqov" ]; then
    SRCCOPY="$OUT/pqov-src"
    if [ ! -d "$SRCCOPY" ]; then
        mkdir -p "$SRCCOPY"
        cp -r "$PQOV/Makefile" "$PQOV/src" "$PQOV/utils" "$PQOV/benchmark" "$SRCCOPY/"
    fi
    # pqov's Makefile treats the .o files as intermediates and deletes them after linking its own
    # program; .SECONDARY keeps them so bench.c can be linked against the same objects.
    printf '.SECONDARY:\n' > "$SRCCOPY/keep.mk"
    for proj in ref avx2 gfni; do
        echo "== pqov $proj"
        for v in $VARIANTS; do
            make -C "$SRCCOPY" clean > /dev/null 2>&1 || true
            if ! make -C "$SRCCOPY" -f Makefile -f keep.mk PROJ="$proj" PARAM=1 VARIANT="$(num_of "$v")" EXTRA_CFLAGS="-march=native" \
                    sign_api-benchmark > "$OUT/pqov-$proj-$v.log" 2>&1; then
                echo "  pqov-$proj $v: build failed, see build/bench/pqov-$proj-$v.log"
                continue
            fi
            d="$OUT/pqov-$proj-$v"
            mkdir -p "$d"
            # The same -D flags pqov was built with: its function names depend on them
            # (PQOV_NAMESPACE gives e.g. pqov_uov_Is_avx2_keypair for the avx2 build).
            PQDEFS=$(grep -m1 -- ' -c src/sign.c' "$OUT/pqov-$proj-$v.log" | grep -o -- '-D[^ ]*' | tr '\n' ' ')
            OBJS=$(ls "$SRCCOPY"/*.o | grep -v -- '-benchmark\.o$')
            if ! gcc $OPT $BENCHFLAGS $PQDEFS -I "$SRCCOPY/src" -I "$SRCCOPY/utils" \
                    -c "$ROOT/bench/bench.c" -o "$d/bench.o" >> "$OUT/pqov-$proj-$v.log" 2>&1 \
               || ! gcc "$d/bench.o" $OBJS $WRAP -lcrypto -o "$d/bench" >> "$OUT/pqov-$proj-$v.log" 2>&1; then
                echo "  pqov-$proj $v: linking the benchmark failed, see build/bench/pqov-$proj-$v.log"
                continue
            fi
            run_one "pqov-$proj" "$v" "$d/bench"
        done
    done
    make -C "$SRCCOPY" clean > /dev/null 2>&1 || true
fi

# ---- report -------------------------------------------------------------------
CPU=$(grep -m1 "model name" /proc/cpuinfo | cut -d: -f2 | sed 's/^ *//')
GCC=$(gcc --version | head -1)
PQOV_COMMIT=$(git -C "$PQOV" rev-parse --short HEAD 2>/dev/null || echo unknown)
python3 - "$OUT/csv" "$ROOT/docs/results/bench.md" "$CPU" "$GCC" "$PQOV_COMMIT" "$(date +%F)" <<'PY'
import csv, glob, os, sys
csvdir, out, cpu, gcc, pqov_commit, day = sys.argv[1:7]
IMPLS = ["ours", "pqov-ref", "pqov-avx2", "pqov-gfni"]
VARS = ["classic", "pkc", "pkc-skc"]
OPS = [("keygen", "KeyGen"), ("sign", "Sign"), ("open", "Verify (open)")]
data = {}
for f in glob.glob(os.path.join(csvdir, "*.csv")):
    for row in csv.reader(open(f)):
        if len(row) != 6:
            continue
        impl, var, metric, op, unit, value = row
        data[(impl, var, metric, op, unit)] = value
impls = [i for i in IMPLS if any(k[0] == i for k in data)]
get = lambda i, v, m, o, u: data.get((i, v, m, o, u))
def num(x, kind="int"):
    if x is None: return "—"
    return f"{int(float(x)):,}".replace(",", " ") if kind == "int" else f"{float(x):,.1f}".replace(",", " ")
def ratio(a, b):
    if a is None or b is None or float(b) == 0: return "—"
    return f"{float(a) / float(b):.1f}×"
L = []
L.append("# UOV-Is benchmark: our implementation vs pqov\n")
L.append(f"Generated by `scripts/bench.sh` on {day}. CPU: {cpu}. Compiler: {gcc}, flags `-O3 -march=native` for every build. "
         f"pqov at commit `{pqov_commit}`, built with its own Makefile settings (`PROJ=ref|avx2|gfni PARAM=1 VARIANT=1|2|3`).\n")
L.append("Method: one benchmark program (`bench/bench.c`) linked against each implementation, using only the NIST API. "
         "Median of 100 key generations and of 1000 signatures and sign-opens of a 256-byte message (as pqov's own "
         "`rec-sign-benchmark`), pinned to one core with address-space randomization off. Cycles are `rdtsc` ticks, which run "
         "at the CPU's fixed base rate even when turbo boost changes the real clock: compare implementations with each other, "
         "not with cycle counts from other machines.\n")
L.append("## Time (median)\n")
hdr = "| Variant | Operation | " + " | ".join(f"{i} (cycles)" for i in impls) + " | " + " | ".join(f"{i} (µs)" for i in impls)
cols = 2 + 2 * len(impls)
if "pqov-ref" in impls: hdr += " | ours ÷ ref"; cols += 1
if "pqov-avx2" in impls: hdr += " | ours ÷ avx2"; cols += 1
L.append(hdr + " |"); L.append("|" + "---|" * cols)
for v in VARS:
    for op, name in OPS:
        r = [v, name] + [num(get(i, v, "time", op, "cycles")) for i in impls] + [num(get(i, v, "time", op, "us"), "f") for i in impls]
        if "pqov-ref" in impls: r.append(ratio(get("ours", v, "time", op, "cycles"), get("pqov-ref", v, "time", op, "cycles")))
        if "pqov-avx2" in impls: r.append(ratio(get("ours", v, "time", op, "cycles"), get("pqov-avx2", v, "time", op, "cycles")))
        L.append("| " + " | ".join(r) + " |")
L.append("\n## Memory of one call (KiB)\n")
L.append("Stack: measured by painting the stack before the call. Heap: the implementation's own `malloc`s, counted by wrapping "
         "`malloc`/`free` (allocations inside shared libraries such as OpenSSL are not included). The caller's key and message "
         "buffers are not counted here; their sizes are in the next table.\n")
L.append("| Variant | Operation | " + " | ".join(f"{i} stack | {i} heap" for i in impls) + " |")
L.append("|" + "---|" * (2 + 2 * len(impls)))
kib = lambda x: "—" if x is None else f"{float(x) / 1024:.1f}"
for v in VARS:
    for op, name in OPS:
        r = [v, name]
        for i in impls:
            r += [kib(get(i, v, "mem", op, "stack_bytes")), kib(get(i, v, "mem", op, "heap_bytes"))]
        L.append("| " + " | ".join(r) + " |")
L.append("\nPeak resident memory of a process that runs keygen + sign + open once, minus the same process doing nothing (KiB):\n")
L.append("| Variant | " + " | ".join(impls) + " |"); L.append("|" + "---|" * (1 + len(impls)))
for v in VARS:
    r = [v]
    for i in impls:
        a, b = get(i, v, "mem", "process", "maxrss_kb"), get(i, v, "mem", "baseline", "maxrss_kb")
        r.append("—" if a is None or b is None else f"{int(a) - int(b):,}".replace(",", " "))
    L.append("| " + " | ".join(r) + " |")
L.append("\n## Key and signature sizes (bytes)\n")
L.append("| Variant | Public key | Secret key | Signature | Same in every implementation |"); L.append("|---|---|---|---|---|")
for v in VARS:
    sizes = [get("ours", v, "size", k, "bytes") or get(impls[0], v, "size", k, "bytes") for k in ("public_key", "secret_key", "signature")]
    same = all(get(i, v, "size", k, "bytes") == sizes[j] for i in impls for j, k in enumerate(("public_key", "secret_key", "signature")))
    L.append(f"| {v} | {num(sizes[0])} | {num(sizes[1])} | {num(sizes[2])} | {'yes' if same else 'NO'} |")
L.append("\n## Correctness during the benchmark\n")
L.append("Every signature must open and give the message back; failures over 100 key generations + 1000 sign/open pairs:\n")
L.append("| Variant | " + " | ".join(impls) + " |"); L.append("|" + "---|" * (1 + len(impls)))
for v in VARS:
    L.append(f"| {v} | " + " | ".join(get(i, v, "check", "all", "failures") or "—" for i in impls) + " |")
open(out, "w", newline="\n").write("\n".join(L) + "\n")
print("report written to docs/results/bench.md")
PY
