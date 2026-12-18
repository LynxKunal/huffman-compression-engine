#!/usr/bin/env bash
# Round-trips 15 different kinds of files through the CLI, with and without encryption, and
# verifies byte-for-byte equality with cmp. Also checks that a wrong key is rejected.
#
# Usage: tests/test_formats.sh [path/to/huff]      (run from the repository root)
set -euo pipefail

BIN="${1:-build/huff}"
KEY="correct horse battery staple"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
IN="$WORK/in"
mkdir -p "$IN"

# ---- generate the sample files -----------------------------------------------------------
cp examples/sample.txt           "$IN/text.txt"
cp README.md                     "$IN/readme.md"
cp assets/pipeline.svg           "$IN/diagram.svg"
cp include/huffman/min_heap.hpp  "$IN/source.hpp"

awk 'BEGIN{print "id,name,score"; for(i=1;i<=8000;i++) printf "%d,user%d,%d\n", i, i%97, (i*37)%101}' > "$IN/table.csv"
awk 'BEGIN{print "["; for(i=1;i<=3000;i++) printf "  {\"id\": %d, \"name\": \"item-%d\", \"active\": %s}%s\n", i, i%53, (i%2?"true":"false"), (i<3000?",":""); print "]"}' > "$IN/data.json"
awk 'BEGIN{print "<html><body><ul>"; for(i=1;i<=3000;i++) printf "<li class=\"row\">entry number %d</li>\n", i; print "</ul></body></html>"}' > "$IN/page.html"
awk 'BEGIN{print "<root>"; for(i=1;i<=3000;i++) printf "  <node id=\"%d\"><value>%d</value></node>\n", i, (i*7)%1000; print "</root>"}' > "$IN/data.xml"

head -c 200000 /dev/urandom > "$IN/random.bin"
head -c 100000 /dev/zero    > "$IN/zeros.bin"
: > "$IN/empty.dat"
printf 'A' > "$IN/one_byte.dat"
gzip -c examples/sample.txt > "$IN/archive.gz"
tar -cf "$IN/archive.tar" include src
cp "$BIN" "$IN/program.exe"

# ---- helpers -------------------------------------------------------------------------------
size() { wc -c < "$1" | tr -d ' '; }

pass=0
fail=0
printf '%-14s %10s %12s %8s   %s\n' "file" "original" "compressed" "saved" "result"
printf '%-14s %10s %12s %8s   %s\n' "--------------" "--------" "----------" "------" "------"

for f in "$IN"/*; do
    name="$(basename "$f")"
    ok=1

    # plain round trip
    "$BIN" compress   "$f" -o "$WORK/$name.huf" >/dev/null || ok=0
    "$BIN" decompress "$WORK/$name.huf" -o "$WORK/$name.out" >/dev/null || ok=0
    cmp -s "$f" "$WORK/$name.out" || ok=0

    # encrypted round trip
    "$BIN" compress   "$f" -o "$WORK/$name.enc" -k "$KEY" >/dev/null || ok=0
    "$BIN" decompress "$WORK/$name.enc" -o "$WORK/$name.dec" -k "$KEY" >/dev/null || ok=0
    cmp -s "$f" "$WORK/$name.dec" || ok=0

    # a wrong key must fail and must not leave an output file behind
    if "$BIN" decompress "$WORK/$name.enc" -o "$WORK/$name.bad" -k "wrong key" >/dev/null 2>&1; then
        ok=0
    fi
    [ -e "$WORK/$name.bad" ] && ok=0

    orig="$(size "$f")"
    comp="$(size "$WORK/$name.huf")"
    if [ "$orig" -gt 0 ]; then
        saved="$(awk -v o="$orig" -v c="$comp" 'BEGIN{printf "%.1f%%", (1-c/o)*100}')"
    else
        saved="n/a"
    fi

    if [ "$ok" -eq 1 ]; then
        pass=$((pass + 1)); res="OK"
    else
        fail=$((fail + 1)); res="FAILED"
    fi
    printf '%-14s %10s %12s %8s   %s\n' "$name" "$orig" "$comp" "$saved" "$res"
done

echo
echo "$pass/$((pass + fail)) file types recovered losslessly (plain and encrypted)"
[ "$fail" -eq 0 ]
