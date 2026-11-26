#!/bin/bash
# Run the real auditor with synthetic tool output for distinct DNG constructor bodies.
set -eu
O=${1:?output directory}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$O/bin" "$O/tmp"
export TMPDIR="$O/tmp"
cat > "$O/bin/llvm-readelf" <<'EOF'
#!/bin/bash
echo 'aarch64 feature: BTI, PAC'
EOF
cat > "$O/bin/llvm-nm" <<'EOF'
#!/bin/bash
case "$*" in
  *just-symbols*test*) echo 'bench()' ;;
esac
EOF
cat > "$O/bin/llvm-objdump" <<'EOF'
#!/bin/bash
p=${!#}
symbol=$(cat "$p")
printf '00000000 <__wrap_setjmp>:\n   0:\tbl\t<_setjmp>\n'
printf '00000100 <%s>:\n 100:\tret\n' "${symbol/C2/C1}"
printf '00000200 <%s>:\n 200:\tbl\t<__cxa_guard_acquire>\n' "$symbol"
EOF
chmod +x "$O/bin/llvm-readelf" "$O/bin/llvm-nm" "$O/bin/llvm-objdump"
for symbol in _ZN10dng_renderC2ER8dng_hostRK12dng_negative _ZN25dng_rgb_to_rgb_table_dataC2ER8dng_hostRK13dng_rgb_table; do
  echo "$symbol" > "$O/product"
  if bash "$HERE/audit-vm-init.sh" "$O/product" "$O/bin" > "$O/product-$symbol.log" 2>&1; then
    echo "FAIL product accepted distinct $symbol"
    exit 1
  fi
  grep -q 'first-use calls not in' "$O/product-$symbol.log"
  cp "$O/product" "$O/test"
  TEST_PROGRAM=1 bash "$HERE/audit-vm-init.sh" "$O/test" "$O/bin" > "$O/test-$symbol.log" 2>&1
  echo "PASS product rejects distinct $symbol, test accepts it"
done
echo _ZN10dng_renderC1ER8dng_hostRK12dng_negative > "$O/product"
bash "$HERE/audit-vm-init.sh" "$O/product" "$O/bin" > "$O/product-C1.log" 2>&1
echo 'PASS product keeps its original C1 allowance'
echo unrelated_C2 > "$O/test"
if TEST_PROGRAM=1 bash "$HERE/audit-vm-init.sh" "$O/test" "$O/bin" > "$O/test-unrelated.log" 2>&1; then
  echo 'FAIL test accepted an unrelated constructor'
  exit 1
fi
echo 'PASS test refuses an unrelated constructor'
