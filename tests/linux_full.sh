#!/usr/bin/env bash
# Linux full verification: self-hosting fixed point + optional selftest.
# Run inside WSL/Linux x86-64. It cd's to the repo root itself.
#
# Prerequisite (run once, on the Windows host, before this script):
#   php -d memory_limit=2048M tests/_build_stage1.php \
#       tests/_stage1_full.php tests/_stage1_linux --target=linux
# (produces the native ELF compiler `tests/_stage1_linux`).
#
#   bash tests/linux_full.sh            # self-hosting fixed point (no PHP needed in WSL)
#   bash tests/linux_full.sh selftest   # also run the 205-case suite (needs host PHP in WSL)
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PHP=${PHP:-php}

if [ ! -f tests/_stage1_linux ]; then
  echo "tests/_stage1_linux not found. Build it on the Windows host first:"
  echo "  php -d memory_limit=2048M tests/_build_stage1.php tests/_stage1_full.php tests/_stage1_linux --target=linux"
  exit 1
fi
chmod +x tests/_stage1_linux

echo "=== 1) Self-hosting fixed point (stage1 -> stage2) ==="
./tests/_stage1_linux --target=linux tests/_stage1_full.php tests/_stage2_linux
echo "    stage2_linux bytes=$(wc -c < tests/_stage2_linux)"

if cmp -s tests/_stage1_linux tests/_stage2_linux; then
  echo "FIXED POINT OK: stage1 == stage2 (byte-identical)"
else
  echo "FIXED POINT MISMATCH (stage1 != stage2)"
  exit 1
fi

echo "=== 2) stage2 -> stage3 (reproducibility) ==="
chmod +x tests/_stage2_linux
./tests/_stage2_linux --target=linux tests/_stage1_full.php tests/_stage3_linux
if cmp -s tests/_stage2_linux tests/_stage3_linux; then
  echo "FIXED POINT OK: stage2 == stage3"
else
  echo "FIXED POINT MISMATCH (stage2 != stage3)"
  exit 1
fi

if [ "${1:-}" = "selftest" ]; then
  echo "=== 3) selftest (ELF backend, needs PHP in WSL) ==="
  "$PHP" tests/selftest.php --target=linux
fi

echo "ALL LINUX CHECKS PASSED"
