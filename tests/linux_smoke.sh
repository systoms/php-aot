#!/usr/bin/env bash
# Linux smoke test for the AOT compiler's ELF64 backend.
# Run inside WSL (or any Linux x86-64) from the repo root:
#   bash tests/linux_smoke.sh
set -euo pipefail
cd "$(dirname "$0")/.."

cat > /tmp/_aot_hello.php <<'PHP'
<?php
echo "hello from AOT|", (6*7), "|", 3 < 5, "\n";
PHP

# Host PHP builds a static ELF64 executable (no libc / no loader).
php bin/aot compile /tmp/_aot_hello.php -o /tmp/_aot_hello --target linux

echo "--- running ELF ---"
chmod +x /tmp/_aot_hello
/tmp/_aot_hello
echo "exit=$?"
