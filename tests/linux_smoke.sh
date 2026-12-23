#!/usr/bin/env bash
# Linux smoke test for the AOT compiler's ELF64 backend.
# Run inside WSL/Linux x86-64 from anywhere; it cd's to the repo root itself.
# Requires host PHP (any 8.x) to drive the compiler (bin/aot).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PHP=${PHP:-php}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0

compile() { # $1=php-src-file  $2=out-exe
  "$PHP" bin/aot compile "$1" -o "$2" --target linux >/dev/null
}

check() { # $1=name $2=expected $3=php-body
  local src="$TMP/$1.php" exe="$TMP/$1"
  printf '<?php\n%s\n' "$3" > "$src"
  if ! compile "$src" "$exe"; then echo "FAIL $1 (compile)"; FAIL=$((FAIL+1)); return; fi
  if ! chmod +x "$exe"; then echo "FAIL $1 (chmod)"; FAIL=$((FAIL+1)); return; fi
  local out rc
  out=$("$exe" 2>&1); rc=$?
  if [ "$out" = "$2" ] && [ "$rc" = "0" ]; then echo "PASS $1"; PASS=$((PASS+1));
  else echo "FAIL $1: got '$out' (rc=$rc) want '$2'"; FAIL=$((FAIL+1)); fi
}

# --- basic compute & control flow (deterministic) ---
check echo_int       '42|hello'   'echo 40+2, "|hello";'
check echo_bool      '1|'         'echo 3<5, "|", 5<3;'
check loop           '0123'       '$i=0; while($i<4){ echo $i; $i=$i+1; }'
check array          '3103099'    '$a=[10,20,30]; echo count($a), $a[0], $a[2]; $a[1]=99; echo $a[1];'
check func           '42'         'function add($a,$b){return $a+$b;} echo add(11,31);'
check strpos         '1:4'        '$s="ab\nab\n"; echo strpos($s,"b"), ":", strrpos($s,"b");'
check substr_count   '2'          'echo substr_count("ab\nab\n","\n");'

# --- stage 1: finally must run on normal and exceptional exits ---
check finally_normal '3' '$x=1; try { $x=$x+1; } finally { $x=$x+1; } echo $x;'
check finally_nested '123' 'try { echo "1"; try { echo "2"; } finally { echo "3"; } } finally { echo ""; }'

# --- file I/O via syscalls (openat/read/write/lseek/close) ---
check file_roundtrip 'hello|5|1|' 'file_put_contents("/tmp/aot_fio.txt","hello"); $d=file_get_contents("/tmp/aot_fio.txt"); echo $d,"|",filesize("/tmp/aot_fio.txt"),"|",file_exists("/tmp/aot_fio.txt"),"|",file_exists("/tmp/aot_nope.txt");'

# --- isolate argv/cwd/realpath before the combined regression case ---
check argv_count       '1' 'echo count(argv());'
check argv0_nonempty   '1' 'echo strlen(argv()[0]) > 0;'
check cwd_nonempty     '1' 'echo strlen(getcwd()) > 0;'
check realpath_abs     '1' 'echo realpath("/a/b/../c/./d") === "/a/c/d";'
check realpath_relative '1' 'echo realpath(".") === getcwd();'

# --- argv() / getcwd() (informational: exact values depend on invocation) ---
echo "--- argv / cwd / realpath (informational) ---"
cat > "$TMP/info.php" <<'PHP'
<?php
echo "argv0=", argv()[0], "\n";
echo "cwd=", getcwd(), "\n";
echo "rp_abs=", realpath("/a/b/../c/./d"), "\n";
echo "rp_rel=", realpath("."), "\n";
PHP
if ! compile "$TMP/info.php" "$TMP/info"; then
  echo "FAIL argv_cwd_realpath (compile)"
  FAIL=$((FAIL+1))
else
  if ! chmod +x "$TMP/info"; then
    echo "FAIL argv_cwd_realpath (chmod)"
    FAIL=$((FAIL+1))
  elif ! "$TMP/info" >"$TMP/info.out" 2>&1; then
    echo "FAIL argv_cwd_realpath (execution)"
    FAIL=$((FAIL+1))
  else
    cat "$TMP/info.out"
  fi
fi

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = "0" ]
