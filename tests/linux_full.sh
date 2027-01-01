#!/usr/bin/env bash
# Linux full verification: self-hosting fixed point + optional selftest.
# Run inside WSL/Linux x86-64. It cd's to the repo root itself.
#
# Prerequisite (run once, on the Windows host, before this script):
#   php -d memory_limit=2048M bin/aot compile \
#       tests/_stage1_full.php -o tests/_stage1_linux --target linux
#
#   bash tests/linux_full.sh               # self-hosting fixed point (no PHP needed in WSL)
#   bash tests/linux_full.sh selftest      # also run the suite (needs PHP in WSL)
#   bash tests/linux_full.sh selftest-only # skip fixed point, run only the suite
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1

PHP=${PHP:-php}
MODE=${1:-}
if [[ $# -gt 1 || ( -n "$MODE" && "$MODE" != "selftest" && "$MODE" != "selftest-only" ) ]]; then
  echo "Usage: $0 [selftest|selftest-only]" >&2
  exit 2
fi

on_error() {
  local rc=$?
  echo "ERROR: linux_full.sh failed at line ${BASH_LINENO[0]:-unknown} (exit $rc)" >&2
  exit "$rc"
}
trap on_error ERR

STAGE1=tests/_stage1_linux
STAGE2=tests/_stage2_linux
STAGE3=tests/_stage3_linux

if [[ "$MODE" != "selftest-only" ]]; then
  if [[ ! -s "$STAGE1" ]]; then
    echo "$STAGE1 not found or empty. Build it on the Windows host first:" >&2
    echo "  php -d memory_limit=2048M bin/aot compile tests/_stage1_full.php -o $STAGE1 --target linux" >&2
    exit 1
  fi
  if [[ ! -x "$STAGE1" ]]; then
    chmod +x "$STAGE1"
  fi

  # Never allow stale outputs from an earlier run to participate in verification.
  rm -f "$STAGE2" "$STAGE3"

  SOURCE="$PWD/tests/_stage1_full.php"
fi

run_compiler() {
  local compiler=$1 output=$2 label=$3
  local started=$SECONDS
  local -a compiler_args=(--target=linux)
  if [[ "${AOT_COMPILE_TIMINGS:-0}" == "1" ]]; then
    compiler_args+=(--timings)
  fi
  echo "    building $label"
  local -a cmd_prefix=()
  if command -v timeout >/dev/null 2>&1; then
    cmd_prefix=(timeout 600)
  fi
  # Run normally first: starting every successful self-host compile under
  # gdb adds debugger overhead to the hottest CI path. Re-run only native
  # crashes under gdb so failures still include an actionable backtrace.
  if "${cmd_prefix[@]}" "$compiler" "${compiler_args[@]}" "$SOURCE" "$output"; then
    :
  else
    local rc=$?
    if [[ "${AOT_GDB_ON_CRASH:-0}" == "1" ]] \
      && [[ "$rc" -eq 139 || "$rc" -eq 134 ]] \
      && command -v gdb >/dev/null 2>&1; then
      echo "Native compiler exited with $rc; rerunning under gdb for a backtrace" >&2
      "${cmd_prefix[@]}" gdb --quiet --batch \
        -ex "set pagination off" \
        -ex "set confirm off" \
        -ex 'define hook-stop' \
        -ex 'info registers' \
        -ex 'x/24i $pc-48' \
        -ex 'x/24gx $rsp-64' \
        -ex 'x/16gx $rbp-64' \
        -ex end \
        -ex run \
        -ex "thread apply all bt full" \
        --args "$compiler" "${compiler_args[@]}" "$SOURCE" "$output" || true
    fi
    return "$rc"
  fi
  if [[ ! -s "$output" ]]; then
    echo "ERROR: $label was not produced or is empty: $output" >&2
    return 1
  fi
  chmod +x "$output"
  echo "    $label elapsed_seconds=$((SECONDS - started))"
}

if [[ "$MODE" != "selftest-only" ]]; then
  echo "=== 1) Self-hosting fixed point (stage1 -> stage2) ==="
  run_compiler "./$STAGE1" "$STAGE2" "stage2_linux"
  echo "    stage2_linux bytes=$(wc -c < "$STAGE2")"
  if ! cmp -s "$STAGE1" "$STAGE2"; then
    echo "FIXED POINT MISMATCH (stage1 != stage2)" >&2
    echo "stage1 bytes=$(wc -c < "$STAGE1") sha256=$(sha256sum "$STAGE1" | cut -d' ' -f1)" >&2
    echo "stage2 bytes=$(wc -c < "$STAGE2") sha256=$(sha256sum "$STAGE2" | cut -d' ' -f1)" >&2
    echo "first differing byte positions (1-based):" >&2
    cmp -l "$STAGE1" "$STAGE2" | head -n 12 >&2 || true

    # Capture diagnostics that the compiler actually emits when AOT_DEBUG_TRACE
    # is enabled. Keep the normal successful fixed-point path quiet and fast.
    trace_output="${STAGE2}.trace"
    trace_log="${STAGE2}.trace.log"
    rm -f "$trace_output" "$trace_log"
    if AOT_DEBUG_TRACE=1 "./$STAGE1" --target=linux "$SOURCE" "$trace_output" >"$trace_log" 2>&1; then
      if ! grep -E 'AOT_RUNTIME_INJECTION|RUNTIME_HEREDOC_TOKEN' "$trace_log" | head -n 160 >&2; then
        echo "No recognized AOT_DEBUG_TRACE markers; final diagnostic compiler output:" >&2
        tail -n 100 "$trace_log" >&2 || true
      fi
    else
      echo "Self-host diagnostic compile failed; final trace output:" >&2
      tail -n 100 "$trace_log" >&2 || true
    fi
    # Re-run the host PHP compiler with detailed data-label tracing. This
    # records stage1 code/data sizes and label checkpoints for comparison with
    # the native stage1 -> stage2 trace above. Only runs on a real mismatch.
    host_trace_log="${STAGE1}.host.trace.log"
    host_trace_output="${STAGE1}.host-debug"
    if command -v "$PHP" >/dev/null 2>&1; then
      if AOT_DEBUG_TRACE=1 "$PHP" -d memory_limit=2048M bin/aot compile "$SOURCE" -o "$host_trace_output" --target=linux >"$host_trace_log" 2>&1; then
        grep -E '^(AOT_TRACE |AOT_DATA_CHECKPOINT:)' "$host_trace_log" | tail -n 16 >&2 || true
      else
        echo "Host PHP diagnostic compile failed; final output:" >&2
        tail -n 80 "$host_trace_log" >&2 || true
      fi
      rm -f "$host_trace_output"
    else
      echo "PHP unavailable; skipped host-side layout diagnostics" >&2
    fi
    # Preserve stage1/stage2 binaries and both diagnostic traces for CI artifact upload.
    exit 1
  fi
  echo "FIXED POINT OK: stage1 == stage2 (byte-identical)"

  echo "=== 2) stage2 -> stage3 (reproducibility) ==="
  run_compiler "./$STAGE2" "$STAGE3" "stage3_linux"
  if ! cmp -s "$STAGE2" "$STAGE3"; then
    echo "FIXED POINT MISMATCH (stage2 != stage3)" >&2
    exit 1
  fi
  echo "FIXED POINT OK: stage2 == stage3 (byte-identical)"
fi

if [[ "$MODE" == "selftest" || "$MODE" == "selftest-only" ]]; then
  echo "=== 3) selftest (ELF backend, needs PHP in WSL) ==="
  if ! command -v "$PHP" >/dev/null 2>&1; then
    echo "ERROR: PHP executable not found: $PHP" >&2
    exit 127
  fi
  # Keep the PE and ELF self-test shard counts aligned. Sixteen workers expose
  # independent fixture compiles to the runner's scheduler; override when needed.
  shard_count=${AOT_SELFTEST_SHARDS:-16}
  if [[ ! "$shard_count" =~ ^[1-9][0-9]*$ ]] || (( shard_count > 16 )); then
    echo "ERROR: AOT_SELFTEST_SHARDS must be an integer between 1 and 16" >&2
    exit 2
  fi
  logs=$(mktemp -d)
  pids=()
  failed=0
  selftest_started=$SECONDS
  echo "Running Linux self-tests with $shard_count parallel shards"
  for ((i = 0; i < shard_count; i++)); do
    if command -v timeout >/dev/null 2>&1; then
      timeout 300 "$PHP" tests/selftest.php --target=linux "--shard=$i/$shard_count" >"$logs/shard-$i.stdout" 2>"$logs/shard-$i.stderr" &
    else
      "$PHP" tests/selftest.php --target=linux "--shard=$i/$shard_count" >"$logs/shard-$i.stdout" 2>"$logs/shard-$i.stderr" &
    fi
    pids+=( "$!" )
  done
  for ((i = 0; i < shard_count; i++)); do
    if wait "${pids[$i]}"; then
      rc=0
    else
      rc=$?
      failed=1
    fi
    echo "=== Linux self-test shard $((i + 1))/$shard_count (exit $rc) ==="
    cat "$logs/shard-$i.stdout"
    cat "$logs/shard-$i.stderr" >&2
  done
  rm -rf "$logs"
  echo "    selftest elapsed_seconds=$((SECONDS - selftest_started))"
  if (( failed != 0 )); then
    echo "ERROR: one or more Linux self-test shards failed" >&2
    exit 1
  fi
fi

echo "ALL LINUX CHECKS PASSED"
