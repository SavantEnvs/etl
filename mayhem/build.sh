#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# ETL is header-only: there is no library to build. Each harness includes the headers it fuzzes, so
# compiling the harness with $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS instruments the
# ETL code it reaches (sanitizers + SanCov coverage).
# mayhem/harnesses/etl_profile.h (picked up by ETL's platform.h via __has_include) selects the
# configuration: errors throw etl::exception, index/push/pop checks on.
TARGETS="fuzz_format fuzz_to_arithmetic fuzz_base64 fuzz_bit_stream fuzz_bitset fuzz_byte_stream
         fuzz_string fuzz_bip_buffer fuzz_sequence fuzz_associative fuzz_histogram"
FUZZ_CXXFLAGS="-std=c++17 -I$SRC/mayhem/harnesses -I$SRC/include"

# 2) Each harness twice: the libFuzzer binary and the run-once standalone reproducer.
OBJ=$(mktemp -d)
trap 'rm -rf "$OBJ"' EXIT
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
# shellcheck disable=SC2086
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OBJ/lsan_off.o"
build_one() {
  t="$1"
  # The harness object holds all the fuzzed ETL code (header-only), so it carries the SanCov
  # instrumentation: -fsanitize=fuzzer-no-link, always (also with an empty $SANITIZER_FLAGS).
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS $FUZZ_CXXFLAGS -c "$SRC/mayhem/harnesses/$t.cpp" -o "$OBJ/$t.o"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$t.o" "$OBJ/lsan_off.o" -o "$SRC/$t"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ/$t.o" "$OBJ/lsan_off.o" -o "$SRC/$t-standalone"
}
export -f build_one
export OBJ FUZZ_CXXFLAGS
# shellcheck disable=SC2086
printf '%s\n' $TARGETS | xargs -P "$MAYHEM_JOBS" -I{} bash -c 'build_one "$1"' _ {}
for t in $TARGETS; do [ -x "$SRC/$t" ] && [ -x "$SRC/$t-standalone" ] || { echo "missing $t" >&2; exit 1; }; done

# 3) Upstream's own UnitTest++ suite, restricted to the test files for the headers fuzzed above,
#    with normal flags (upstream's test/CMakeLists.txt defines ETL_DEBUG and uses test/etl_profile.h).
#    test.sh runs mayhem/build-tests/etl_tests.
TB="$SRC/mayhem/build-tests"
mkdir -p "$TB"
TEST_SRCS="test/main.cpp $(ls test/UnitTest++/*.cpp test/UnitTest++/Posix/*.cpp)
  test/test_format.cpp test/test_to_arithmetic.cpp
  test/test_base64_RFC2152_decoder.cpp test/test_base64_RFC3501_decoder.cpp
  test/test_base64_RFC4648_decoder_with_no_padding.cpp test/test_base64_RFC4648_decoder_with_padding.cpp
  test/test_base64_RFC4648_URL_decoder_with_no_padding.cpp test/test_base64_RFC4648_URL_decoder_with_padding.cpp
  test/test_base64_RFC4648_encoder_with_padding.cpp
  test/test_bit_stream_reader_big_endian.cpp test/test_bit_stream_reader_little_endian.cpp
  test/test_bit_stream_writer_big_endian.cpp test/test_bit_stream_writer_little_endian.cpp
  test/test_bitset_new_explicit_single_element_type.cpp test/test_bitset_new_default_element_type.cpp
  test/test_byte_stream.cpp test/test_string_char.cpp test/test_string_utilities.cpp
  test/test_bip_buffer_spsc_atomic.cpp test/test_vector.cpp test/test_deque.cpp test/test_list.cpp
  test/test_forward_list.cpp test/test_circular_buffer.cpp test/test_map.cpp test/test_multimap.cpp
  test/test_set.cpp test/test_flat_map.cpp test/test_unordered_map.cpp test/test_priority_queue.cpp
  test/test_histogram.cpp"
export TB COVERAGE_FLAGS
compile_test() {
  o="$TB/$(echo "$1" | tr '/' '_').o"
  # shellcheck disable=SC2086
  $CXX -std=c++20 -O1 -DETL_DEBUG $COVERAGE_FLAGS -I"$SRC/test" -I"$SRC/include" -c "$SRC/$1" -o "$o"
}
export -f compile_test
# shellcheck disable=SC2086
printf '%s\n' $TEST_SRCS | xargs -P "$MAYHEM_JOBS" -I{} bash -c 'compile_test "$1"' _ {}
# shellcheck disable=SC2086
$CXX $COVERAGE_FLAGS "$TB"/*.o -o "$TB/etl_tests"
