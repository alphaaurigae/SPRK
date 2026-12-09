#!/usr/bin/env bash
set -euo pipefail
. bash/shared/default.sh
check_workdir

CMAKE_EXTRA=("$@")
TEST_TARGETS=(test_client_state test_timers)

print_status "ASan/UBSan/LSan build + ctest"
cmake -S . -B build "${CMAKE_EXTRA[@]}" -DBUILD_TESTS=ON
cmake --build build --target "${TEST_TARGETS[@]}" -- -j"$(nproc)"
ctest --test-dir build --output-on-failure

print_status "ThreadSanitizer build + ctest"
cmake -S . -B build_tsan "${CMAKE_EXTRA[@]}" -DBUILD_TESTS=ON -DENABLE_TSAN=ON \
	-DSPRK_BIN_DIR="$ROOT_DIR/bin_tsan" -DBUILD_client=OFF -DBUILD_server=OFF -DBUILD_user_keygen=OFF
cmake --build build_tsan --target "${TEST_TARGETS[@]}" -- -j"$(nproc)"
ctest --test-dir build_tsan --output-on-failure

print_success "ALL UNIT TESTS PASS (ASan/UBSan/LSan + TSan)"
