cmake_minimum_required(VERSION 3.16)
project(ecdsa_nonce_recovery LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Find dependencies
find_package(PkgConfig REQUIRED)
pkg_check_modules(GMP REQUIRED gmp)
pkg_check_modules(GMPXX REQUIRED gmpxx)
pkg_check_modules(FPLLL REQUIRED fplll)
pkg_check_modules(SECP256K1 REQUIRED libsecp256k1)
find_package(Threads REQUIRED)

# Strict warnings, applied uniformly to every first-party target. Previously
# only the CLI executable had these; the core library and the tests now get
# them too, so a warning regression can't hide in code the CLI doesn't compile.
set(ECDSA_WARNINGS -Wall -Wextra -Wpedantic)

# ---------------------------------------------------------------------------
# Core library: the single shared implementation of the recovery pipeline.
# The CLI and the unit tests both link this instead of each re-listing a
# hand-picked subset of sources (which drifted -- e.g. unit_tests used to omit
# parser.cpp). PUBLIC usage requirements propagate include dirs + link libs to
# anything that links the core.
# ---------------------------------------------------------------------------
add_library(ecdsa_recovery_core STATIC
    src/parser.cpp
    src/pair_computation.cpp
    src/bias_profiler.cpp
    src/lattice_solver.cpp
    src/recovery_engine.cpp
    src/telemetry.cpp
    src/verifier.cpp
    src/utils.cpp
    src/ec.cpp
    src/sieve_estimator.cpp
    src/sieve_config.cpp
    src/last_resort.cpp
    src/fork_pool.cpp
    src/route_planner.cpp
)

target_include_directories(ecdsa_recovery_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${GMP_INCLUDE_DIRS}
    ${GMPXX_INCLUDE_DIRS}
    ${FPLLL_INCLUDE_DIRS}
    ${SECP256K1_INCLUDE_DIRS}
)

target_link_libraries(ecdsa_recovery_core PUBLIC
    ${GMP_LIBRARIES}
    ${GMPXX_LIBRARIES}
    ${FPLLL_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)

target_compile_options(ecdsa_recovery_core PRIVATE
    ${ECDSA_WARNINGS}
    ${GMP_CFLAGS_OTHER}
    ${FPLLL_CFLAGS_OTHER}
)

# ---------------------------------------------------------------------------
# CLI executable
# ---------------------------------------------------------------------------
add_executable(ecdsa_nonce_recovery src/main.cpp)
target_link_libraries(ecdsa_nonce_recovery PRIVATE ecdsa_recovery_core)
target_compile_options(ecdsa_nonce_recovery PRIVATE ${ECDSA_WARNINGS})

# ---------------------------------------------------------------------------
# Predicate shim: a shared library exposing the tool's secp256k1 pubkey check
# (bazooka_predicate) to the external g6k sieve worker via cffi. Links no
# lattice/sieve code. The static core must be PIC to link into a shared object.
# ---------------------------------------------------------------------------
set_property(TARGET ecdsa_recovery_core PROPERTY POSITION_INDEPENDENT_CODE ON)
add_library(bazooka_predicate SHARED src/predicate_shim.cpp)
target_link_libraries(bazooka_predicate PRIVATE ecdsa_recovery_core)
target_compile_options(bazooka_predicate PRIVATE ${ECDSA_WARNINGS})

# ---------------------------------------------------------------------------
# Standalone fplll sanity test (depends only on fplll/gmp, not the core lib)
# ---------------------------------------------------------------------------
add_executable(fplll_sanity_test tests/fplll_sanity.cpp)
target_include_directories(fplll_sanity_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${FPLLL_INCLUDE_DIRS}
    ${GMP_INCLUDE_DIRS}
)
target_link_libraries(fplll_sanity_test PRIVATE
    ${FPLLL_LIBRARIES}
    ${GMP_LIBRARIES}
    ${GMPXX_LIBRARIES}
)

# ---------------------------------------------------------------------------
# Fast, isolated unit tests -- link the SAME core library as the CLI, so the
# tests exercise exactly the code that ships (no separate source list to drift).
# ---------------------------------------------------------------------------
add_executable(unit_tests tests/unit_tests.cpp)
target_link_libraries(unit_tests PRIVATE ecdsa_recovery_core)
target_compile_options(unit_tests PRIVATE ${ECDSA_WARNINGS})

# Differential-test shim: prints d*G via this project's secp256k1 for the
# Python driver to compare against the trusted `ecdsa` library.
add_executable(ecc_diff_tool tests/ecc_diff_tool.cpp)
target_link_libraries(ecc_diff_tool PRIVATE ecdsa_recovery_core)
target_compile_options(ecc_diff_tool PRIVATE ${ECDSA_WARNINGS})

# Install
install(TARGETS ecdsa_nonce_recovery DESTINATION bin)

# For testing convenience
enable_testing()
add_test(NAME unit_tests COMMAND unit_tests)
# Raised from 30s: the Tier 2.7 route-characterization test adds several real
# in-process recovery runs (known-LSB + modulo LLL, LCG, budget-bounded
# failure paths). After the lazy-g6k-probe fix the warm suite is ~20-25s, but a
# cold run has been seen near 30s, so 120s keeps a comfortable margin on a
# loaded/cold box while still catching a genuine hang.
set_tests_properties(unit_tests PROPERTIES TIMEOUT 120)
add_test(NAME fplll_sanity COMMAND fplll_sanity_test)

add_test(
    NAME cli_validation
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_validation_test.sh
            $<TARGET_FILE:ecdsa_nonce_recovery>
)

# Differential ECC test vs the trusted `ecdsa` Python library. Skips itself
# (exit 0) if that library isn't installed, so it never blocks a build that
# lacks the optional test dependency.
add_test(NAME ecc_differential
    COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/ecc_differential_test.py
            $<TARGET_FILE:ecc_diff_tool>)
set_tests_properties(ecc_differential PROPERTIES TIMEOUT 180)

# True end-to-end integration test: generates real biased/unbiased signature
# data with known ground truth, runs the actual compiled binary, and checks
# the reported recovery against that ground truth. See tests/e2e_recovery_test.sh
# for why this replaces trusting a component-level self-test.
add_test(
    NAME e2e_recovery
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e_recovery_test.sh
            $<TARGET_FILE:ecdsa_nonce_recovery>
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate_mock_signatures.py
)
set_tests_properties(e2e_recovery PROPERTIES TIMEOUT 600)

# Python fixtures package: TDD suite for the labeled corpus generator. The
# run_fixtures_tests.py wrapper exits 77 (SKIP_RETURN_CODE) when pytest or the
# `ecdsa` module is unavailable, so a box without the optional deps SKIPs rather
# than FAILs -- mirroring ecc_differential's graceful self-skip. BAZOOKA_BINARY
# lets the cross-parse test invoke the freshly built CLI; that test additionally
# self-skips when the binary is unset/missing.
add_test(
    NAME fixtures_tests
    COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/run_fixtures_tests.py
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/scripts
)
set_tests_properties(fixtures_tests PROPERTIES
    # Raised from 300s: the Tier 1.3 RANSAC e2e adds ~300s of real recovery
    # (noise5/noise10 recover through the full AUTO fallback; heavy-noise negative
    # check is bounded). The suite exercises actual lattice recoveries, so it is
    # legitimately slow -- thoroughness over speed.
    TIMEOUT 720
    SKIP_RETURN_CODE 77
    ENVIRONMENT "BAZOOKA_BINARY=$<TARGET_FILE:ecdsa_nonce_recovery>"
)
