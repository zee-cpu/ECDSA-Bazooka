// Fast, isolated unit tests for the pieces of this codebase whose
// correctness doesn't require a full (slow) end-to-end recovery run to
// check. These are meant to catch a regression in seconds, not five
// minutes -- e.g. a subtle sign error in the pivot-elimination algebra,
// or the exact padding bug that once made every PubKey verification
// silently fail. See tests/e2e_recovery_test.sh for the complementary
// full-pipeline coverage.
#include "types.h"
#include "utils.h"
#include "ec.h"
#include "verifier.h"
#include "lattice_solver.h"
#include "parser.h"
#include "pair_computation.h"
#include "recovery_engine.h"
#include "sieve_estimator.h"
#include "sieve_config.h"
#include "last_resort.h"
#include "fork_pool.h"
#include <iostream>
#include <cmath>
#include <random>
#include <thread>
#include <chrono>
#include <type_traits>
#include <vector>
#include <algorithm>
#include <unistd.h>
#include <sys/wait.h>

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const std::string& desc) {
    g_checks++;
    if (cond) {
        std::cout << "  [PASS] " << desc << "\n";
    } else {
        std::cout << "  [FAIL] " << desc << "\n";
        g_failures++;
    }
}

void check_close(double actual, double expected, double tol, const std::string& desc) {
    check(std::abs(actual - expected) < tol,
          desc + " (actual=" + std::to_string(actual) + ", expected=" + std::to_string(expected) + ")");
}

// ---------------------------------------------------------------------
// utils::poisson_upper_tail: check against hand-computable reference
// values (small enough lambda/k to verify by direct combinatorics).
// ---------------------------------------------------------------------
void test_poisson_upper_tail() {
    std::cout << "-- utils::poisson_upper_tail --\n";

    check_close(utils::poisson_upper_tail(0, 5.0), 1.0, 1e-9, "P(X>=0)=1");
    check_close(utils::poisson_upper_tail(1, 0.0), 0.0, 1e-9, "lambda=0 => P(X>=1)=0");
    check_close(utils::poisson_upper_tail(1, 1.0), 1.0 - std::exp(-1.0), 1e-9, "Poisson(1) P(X>=1)");
    check_close(utils::poisson_upper_tail(5, 5.0), 0.5595, 5e-4, "Poisson(5) P(X>=5) matches reference");

    double prev = 1.1;
    bool monotone = true;
    for (int k = 0; k <= 20; ++k) {
        double p = utils::poisson_upper_tail(k, 5.0);
        if (p > prev) monotone = false;
        prev = p;
    }
    check(monotone, "P(X>=k) is non-increasing in k");

    check_close(utils::poisson_upper_tail(1, 1e-6), 1e-6, 1e-9,
                "tiny-lambda regime doesn't blow up (this is what the old z-score test got wrong)");
}

// ---------------------------------------------------------------------
// LSB transform exactness: construct a synthetic (w, x) pair directly
// from a known d and a k that's an exact multiple of 2^b, and confirm
// the transform + a single back-substitution recovers d exactly --
// without needing any lattice reduction at all.
// ---------------------------------------------------------------------
void test_lsb_transform_exactness() {
    std::cout << "-- utils::transform_pairs_lsb --\n";

    mpz N = SECP256K1_N;
    std::mt19937_64 rng(12345);
    std::uniform_int_distribution<uint64_t> dist;

    mpz d = 0;
    while (d == 0) d = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128) + (mpz(dist(rng)) << 64) + dist(rng)) % N;

    int b = 20;
    mpz k_high = (mpz(dist(rng)) << 64) + dist(rng);
    mpz k = (k_high % (N >> b)) * (mpz(1) << b); // exact multiple of 2^b

    mpz x = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128) + (mpz(dist(rng)) << 64) + dist(rng)) % N;
    if (x == 0) x = 1;

    mpz w = (k - utils::mod_mul(x, d, N)) % N;
    if (w < 0) w += N;

    Pair p{w, x};
    auto transformed = utils::transform_pairs_lsb({p}, b);
    check(transformed.size() == 1, "transform preserves pair count");

    mpz k_prime_expected = k / (mpz(1) << b);
    mpz k_prime_actual = utils::mod_add(transformed[0].w, utils::mod_mul(transformed[0].x, d, N), N);
    check(k_prime_actual == k_prime_expected, "transformed k' equals exact k/2^b, no wraparound noise");

    mpz x0inv = utils::mod_inverse(transformed[0].x, N);
    mpz d_recovered = utils::mod_mul((k_prime_actual - transformed[0].w + N) % N, x0inv, N);
    check(d_recovered == d, "back-substitution from transformed pivot recovers original d exactly");
}

// ---------------------------------------------------------------------
// Pivot-elimination algebra: construct several synthetic (w, x) pairs
// from a known d and known k's, and verify the derived a_i, t_i satisfy
// k_i = a_i*k_0 + t_i (mod N) exactly -- pure modular arithmetic, no
// lattice reduction, isolating the algebra from the LLL step entirely.
// ---------------------------------------------------------------------
void test_pivot_elimination_algebra() {
    std::cout << "-- pivot-elimination algebra (k_i = a_i*k_0 + t_i mod N) --\n";

    mpz N = SECP256K1_N;
    std::mt19937_64 rng(999);
    std::uniform_int_distribution<uint64_t> dist;

    auto rand_mpz = [&]() -> mpz {
        mpz v = (mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128) + (mpz(dist(rng)) << 64) + dist(rng);
        return mpz(v % N);
    };
    check((std::is_same_v<decltype(rand_mpz()), mpz>),
          "random scalar helper returns an owning mpz value");

    mpz d = rand_mpz();
    if (d == 0) d = 1;

    const int m = 5;
    std::vector<mpz> w(m), x(m), k(m);
    for (int i = 0; i < m; ++i) {
        x[i] = rand_mpz();
        if (x[i] == 0) x[i] = 1;
        k[i] = rand_mpz();
        w[i] = (k[i] - utils::mod_mul(x[i], d, N)) % N;
        if (w[i] < 0) w[i] += N;
    }

    mpz x0inv = utils::mod_inverse(x[0], N);
    bool all_hold = true;
    for (int i = 1; i < m; ++i) {
        mpz a_i = utils::mod_mul(x[i], x0inv, N);
        mpz aw0 = utils::mod_mul(a_i, w[0], N);
        mpz t_i = (w[i] - aw0) % N;
        if (t_i < 0) t_i += N;

        mpz rhs = utils::mod_add(utils::mod_mul(a_i, k[0], N), t_i, N);
        if (rhs != k[i]) all_hold = false;
    }
    check(all_hold, "k_i = a_i*k_0 + t_i (mod N) holds exactly for all derived pairs");
}

// ---------------------------------------------------------------------
// PubKey round-trip: the exact bug class that once made every PubKey
// verification silently fail (GMP's get_str never prints insignificant
// leading zero hex digits). Test across enough random keys, and
// specifically flag cases where X itself starts with a zero byte too.
// ---------------------------------------------------------------------
void test_pubkey_roundtrip() {
    std::cout << "-- secp256k1 pubkey round-trip (padding fix regression check) --\n";

    std::mt19937_64 rng(42);
    std::uniform_int_distribution<uint64_t> dist;

    int mismatches = 0;
    const int trials = 200;
    for (int t = 0; t < trials; ++t) {
        mpz d = 0;
        while (d == 0) d = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128) + (mpz(dist(rng)) << 64) + dist(rng)) % SECP256K1_N;
        mpz pubkey = utils::compute_pubkey(d);
        if (!utils::verify_pubkey(d, pubkey)) mismatches++;
    }
    check(mismatches == 0, "compute_pubkey -> verify_pubkey round-trips for " + std::to_string(trials) + " random keys");

    // The marker byte is 0x04 -- nibble sequence '0','4'. GMP's get_str
    // strips the leading '0', but the '4' right after it is fixed and
    // non-zero, so it always anchors the start of the significant-digit
    // sequence; everything after it (including X's own zero-padded high
    // nibbles from point_to_pubkey's explicit padding) is now *interior*,
    // and interior zeros are never stripped. So exactly one hex digit is
    // always missing -- never more, regardless of X or Y's value -- which
    // is exactly what pubkey_to_point's left-pad-to-130-chars fix handles.
    // This asserts that's still true (a second digit vanishing would mean
    // something changed in point_to_pubkey's padding).
    bool always_129 = true;
    for (int t = 0; t < 500; ++t) {
        mpz d = 0;
        while (d == 0) d = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128) + (mpz(dist(rng)) << 64) + dist(rng)) % SECP256K1_N;
        mpz pubkey = utils::compute_pubkey(d);
        if (utils::mpz_to_hex(pubkey).size() != 129) always_129 = false;
    }
    check(always_129, "marker byte always strips to exactly 129 hex chars (never more) -- confirms the padding fix's assumption");
}

// ---------------------------------------------------------------------
// Genuine ECDSA verification: construct a real, valid synthetic
// signature from a known d, and confirm verify_ecdsa_equation accepts
// the correct d and rejects a wrong one -- a regression guard against
// the old tautological check, which accepted *any* d unconditionally.
// ---------------------------------------------------------------------
void test_ecdsa_equation_verification() {
    std::cout << "-- Verifier::verify_ecdsa_equation --\n";

    mpz N = SECP256K1_N;
    std::mt19937_64 rng(7);
    std::uniform_int_distribution<uint64_t> dist;
    auto rand_scalar = [&]() {
        mpz v = 0;
        while (v == 0) v = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128) + (mpz(dist(rng)) << 64) + dist(rng)) % N;
        return v;
    };

    mpz d = rand_scalar();
    mpz k = rand_scalar();
    mpz z = rand_scalar();

    secp256k1::Point R = secp256k1::scalar_mult(k, secp256k1::G);
    mpz r = R.x % N;
    mpz kinv = utils::mod_inverse(k, N);
    mpz s = utils::mod_mul(kinv, utils::mod_add(z, utils::mod_mul(r, d, N), N), N);

    check(Verifier::verify_ecdsa_equation(d, r, s, z), "correct d passes genuine ECDSA verification");

    mpz wrong_d = rand_scalar();
    check(!Verifier::verify_ecdsa_equation(wrong_d, r, s, z),
          "wrong d is rejected (regression guard vs. the old tautological check)");

    check(!Verifier::verify_ecdsa_equation(d, mpz(0), s, z), "r=0 rejected");
    check(!Verifier::verify_ecdsa_equation(d, r, mpz(0), z), "s=0 rejected");
}

// ---------------------------------------------------------------------
// Lattice basis construction: dimension formula and edge-case handling,
// without running the (slow) LLL reduction itself.
// ---------------------------------------------------------------------
void test_lattice_basis_construction() {
    std::cout << "-- LatticeSolver::build_boneh_venkatesan_basis --\n";

    mpz N = SECP256K1_N;
    std::mt19937_64 rng(123);
    std::uniform_int_distribution<uint64_t> dist;
    auto rand_mpz = [&]() {
        mpz v = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128) + (mpz(dist(rng)) << 64) + dist(rng)) % N;
        return v == 0 ? mpz(1) : v;
    };

    std::vector<Pair> too_few = {{rand_mpz(), rand_mpz()}, {rand_mpz(), rand_mpz()}};
    fplll::ZZ_mat<mpz_t> basis_fail;
    mpz scaling_fail;
    check(!LatticeSolver::build_boneh_venkatesan_basis(too_few, 12, basis_fail, scaling_fail),
          "too few pairs (m<4) correctly rejected");

    int m = 40;
    std::vector<Pair> pairs;
    for (int i = 0; i < m; ++i) pairs.push_back({rand_mpz(), rand_mpz()});

    fplll::ZZ_mat<mpz_t> basis;
    mpz scaling;
    bool ok = LatticeSolver::build_boneh_venkatesan_basis(pairs, 12, basis, scaling);
    check(ok, "basis construction succeeds for m=40 pairs");
    check(basis.get_rows() == m + 1, "dimension is exactly m+1 (n=m-1 residual dims + k0 dim + embedding dim)");
    check(basis.get_cols() == m + 1, "basis is square");
}

// ---------------------------------------------------------------------
// Norm-ordered harvest (Tier 1.1a Task 1): synthesizes a genuine, strongly
// MSB-biased HNP instance directly in HNP space -- k_i = w_i + x_i*d (mod N)
// holds by construction -- so reduce_and_extract must recover the exact d
// and record a valid norm-rank via the uncapped pubkey path.
// ---------------------------------------------------------------------
// Scope note: these tests use strong L=16 bias, where the key-encoding vector
// is b_0 (norm-rank 0) -- M1 measured max rank 0 across the whole FAST corpus.
// They prove recovery + determinism + rank telemetry, NOT the specific defect
// norm-ordering fixes (a short vector buried past the cap in *basis* order at
// weak-bias/high dim). That regime is not reproducible through this entry
// point: reduce_and_extract runs the reduction itself before harvesting, so a
// pre-baked adversarial post-reduction basis can't be injected -- after LLL,
// b_0 genuinely is shortest. The fix rests on code inspection + M1's
// does-not-regress evidence; see the design's testability tradeoff.
void test_norm_ordered_harvest() {
    std::cout << "-- LatticeSolver::reduce_and_extract norm-ordered harvest --\n";
    mpz N = SECP256K1_N;
    std::mt19937_64 rng(20260721);
    std::uniform_int_distribution<uint64_t> dist;
    auto rand_mpz = [&]() {
        mpz v = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128)
                 + (mpz(dist(rng)) << 64) + dist(rng)) % N;
        return v == 0 ? mpz(1) : v;
    };

    // Strong MSB bias (L=16) resolves under plain LLL. m=30 -> dim=31.
    const int L = 16, m = 30;
    mpz d = rand_mpz();
    mpz pubkey = utils::compute_pubkey(d);

    std::vector<Pair> pairs;
    for (int i = 0; i < m; ++i) {
        mpz x = rand_mpz();
        mpz k = rand_mpz() >> L;                 // top L bits zero
        mpz xd = utils::mod_mul(x, d, N);
        mpz w = (k - xd) % N; if (w < 0) w += N; // k = w + x*d (mod N)
        pairs.push_back({w, x});
    }

    fplll::ZZ_mat<mpz_t> basis; mpz scaling;
    bool built = LatticeSolver::build_boneh_venkatesan_basis(pairs, L, basis, scaling);
    check(built, "norm-harvest: basis built");

    Telemetry tel;
    auto got = LatticeSolver::reduce_and_extract(basis, pairs, &tel, 0, pubkey);
    check(got.has_value() && *got == d, "norm-harvest: recovers exact d via pubkey path");
    check(tel.verified_row_norm_rank >= 0
          && tel.verified_row_norm_rank < static_cast<int>(basis.get_rows()),
          "norm-harvest: verified_row_norm_rank recorded within [0, dim)");

    // Determinism (invariant 4): identical inputs -> identical result.
    fplll::ZZ_mat<mpz_t> basis2; mpz scaling2;
    LatticeSolver::build_boneh_venkatesan_basis(pairs, L, basis2, scaling2);
    Telemetry tel2;
    auto got2 = LatticeSolver::reduce_and_extract(basis2, pairs, &tel2, 0, pubkey);
    check(got2.has_value() && *got2 == *got, "norm-harvest: deterministic across identical calls");
}

// ---------------------------------------------------------------------
// Tier 1.2a: shared-prefix nonce reuse. A group of signatures whose nonces
// share a fixed unknown top-P-bit value K (k_i = K + low_i) is differenced
// against a pivot to cancel K, yielding a standard centered BV-HNP instance
// (leak P-1) in the SAME unknown d once the +B' offset is added back. This
// test synthesizes such an instance directly in HNP space and checks that
// last_resort::shared_prefix_pairs's differenced construction recovers the
// exact d via the existing (unmodified) lattice functions.
// ---------------------------------------------------------------------
void test_shared_prefix_construction() {
    std::cout << "-- last_resort::shared_prefix_pairs differenced HNP recovery --\n";
    mpz N = SECP256K1_N;
    std::mt19937_64 rng(20260723);
    std::uniform_int_distribution<uint64_t> dist;
    auto rand_mpz = [&]() {
        mpz v = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128)
                 + (mpz(dist(rng)) << 64) + dist(rng)) % N;
        return v == 0 ? mpz(1) : v;
    };

    const int P = 64, m = 24;
    mpz d = rand_mpz();
    mpz pubkey = utils::compute_pubkey(d);
    mpz Bp = mpz(1) << (256 - P);                 // B' = 2^192
    mpz K  = (rand_mpz() >> (256 - P)) << (256 - P); // shared top-P-bit value

    std::vector<Pair> pairs;
    for (int i = 0; i < m; ++i) {
        mpz low = rand_mpz() % Bp;                 // low_i in [0, B')
        mpz k   = K + low;                         // shares the top P bits
        mpz x   = rand_mpz();
        mpz xd  = utils::mod_mul(x, d, N);
        mpz w   = (k - xd) % N; if (w < 0) w += N; // k = w + x*d (mod n)
        pairs.push_back({w, x});
    }

    // Recover at the true P via the differenced construction.
    auto diff = last_resort::shared_prefix_pairs(pairs, 0, P);
    check(diff.size() == static_cast<size_t>(m - 1),
          "shared-prefix: differenced set has m-1 pairs");

    fplll::ZZ_mat<mpz_t> basis; mpz scaling;
    bool built = LatticeSolver::build_boneh_venkatesan_basis(diff, P - 1, basis, scaling);
    check(built, "shared-prefix: differenced basis built");

    Telemetry tel;
    auto got = LatticeSolver::reduce_and_extract(basis, diff, &tel, 0, pubkey);
    check(got.has_value() && *got == d, "shared-prefix: recovers exact d at true P");

    // Undershoot safety: assume FEWER shared bits than true (P=48 < 64).
    auto diff_u = last_resort::shared_prefix_pairs(pairs, 0, 48);
    fplll::ZZ_mat<mpz_t> basis_u; mpz scaling_u;
    check(LatticeSolver::build_boneh_venkatesan_basis(diff_u, 48 - 1, basis_u, scaling_u),
          "shared-prefix: undershoot basis built");
    Telemetry tel_u;
    auto got_u = LatticeSolver::reduce_and_extract(basis_u, diff_u, &tel_u, 0, pubkey);
    check(got_u.has_value() && *got_u == d,
          "shared-prefix: undershoot (P=48) still recovers exact d");

    // Determinism: identical construction + solve yields identical d.
    auto diff_d = last_resort::shared_prefix_pairs(pairs, 0, P);
    fplll::ZZ_mat<mpz_t> basis_d; mpz scaling_d;
    LatticeSolver::build_boneh_venkatesan_basis(diff_d, P - 1, basis_d, scaling_d);
    Telemetry tel_d;
    auto got_d = LatticeSolver::reduce_and_extract(basis_d, diff_d, &tel_d, 0, pubkey);
    check(got_d.has_value() && *got_d == *got,
          "shared-prefix: deterministic across identical calls");
}

void test_ransac_resample() {
    std::cout << "-- last_resort::ransac_recover outlier-robust recovery --\n";
    mpz N = SECP256K1_N;
    std::mt19937_64 rng(20260724);
    std::uniform_int_distribution<uint64_t> dist;
    auto rand_mpz = [&]() {
        mpz v = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128)
                 + (mpz(dist(rng)) << 64) + dist(rng)) % N;
        return v == 0 ? mpz(1) : v;
    };

    const int L = 16, m = 48, n_out = 3;      // ~94% inliers, strong bias
    mpz d = rand_mpz();
    mpz pubkey = utils::compute_pubkey(d);
    std::vector<Pair> pairs;
    for (int i = 0; i < m; ++i) {
        mpz x = rand_mpz();
        mpz k = (i < n_out) ? rand_mpz()        // outlier: full-range nonce
                            : (rand_mpz() >> L); // biased: top L bits zero
        mpz xd = utils::mod_mul(x, d, N);
        mpz w = (k - xd) % N; if (w < 0) w += N;
        pairs.push_back({w, x});
    }
    std::shuffle(pairs.begin(), pairs.end(), rng);  // outliers not clustered

    std::vector<int> Ls = {16};
    auto got = last_resort::ransac_recover(pairs, pubkey, 12345ULL, 100, Ls, nullptr);
    check(got.has_value() && *got == d, "ransac: recovers d from noisy instance");

    auto got2 = last_resort::ransac_recover(pairs, pubkey, 12345ULL, 100, Ls, nullptr);
    check(got2.has_value() && *got2 == *got, "ransac: deterministic across identical calls");

    check(last_resort::ransac_subset_size(8, 800) == 40,  "ransac: subset size L=8 -> 40");
    check(last_resort::ransac_subset_size(12, 800) == 29, "ransac: subset size L=12 -> 29");
    check(last_resort::ransac_subset_size(16, 800) == 24, "ransac: subset size L=16 -> 24");

    // Parallel pool recovery via ransac_work_unit + run_until_first.
    std::vector<fork_pool::Work> pwork;
    for (size_t it = 0; it < 60; ++it)
        pwork.push_back(last_resort::ransac_work_unit(pairs, pubkey, 777ULL, it, 16));
    auto par = fork_pool::run_until_first(pwork, 4, 60.0);
    check(par.has_value() && *par == d, "ransac: parallel pool recovers exact d");
    auto par2 = fork_pool::run_until_first(pwork, 4, 60.0);
    check(par2.has_value() && *par2 == *par, "ransac: parallel result is the true key both runs");
}

// ---------------------------------------------------------------------
// Norm-ordered harvest ABOVE the TOP_N_ROWS cap (review fix, Task 1). Stage 1's
// per-path cap (TOP_N_ROWS=128 ranks, no-pubkey only) does not apply on the
// pubkey path, so recovery must still succeed at a dimension exceeding that
// cap -- proving the uncapped pubkey k0 harvest actually reaches deep rows
// rather than being silently bounded by TOP_N_ROWS somewhere else in the
// pipeline (e.g. a shared candidate-count budget starving deeper ranks).
// Same synthetic HNP construction as test_norm_ordered_harvest, just larger:
// m=130 -> dim=131 > TOP_N_ROWS=128.
// ---------------------------------------------------------------------
// Proves the uncapped pubkey k0-harvest still recovers at dim (131) > TOP_N_ROWS
// (128) -- i.e. non-regression at high dimension. Note it does NOT demonstrate
// deep-rank harvest: at L=16 the key is still norm-rank 0, so the old
// basis-order code would have found it too. See the scope note above.
void test_norm_ordered_harvest_above_cap() {
    std::cout << "-- LatticeSolver::reduce_and_extract norm-ordered harvest (above TOP_N_ROWS cap) --\n";
    mpz N = SECP256K1_N;
    std::mt19937_64 rng(20260722);
    std::uniform_int_distribution<uint64_t> dist;
    auto rand_mpz = [&]() {
        mpz v = ((mpz(dist(rng)) << 192) + (mpz(dist(rng)) << 128)
                 + (mpz(dist(rng)) << 64) + dist(rng)) % N;
        return v == 0 ? mpz(1) : v;
    };

    // Strong MSB bias (L=16), m=130 -> dim=131, above TOP_N_ROWS=128.
    const int L = 16, m = 130;
    mpz d = rand_mpz();
    mpz pubkey = utils::compute_pubkey(d);

    std::vector<Pair> pairs;
    for (int i = 0; i < m; ++i) {
        mpz x = rand_mpz();
        mpz k = rand_mpz() >> L;                 // top L bits zero
        mpz xd = utils::mod_mul(x, d, N);
        mpz w = (k - xd) % N; if (w < 0) w += N; // k = w + x*d (mod N)
        pairs.push_back({w, x});
    }

    fplll::ZZ_mat<mpz_t> basis; mpz scaling;
    bool built = LatticeSolver::build_boneh_venkatesan_basis(pairs, L, basis, scaling);
    check(built, "above-cap: basis built");
    check(basis.get_rows() == m + 1 && basis.get_rows() > 128,
          "above-cap: dim (131) exceeds TOP_N_ROWS (128)");

    Telemetry tel;
    auto got = LatticeSolver::reduce_and_extract(basis, pairs, &tel, 0, pubkey);
    check(got.has_value() && *got == d, "above-cap: recovers exact d via uncapped pubkey path");
    check(tel.verified_row_norm_rank >= 0
          && tel.verified_row_norm_rank < static_cast<int>(basis.get_rows()),
          "above-cap: verified_row_norm_rank recorded within [0, dim)");
}

// ---------------------------------------------------------------------
// secp256k1 curve membership (Phase 2 pubkey gate). A malformed, off-curve,
// or out-of-field pubkey must never be accepted as a recovery target -- this
// is the check that used to be entirely absent.
// ---------------------------------------------------------------------
void test_curve_membership() {
    std::cout << "-- secp256k1 curve membership (Phase 2 pubkey gate) --\n";
    using namespace secp256k1;

    check(is_on_curve(G), "generator G is on the curve");

    Point off = G; off.y = (off.y + 1) % P;
    check(!is_on_curve(off), "point with y+1 is rejected (off curve)");

    Point inf{mpz(0), mpz(0), true};
    check(!is_on_curve(inf), "point at infinity is not a valid pubkey");

    Point oob = G; oob.x = P;  // x == field prime is outside [0, P)
    check(!is_on_curve(oob), "coordinate == field prime P is rejected (out of field)");

    // A real uncompressed pubkey parses to d*G; an off-curve re-encoding is rejected.
    mpz d("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
    mpz pk = utils::compute_pubkey(d);
    auto pt = pubkey_to_point(pk);
    check(pt.has_value(), "valid uncompressed pubkey parses to a point");
    if (pt.has_value())
        check(points_equal(*pt, scalar_mult(d, G)), "parsed pubkey equals d*G");

    Point badpt = *pt; badpt.y = (badpt.y + 1) % P;
    mpz badpk = point_to_pubkey(badpt);
    check(!pubkey_to_point(badpk).has_value(),
          "off-curve pubkey (y+1) is rejected by pubkey_to_point");
}

// ---------------------------------------------------------------------
// Repeated-nonce (r-collision) recovery (Phase 6a). Two signatures that reuse
// the same nonce k share the same r, and that alone yields the private key by
// closed-form algebra -- no lattice, no bias. The pre-scan must find such a
// collision buried in a larger set and short-circuit to the exact key.
// ---------------------------------------------------------------------
namespace {
    // Minimal ECDSA sign for tests: r = (k*G).x mod n; s = k^-1 (z + r*d) mod n.
    Signature make_sig(const mpz& d, const mpz& z, const mpz& k,
                       const mpz& pubkey, size_t idx) {
        const mpz& n = SECP256K1_N;
        secp256k1::Point R = secp256k1::scalar_mult(k, secp256k1::G);
        mpz r = R.x % n;
        mpz s = utils::mod_mul(utils::mod_inverse(k, n), (z + r * d) % n, n);
        Signature sig;
        sig.r = r; sig.s = s; sig.z = z; sig.pubkey = pubkey;
        sig.valid = true; sig.index = idx;
        return sig;
    }
}

void test_repeated_nonce() {
    std::cout << "-- repeated-nonce (r-collision) recovery (Phase 6a) --\n";
    const mpz d("0x0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0");
    const mpz pubkey = utils::compute_pubkey(d);

    // A realistic set with three tricky cases mixed together:
    //   idx 1-3: distinct nonces (populate the r-map, no collision)
    //   idx 4-5: a literal DUPLICATE record (identical r,s,z) -- shares r but
    //            s_diff == 0 is non-invertible, so it must be SKIPPED, not
    //            crash or yield a bogus key
    //   idx 6-7: a genuine reused nonce (same k, different messages) -- the
    //            one exploitable collision, which must recover the exact key
    // The pre-scan has to skip the duplicate and still find the real reuse.
    const mpz base_k("0x7fabc0ffee1234567890fedcba09876543210abcdef1234567890abcdef01234");
    const mpz dup_k ("0x1122334455667788990011223344556677889900112233445566778899001122");
    const mpz k_reused("0x00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef");
    std::vector<Signature> sigs;
    for (int i = 1; i <= 3; ++i)
        sigs.push_back(make_sig(d, mpz(1000 + i), base_k + i, pubkey, i));
    sigs.push_back(make_sig(d, mpz(42), dup_k, pubkey, 4));   // duplicate pair...
    sigs.push_back(make_sig(d, mpz(42), dup_k, pubkey, 5));   // ...identical r,s,z
    sigs.push_back(make_sig(d, mpz("0xdeadbeef01"), k_reused, pubkey, 6));
    sigs.push_back(make_sig(d, mpz("0xdeadbeef02"), k_reused, pubkey, 7));

    check(sigs[3].r == sigs[4].r && sigs[3].s == sigs[4].s, "duplicate record shares r and s");
    check(sigs[5].r == sigs[6].r && sigs[5].s != sigs[6].s, "reused-nonce pair shares r but not s");
    check(sigs[0].r != sigs[1].r, "distinct-nonce signatures have distinct r");

    Telemetry tel;
    auto pairs = PairComputer::compute_pairs(sigs, &tel);
    RecoveryEngine engine(tel);
    RecoveryResult res = engine.run(sigs, pairs);

    check(res.success, "repeated-nonce set recovers a verified key");
    check(res.method_used == RecoveryMethod::REPEATED_NONCE,
          "recovery method is reported as REPEATED_NONCE");
    check(res.private_key == d,
          "recovered key equals the true private key (duplicate record skipped, real reuse found)");

    // A keyless first record must not hide a PubKey supplied by later records.
    // Matching later metadata is accepted; a valid-but-different later PubKey
    // must reject the otherwise equation-valid recovered key.
    auto first_keyless = sigs;
    first_keyless[0].pubkey = 0;
    Telemetry good_tel;
    auto good_pairs = PairComputer::compute_pairs(first_keyless, &good_tel);
    RecoveryEngine good_engine(good_tel);
    RecoveryResult good = good_engine.run(first_keyless, good_pairs);
    check(good.success && good.private_key == d,
          "later matching PubKey verifies when the first record is keyless");

    auto mismatched = first_keyless;
    mpz wrong_pubkey = utils::compute_pubkey(d + 1);
    for (size_t i = 1; i < mismatched.size(); ++i) mismatched[i].pubkey = wrong_pubkey;
    std::string mismatch_details;
    check(!Verifier::verify_candidate(d, mismatched, mismatch_details),
          "Verifier rejects a later supplied PubKey mismatch");
    Telemetry bad_tel;
    auto bad_pairs = PairComputer::compute_pairs(mismatched, &bad_tel);
    RecoveryEngine bad_engine(bad_tel);
    RecoveryResult bad = bad_engine.run(mismatched, bad_pairs);
    check(!bad.success,
          "a supplied PubKey mismatch rejects an equation-valid candidate");
}

// ---------------------------------------------------------------------
// Known-nonzero-LSB recovery (Phase 6b). Generalizes LSB recovery from "low b
// bits are zero" to "low b bits are a known value c" (side-channel leak model).
// Correct recovery requires subtracting each nonce's known residue before the
// LSB lattice transform; if the offset were ignored the transformed pairs would
// be wrong and no key would verify.
// ---------------------------------------------------------------------
void test_known_lsb() {
    std::cout << "-- known-nonzero-LSB recovery (Phase 6b) --\n";
    const mpz d("0x0a1b2c3d4e5f60718293a4b5c6d7e8f9000102030405060708090a0b0c0d0e0f");
    const mpz pubkey = utils::compute_pubkey(d);

    // (1) Parser reads a well-formed KnownLow field and rejects an out-of-range one.
    {
        const std::string ok = "/tmp/test_knownlow_ok.txt";
        { std::ofstream f(ok);
          f << "Signature #1\nR = 0x1\nS = 0x2\nZ = 0x3\n"
            << "PubKey: " << pubkey.get_str(16) << "\nKnownLow: 8 0xab\n\n"; }
        Telemetry t; auto s = SignatureParser::parse_file(ok, &t);
        check(s.size() == 1 && s[0].known_low_bits == 8 && s[0].known_low_value == mpz(0xab),
              "parser reads 'KnownLow: 8 0xab' as b=8, c=0xab");

        const std::string base = "Signature #1\nR = 0x1\nS = 0x2\nZ = 0x3\nPubKey: " +
                                 pubkey.get_str(16) + "\n";
        for (const auto& [line, desc] : std::vector<std::pair<std::string, std::string>>{
                 {"KnownLow: 8\n", "missing KnownLow value"},
                 {"KnownLow: nope 0xab\n", "nonnumeric KnownLow width"},
                 {"KnownLow: 8 nope\n", "nonhex KnownLow value"},
                 {"KnownLow: 8 0xab trailing\n", "trailing KnownLow garbage"},
             }) {
            auto malformed = SignatureParser::parse_block(base + line);
            check(malformed.has_value() && !malformed->valid &&
                      malformed->reject_reason == "malformed KnownLow",
                  desc + " is rejected");
        }

        const std::string bad = "/tmp/test_knownlow_bad.txt";
        { std::ofstream f(bad);
          f << "Signature #1\nR = 0x1\nS = 0x2\nZ = 0x3\n"
            << "PubKey: " << pubkey.get_str(16) << "\nKnownLow: 8 0x1ff\n\n"; }  // 0x1ff > 8 bits
        Telemetry t2; auto b = SignatureParser::parse_file(bad, &t2);
        check(b.empty(), "KnownLow value that overflows its bit width is rejected");
    }

    // (2) End-to-end recovery with a KNOWN, NONZERO, per-signature low-b-bit
    // residue. High parts are kept small so the lattice is fast; what's under
    // test is that the nonzero residue is folded in correctly.
    const int b = 32;
    const mpz two_b = mpz(1) << b;
    std::mt19937_64 rng(0xC0FFEEULL);
    std::vector<Signature> sigs;
    for (size_t i = 1; i <= 40; ++i) {
        mpz khigh = mpz(static_cast<unsigned long>(rng() % (1ull << 30))) + 1;  // k' small
        mpz c     = mpz(static_cast<unsigned long>((rng() % (1ull << b)) | 1ull)); // c in [1, 2^b)
        mpz k = khigh * two_b + c;                 // low b bits of k == c (nonzero)
        Signature s = make_sig(d, mpz(2000 + i), k, pubkey, i);
        s.known_low_bits = b;
        s.known_low_value = c;
        sigs.push_back(s);
    }

    Telemetry tel;
    auto pairs = PairComputer::compute_pairs(sigs, &tel);
    RecoveryEngine engine(tel);
    RecoveryResult res = engine.run(sigs, pairs);
    check(res.success, "known-nonzero-LSB set recovers a verified key");
    check(res.private_key == d, "recovered key equals the true private key");
}

// Per-signature MSB leakage width for the sieve route. "LeakedBits: N" states
// that this signature's nonce satisfies k < 2^(256-N) -- the side-channel model
// where different signatures may leak different numbers of high bits.
void test_per_signature_leaked_bits() {
    std::cout << "-- per-signature MSB LeakedBits (parser) --\n";
    const mpz d("0x0a1b2c3d4e5f60718293a4b5c6d7e8f9000102030405060708090a0b0c0d0e0f");
    const mpz pubkey = utils::compute_pubkey(d);

    const std::string ok = "/tmp/test_leakedbits_ok.txt";
    { std::ofstream f(ok);
      f << "Signature #1\nR = 0x1\nS = 0x2\nZ = 0x3\n"
        << "PubKey: " << pubkey.get_str(16) << "\nLeakedBits: 3\n\n"; }
    Telemetry t; auto s = SignatureParser::parse_file(ok, &t);
    check(s.size() == 1 && s[0].msb_leaked_bits == 3,
          "parser reads 'LeakedBits: 3' as 3 MSB leaked bits");

    const std::string base = "Signature #1\nR = 0x1\nS = 0x2\nZ = 0x3\nPubKey: " +
                             pubkey.get_str(16) + "\n";
    for (const auto& [line, desc] : std::vector<std::pair<std::string, std::string>>{
             {"LeakedBits: nope\n", "nonnumeric LeakedBits"},
             {"LeakedBits: 3 x\n", "trailing LeakedBits garbage"},
         }) {
        auto m = SignatureParser::parse_block(base + line);
        check(m.has_value() && !m->valid && m->reject_reason == "malformed LeakedBits",
              desc + std::string(" is rejected"));
    }

    const std::string bad = "/tmp/test_leakedbits_bad.txt";
    { std::ofstream f(bad);
      f << "Signature #1\nR = 0x1\nS = 0x2\nZ = 0x3\n"
        << "PubKey: " << pubkey.get_str(16) << "\nLeakedBits: 300\n\n"; }
    Telemetry t2; auto b = SignatureParser::parse_file(bad, &t2);
    check(b.empty(), "out-of-range LeakedBits (300) is rejected");
}

void test_bounded_worker() {
    std::cout << "-- bounded worker spawn (capture + timeout) --\n";
    // Capture path: `cat < file` echoes the file back.
    const std::string in = "/tmp/bz_bounded_in.txt";
    { std::ofstream f(in); f << "hello-worker\n"; }
    auto ok = sieve_config::run_worker_capture("/bin/cat", "", in, 5.0);
    check(ok.has_value() && ok->find("hello-worker") != std::string::npos,
          "captures child stdout");

    // Timeout path: `sleep 10` must be killed well under 10s and return nullopt.
    auto t0 = std::chrono::steady_clock::now();
    auto slow = sieve_config::run_worker_capture("/bin/sleep", "10", in, 1.0);
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    check(!slow.has_value(), "timed-out worker returns nullopt");
    check(secs < 4.0, "timeout kills the child promptly (<4s for a 1s cap)");

    // Spawn failure: a non-existent interpreter returns nullopt, no throw.
    check(!sieve_config::run_worker_capture("/no/such/bin_xyz", "", in, 2.0).has_value(),
          "missing interpreter -> nullopt");
}

void test_sieve_config() {
    std::cout << "-- zero-config sieve env resolution --\n";
    const std::string p = "/tmp/test_sieve_env.sh";
    { std::ofstream f(p);
      f << "# generated\n"
        << "export BAZOOKA_SIEVE_PYTHON=\"/opt/py\"\n"
        << "export BAZOOKA_SIEVE_WORKER=\"/opt/worker_cli.py\"\n"
        << "export PYTHONPATH=\"/opt/g6k${PYTHONPATH:+:$PYTHONPATH}\"\n"; }
    auto vars = sieve_config::parse_env_file(p);
    check(vars["BAZOOKA_SIEVE_PYTHON"] == "/opt/py", "parses quoted export value");
    check(vars["BAZOOKA_SIEVE_WORKER"] == "/opt/worker_cli.py", "parses second export");
    check(vars.count("PYTHONPATH") == 1, "captures PYTHONPATH line");
    check(sieve_config::parse_env_file("/tmp/does_not_exist_xyz.sh").empty(),
          "missing file -> empty map (no throw)");

    check(sieve_config::resolve_pythonpath("/opt/g6k${PYTHONPATH:+:$PYTHONPATH}", "") == "/opt/g6k",
          "PYTHONPATH shell idiom stripped to literal dir when none set");
    check(sieve_config::resolve_pythonpath("/opt/g6k${PYTHONPATH:+:$PYTHONPATH}", "/x") == "/opt/g6k:/x",
          "PYTHONPATH composed with existing value");
    {
        const std::string p2 = "/tmp/test_sieve_env2.sh";
        { std::ofstream f(p2); f << "export FOO=\"a#b\"\n"; }
        check(sieve_config::parse_env_file(p2)["FOO"] == "a#b", "'#' inside quotes is not a comment");
    }

    std::string rep = sieve_config::check_report();
    check(rep.find("core recovery") != std::string::npos, "check_report mentions core recovery");
    check(rep.find("sieve route") != std::string::npos, "check_report mentions sieve route");

    // Security: an injection-shaped python path must NOT be shell-executed.
    std::remove("/tmp/bz_g6k_probe_pwned");
    (void)sieve_config::python_has_g6k("/no/such/py; touch /tmp/bz_g6k_probe_pwned", "", "");
    { std::ifstream pw("/tmp/bz_g6k_probe_pwned");
      check(!pw.good(), "g6k probe does not shell-execute an injected command"); }
}

void test_last_resort_helpers() {
    std::cout << "-- last-resort helpers --\n";
    using namespace last_resort;
    // Sub-stage deadline: elapsed + stage_budget, clamped to the overall ceiling.
    check(stage_deadline(0.0, 5.0, 90.0) == 95.0, "no ceiling -> elapsed + stage budget");
    check(stage_deadline(200.0, 5.0, 90.0) == 95.0, "ceiling above -> unclamped");
    check(stage_deadline(50.0, 5.0, 90.0) == 50.0, "ceiling below -> clamped to ceiling");
    check(FALLBACK_CAP_SEC > 0.0 && MODULO_SWEEP_SEC > 0.0 && PER_RUNG_CEILING_SEC > 0.0,
          "sub-stage budgets are positive");

    // Feasible ladder self-terminates at the machine RAM floor.
    auto big = feasible_rungs({8, 512.0});   // huge RAM -> every rung fits
    check(big.size() == sieve_ladder().size(), "512GB machine: all ladder rungs feasible");
    auto tiny = feasible_rungs({4, 8.0});     // 8GB box -> only shallow rungs
    check(!tiny.empty() && tiny.front() == 4.0, "8GB: shallowest rung (L=4) feasible");
    check(tiny.size() < sieve_ladder().size(), "8GB: deep rungs pruned by RAM floor");
    for (size_t i = 1; i < tiny.size(); ++i)
        check(tiny[i] < tiny[i-1], "feasible rungs are shallow->deep (descending L)");
}

void test_sieve_estimator() {
    std::cout << "-- sieve cost estimator (g6k-free) --\n";
    sieve_estimator::MachineFacts m{4, 8.0};

    auto l2 = sieve_estimator::estimate(2.0, m);
    check(l2.dim == 131, "L=2 -> lattice dim 131");
    check(std::abs(l2.log2_cycles - 57.24) < 0.1, "L=2 -> ~2^57.2 cycles");

    auto l3 = sieve_estimator::estimate(3.0, m);
    check(l3.dim == 89, "L=3 -> lattice dim 89");
    check(std::abs(l3.log2_cycles - 41.79) < 0.1, "L=3 -> ~2^41.8 cycles");

    // Fractional L is accepted and lands between the integer neighbours.
    auto l25 = sieve_estimator::estimate(2.5, m);
    check(l25.dim > l2.dim - 30 && l25.dim < l2.dim, "L=2.5 -> dim between L=3 and L=2");

    // wall_hours scales down with cores; RAM is a positive range.
    check(l2.wall_hours > 0 && l2.wall_hours < l2.core_hours, "wall_hours = core_hours/cores");
    check(l2.ram_high_gb >= l2.ram_low_gb && l2.ram_low_gb > 0, "RAM is a positive range");
    check(!l2.feasible_here, "L=2 not feasible on an 8 GB machine");
    check(sieve_estimator::estimate(6.0, m).feasible_here, "L=6 feasible on 8 GB");

    auto nan_est = sieve_estimator::estimate(std::nan(""), m);
    auto l1 = sieve_estimator::estimate(1.0, m);
    check(nan_est.dim == l1.dim && nan_est.dim > 0, "NaN leak clamps to L=1 (no UB)");
}

// ---------------------------------------------------------------------
// Modulo / Extended-HNP recovery (Phase 6c). The nonce satisfies
// k mod omega in [0, bound) -- a zero window in the MIDDLE of k (neither MSB nor
// LSB), which the single-block Boneh-Venkatesan basis cannot express. Exercises
// the two-block EHNP lattice. Uses a WIDE window (40 bits) so recovery resolves
// under plain LLL in a fraction of a second: a narrow (~8-bit) window is a
// heavy-BKZ, best-effort recovery (like MSB L=4) and has no place in the fast
// unit suite. Also pins the no-false-positive guarantee: a wrong window bound
// must not verify any key.
// ---------------------------------------------------------------------
void test_modulo_ehnp() {
    std::cout << "-- modulo / Extended-HNP recovery (Phase 6c) --\n";
    const mpz d("0x5566778899aabbccddeeff00112233445566778899aabbccddeeff0011223344");
    const mpz pubkey = utils::compute_pubkey(d);

    const int a = 48, c = 8;               // window = a - c = 40 bits
    const mpz omega = mpz(1) << a;         // 2^48
    const mpz bound = mpz(1) << c;         // 2^8  (k mod 2^48 < 2^8)

    std::mt19937_64 rng(0x6d6f64756c6fULL);
    auto rand_bits = [&](int bits) {
        mpz v = 0;
        for (int i = 0; i < bits; i += 32) { v <<= 32; v += static_cast<unsigned long>(rng() & 0xffffffffULL); }
        return v;
    };
    // 16 signatures: u*window = 640 >> 256, comfortable margin for LLL.
    // mu MUST stay below N/omega so k = lam + omega*mu < N -- otherwise the
    // nonce wraps mod N and the windowed structure (k mod omega < bound) is
    // destroyed, which no lattice can then exploit.
    const mpz mu_bound = SECP256K1_N / omega;
    std::vector<Signature> sigs;
    for (size_t i = 1; i <= 16; ++i) {
        mpz lam = rand_bits(64) % bound;   // low window residue in [0, 2^8)
        mpz mu  = rand_bits(256) % mu_bound;  // free high part, kept so k < N
        mpz k = lam + omega * mu;
        if (k == 0) k = 1;
        sigs.push_back(make_sig(d, mpz(3000 + static_cast<long>(i)), k, pubkey, i));
    }
    // Sanity: every nonce really has the windowed structure.
    check((sigs[0].r != sigs[1].r), "modulo nonces are distinct (no accidental reuse)");

    Telemetry tel;
    auto pairs = PairComputer::compute_pairs(sigs, &tel);

    // Direct two-block lattice call recovers the exact key.
    auto d_direct = LatticeSolver::recover_modulo(pairs, omega, bound, 0, &tel, pubkey);
    check(d_direct.has_value() && *d_direct == d,
          "recover_modulo returns the exact key from a 40-bit window");

    // Engine hint path (omega/bound supplied) routes to EHNP and reports MODULO.
    RecoveryEngine engine(tel);
    RecoveryResult res = engine.run(sigs, pairs, RecoveryMethod::AUTO, 0, 0.0,
                                    DEFAULT_SAMPLING_SEED, omega, bound);
    check(res.success, "modulo hint path recovers a verified key");
    check(res.method_used == RecoveryMethod::MODULO, "recovery method reported as MODULO");
    check(res.private_key == d, "engine modulo recovery equals the true private key");

    // No false positive: the pubkey gate is the correctness guarantee. Point it
    // at a DIFFERENT key's pubkey -- the lattice still extracts the true d, but
    // it can't match the mismatched pubkey, so recovery returns nothing rather
    // than ever emitting an unverified/wrong key. (Assuming a wrong-but-tighter
    // window can still recover the CORRECT key, precisely because the gate keeps
    // it honest -- so "no key" is the wrong invariant to test; "no WRONG key" is
    // the right one.)
    const mpz other_pubkey = utils::compute_pubkey(d + 1);
    Telemetry tel2;
    tel2.reset();
    tel2.time_budget_sec = 5.0;  // keep the test fast: no BKZ escalation on the
                                 // deliberately-unrecoverable (mismatched) call
    auto d_bogus = LatticeSolver::recover_modulo(pairs, omega, bound, 0, &tel2, other_pubkey);
    check(!d_bogus.has_value(),
          "recovery gated on a mismatched pubkey returns no key (no false positive)");
}

// ---------------------------------------------------------------------
// Linearly-related (LCG) nonce recovery (Phase 6d). k_{i+1} = a*k_i + b (mod n)
// yields the key by closed-form modular algebra over consecutive signatures --
// no lattice. Covers: unknown (a,b) via a 4x4 solve (auto), a supplied-(a,b)
// hint via a single consecutive pair, the timestamp-ordered fallback (which is
// what finally uses the Timestamp field), and the no-false-positive gate.
// ---------------------------------------------------------------------
static RecoveryResult engineRunExplicit(Telemetry& tel,
        const std::vector<Signature>& s, const std::vector<Pair>& p, double t) {
    RecoveryEngine e(tel);
    return e.run(s, p, RecoveryMethod::AUTO, 0, t, DEFAULT_SAMPLING_SEED,
                 mpz(0), mpz(0), mpz(0), mpz(0), 0.0, /*max_time_explicit=*/true);
}

void test_last_resort_stage() {
    std::cout << "-- AUTO last-resort stage --\n";
    const mpz d("0x1122334455667788112233445566778811223344556677881122334455667788");
    const mpz pubkey = utils::compute_pubkey(d);

    // Unbiased, uniform nonces WITH a pubkey: profiler = NONE, all cheap methods
    // miss, so run() reaches the last-resort stage. With a tiny explicit budget
    // it must bail fast (deadline honoured) and fail honestly.
    std::mt19937_64 rng(0xabc);
    std::vector<Signature> sigs;
    for (size_t i = 1; i <= 20; ++i) {
        mpz k = 0; for (int b = 0; b < 256; b += 32) { k <<= 32; k += (unsigned long)(rng() & 0xffffffffUL); }
        k %= SECP256K1_N; if (k == 0) k = 1;
        sigs.push_back(make_sig(d, mpz(7000 + (long)i), k, pubkey, i));
    }
    Telemetry tel;
    auto pairs = PairComputer::compute_pairs(sigs, &tel);
    auto t0 = std::chrono::steady_clock::now();
    RecoveryResult res = engineRunExplicit(tel, sigs, pairs, 0.5);
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    check(!res.success, "unbiased input: honest failure through the last-resort stage");
    check(secs < 20.0, "tiny explicit budget bounds the last-resort stage (<20s)");

    // No pubkey: the stage must not run at all (pubkey gate). Reuse the same
    // nonces but strip the pubkey; recovery still fails, and must not hang.
    std::vector<Signature> nopk = sigs;
    for (auto& s : nopk) s.pubkey = 0;
    Telemetry tel2;
    auto pairs2 = PairComputer::compute_pairs(nopk, &tel2);
    RecoveryResult res2 = engineRunExplicit(tel2, nopk, pairs2, 0.5);
    check(!res2.success, "no-pubkey input: honest failure, last-resort skipped");
}

void test_linear_nonce() {
    std::cout << "-- linearly-related (LCG) nonce recovery (Phase 6d) --\n";
    const mpz d("0x2f3e4d5c6b7a8998a7b6c5d4e3f201123456789abcdef0fedcba98765432100f");
    const mpz pubkey = utils::compute_pubkey(d);
    const mpz& n = SECP256K1_N;
    const mpz a("0x9e3779b97f4a7c15abcdef0123456789abcdef0123456789abcdef0123456789");
    const mpz b("0x1234567890fedcba1234567890fedcba1234567890fedcba1234567890fedcba");

    auto lcg_seq = [&](const mpz& k0, int count) {
        std::vector<mpz> ks; mpz k = k0 % n;
        for (int i = 0; i < count; ++i) { ks.push_back(k); k = (a * k + b) % n; }
        return ks;
    };

    // (1) Unknown a,b: the AUTO closed-form 4x4 pre-scan recovers from file order.
    {
        auto ks = lcg_seq(mpz("0xdeadbeefcafef00d1122334455667788990011223344556677889900aabbccdd"), 8);
        std::vector<Signature> sigs;
        for (size_t i = 0; i < ks.size(); ++i) {
            Signature s = make_sig(d, mpz(5000 + static_cast<long>(i)), ks[i], pubkey, i + 1);
            s.timestamp = static_cast<int64_t>(i + 1);
            s.timestamp_present = true;
            sigs.push_back(s);
        }
        Telemetry tel; auto pairs = PairComputer::compute_pairs(sigs, &tel);
        RecoveryEngine engine(tel);
        RecoveryResult res = engine.run(sigs, pairs);
        check(res.success && res.method_used == RecoveryMethod::LINEAR && res.private_key == d,
              "unknown-a,b LCG set recovers the exact key via closed-form 4x4 (method LINEAR)");
    }

    // (2) Known a,b hint: two consecutive signatures suffice.
    {
        auto ks = lcg_seq(mpz("0x0badf00d0badf00d0badf00d0badf00d0badf00d0badf00d0badf00d0badf00d"), 3);
        std::vector<Signature> sigs;
        for (size_t i = 0; i < ks.size(); ++i) {
            Signature s = make_sig(d, mpz(6000 + static_cast<long>(i)), ks[i], pubkey, i + 1);
            s.timestamp = static_cast<int64_t>(i + 1);
            s.timestamp_present = true;
            sigs.push_back(s);
        }
        Telemetry tel; auto pairs = PairComputer::compute_pairs(sigs, &tel);
        RecoveryEngine engine(tel);
        RecoveryResult res = engine.run(sigs, pairs, RecoveryMethod::AUTO, 0, 0.0,
                                        DEFAULT_SAMPLING_SEED, mpz(0), mpz(0), a, b);
        check(res.success && res.method_used == RecoveryMethod::LINEAR && res.private_key == d,
              "known-a,b LCG hint recovers the exact key from two consecutive sigs");
    }

    // (3) Timestamp-order fallback: the file order is SHUFFLED, but each
    // signature's timestamp reflects true generation order -- recovery reorders
    // by timestamp and succeeds. This is the Timestamp field's one real use.
    {
        auto ks = lcg_seq(mpz("0xfeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface"), 9);
        std::vector<Signature> sigs;
        for (size_t i = 0; i < ks.size(); ++i) {
            Signature s = make_sig(d, mpz(7000 + static_cast<long>(i)), ks[i], pubkey, i + 1);
            s.timestamp = static_cast<int64_t>(i * 60 + 100);  // monotone in true order
            s.timestamp_present = true;
            sigs.push_back(s);
        }
        std::mt19937_64 rr(0x5151);
        std::shuffle(sigs.begin(), sigs.end(), rr);   // scramble file order
        Telemetry tel; auto pairs = PairComputer::compute_pairs(sigs, &tel);
        RecoveryEngine engine(tel);
        RecoveryResult res = engine.run(sigs, pairs);
        check(res.success && res.method_used == RecoveryMethod::LINEAR && res.private_key == d,
              "shuffled LCG set recovers via the timestamp-ordered retry");
    }

    // (4) Partial timestamp metadata is not a trustworthy ordering key. File
    // order is deliberately shuffled, so forced LINEAR must fail rather than
    // treating a partially annotated sequence as fully timestamp-ordered.
    {
        auto ks = lcg_seq(mpz("0xabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"), 9);
        std::vector<Signature> sigs;
        for (size_t i = 0; i < ks.size(); ++i) {
            Signature s = make_sig(d, mpz(7500 + static_cast<long>(i)), ks[i], pubkey, i + 1);
            s.timestamp = static_cast<int64_t>(i * 60 + 100);
            s.timestamp_present = (i != 4);
            sigs.push_back(s);
        }
        std::mt19937_64 rr(0x7171);
        std::shuffle(sigs.begin(), sigs.end(), rr);
        Telemetry tel; auto pairs = PairComputer::compute_pairs(sigs, &tel);
        RecoveryEngine engine(tel);
        RecoveryResult res = engine.run(sigs, pairs, RecoveryMethod::LINEAR);
        check(!res.success,
              "partial timestamps do not trigger the LCG ordering fallback");
    }

    // (5) No false positive: random (non-LCG) nonces yield NO linear structure.
    // Force -m linear so the assertion targets exactly the LCG pre-scan (which
    // fails and reports honestly) rather than paying for the fallback lattice's
    // exhaustive candidate search on unrecoverable data.
    {
        std::mt19937_64 rng(0xA5A5A5A5ULL);
        auto rand255 = [&]() -> mpz { mpz v = 0; for (int i = 0; i < 8; ++i) { v <<= 32; v += static_cast<unsigned long>(rng() & 0xffffffffULL); } return mpz(v % n); };
        check((std::is_same_v<decltype(rand255()), mpz>),
              "random non-LCG helper returns an owning mpz value");
        std::vector<Signature> sigs;
        std::vector<mpz> generated_ks;
        for (size_t i = 0; i < 8; ++i) {
            mpz k = rand255(); if (k == 0) k = 1;
            generated_ks.push_back(k);
            Signature s = make_sig(d, mpz(8000 + static_cast<long>(i)), k, pubkey, i + 1);
            s.timestamp = static_cast<int64_t>(i + 1);
            s.timestamp_present = true;
            sigs.push_back(s);
        }
        auto sorted_ks = generated_ks;
        std::sort(sorted_ks.begin(), sorted_ks.end());
        check(std::adjacent_find(sorted_ks.begin(), sorted_ks.end()) == sorted_ks.end(),
              "random non-LCG fixture uses distinct nonces");
        Telemetry tel; auto pairs = PairComputer::compute_pairs(sigs, &tel);
        RecoveryEngine engine(tel);
        RecoveryResult res = engine.run(sigs, pairs, RecoveryMethod::LINEAR);
        check(!res.success,
              "random (non-LCG) nonces yield no LINEAR recovery (no false positive)");
    }
}

// ---------------------------------------------------------------------
// Compressed SEC1 pubkey support. pubkey_to_point used to accept only the
// uncompressed (0x04) form; a 33-byte compressed key (0x02/0x03 || x, y
// recovered from the curve) was padded to 130 chars and rejected. Pin the
// decompression math and parity selection so a refactor can't regress it.
// ---------------------------------------------------------------------
namespace {
    // Canonical compressed SEC1 encoding of a point: marker byte (0x02 if y is
    // even, 0x03 if odd) followed by the 32-byte X coordinate, as an mpz.
    mpz compress(const secp256k1::Point& p) {
        std::string xstr = p.x.get_str(16);
        xstr = std::string(64 - xstr.size(), '0') + xstr;
        const char* marker = (mpz_odd_p(p.y.get_mpz_t()) != 0) ? "03" : "02";
        return mpz(std::string("0x") + marker + xstr);
    }
}

void test_compressed_pubkey() {
    std::cout << "-- compressed SEC1 pubkey support --\n";
    using namespace secp256k1;

    // G in compressed form must decompress back to exactly G.
    check(pubkey_to_point(compress(G)).has_value() &&
          points_equal(*pubkey_to_point(compress(G)), G),
          "compressed G decompresses to G");

    // A real key d*G survives a compress -> decompress round-trip.
    mpz d("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
    Point dG = scalar_mult(d, G);
    auto pt = pubkey_to_point(compress(dG));
    check(pt.has_value(), "compressed d*G parses to a point");
    if (pt.has_value())
        check(points_equal(*pt, dG), "compressed d*G decompresses to d*G");

    // Flipping only the marker byte must yield the *other* root, P - y, which
    // is the negation of the point -- still on-curve, but not the same point.
    // get_str drops the marker byte's leading zero nibble, so the marker's low
    // nibble is chex[0] ('2' or '3') -- flip that, not the following X digit.
    std::string chex = compress(dG).get_str(16);
    chex[0] = (chex[0] == '2') ? '3' : '2';   // 0x02 <-> 0x03
    auto flipped = pubkey_to_point(mpz(std::string("0x") + chex));
    check(flipped.has_value() && is_on_curve(*flipped) && !points_equal(*flipped, dG),
          "flipping the marker selects the opposite-parity root");
    if (flipped.has_value())
        check((*flipped).y == (P - dG.y), "opposite root is P - y (the negation)");

    // An X that is not a valid compressed key (no y solves the curve) is
    // rejected rather than silently accepted. x=5: y^2 = 132 is a non-residue
    // mod P, so no point has this X.
    mpz bad_x("0x02" "0000000000000000000000000000000000000000000000000000000000000005");
    check(!pubkey_to_point(bad_x).has_value(),
          "compressed key with non-residue X is rejected");

    // End to end: an all-compressed dataset parses through the parser and the
    // shared key groups as a single strict-policy key.
    const mpz key("0x1111111111111111111111111111111111111111111111111111111111111111");
    const std::string ck = compress(scalar_mult(key, G)).get_str(16);
    std::string doc;
    for (int i = 1; i <= 2; ++i) {
        doc += "Signature #" + std::to_string(i) + "\n";
        doc += "R = 0x1\nS = 0x2\nZ = 0x3\n";
        doc += "PubKey: " + ck + "\n\n";
    }
    std::string path = "/tmp/test_compressed_ds.txt";
    { std::ofstream f(path); f << doc; }
    Telemetry tel;
    auto sigs = SignatureParser::parse_file(path, &tel);
    check(sigs.size() == 2, "both compressed-key records parse as valid");
    auto grp = SignatureParser::validate_and_group(sigs, /*allow_no_pubkey=*/false);
    check(grp.ok && grp.policy.rfind("strict", 0) == 0,
          "all-compressed dataset groups as one strict-policy key");
}

// ---------------------------------------------------------------------
// Parser input-integrity boundary (Phase 2): scalar-range and malformed-field
// rejection with actionable reasons, and the single-key grouping / missing-
// pubkey policy. Replaces the old "r,s != 0" rubber stamp.
// ---------------------------------------------------------------------
void test_input_validation_and_grouping() {
    std::cout << "-- parser input-integrity boundary (Phase 2) --\n";

    const mpz d("0x1111111111111111111111111111111111111111111111111111111111111111");
    const std::string pk_hex = utils::compute_pubkey(d).get_str(16);

    auto block = [&](const std::string& r, const std::string& s,
                     const std::string& z, const std::string& pk) {
        std::string b = "Signature #1\n";
        if (!r.empty()) b += "R = " + r + "\n";
        if (!s.empty()) b += "S = " + s + "\n";
        if (!z.empty()) b += "Z = " + z + "\n";
        if (!pk.empty()) b += "PubKey: " + pk + "\n";
        return b;
    };
    auto has = [](const std::string& hay, const std::string& needle) {
        return hay.find(needle) != std::string::npos;
    };

    // Well-formed block accepted.
    auto ok = SignatureParser::parse_block(block("1", "2", "abc", pk_hex));
    check(ok.has_value() && ok->valid, "well-formed signature block is accepted");
    check(ok.has_value() && ok->timestamp == 0 && !ok->timestamp_present,
          "missing optional Timestamp has deterministic absent state");

    auto bad_timestamp = SignatureParser::parse_block(
        block("1", "2", "abc", pk_hex) + "Timestamp: nope\n");
    check(bad_timestamp.has_value() && !bad_timestamp->valid &&
              has(bad_timestamp->reject_reason, "malformed Timestamp"),
          "malformed supplied Timestamp is rejected");

    // r = 0 and r >= n rejected with an actionable reason.
    auto r0 = SignatureParser::parse_block(block("0", "2", "abc", pk_hex));
    check(r0.has_value() && !r0->valid && has(r0->reject_reason, "r out of range"),
          "r = 0 rejected: '" + (r0 ? r0->reject_reason : std::string()) + "'");
    std::string n_hex = SECP256K1_N.get_str(16);
    auto rn = SignatureParser::parse_block(block(n_hex, "2", "abc", pk_hex));
    check(rn.has_value() && !rn->valid && has(rn->reject_reason, "r out of range"),
          "r = n rejected (>= curve order)");

    // Malformed / missing fields named specifically.
    auto badr = SignatureParser::parse_block(block("xyz", "2", "abc", pk_hex));
    check(badr.has_value() && !badr->valid && has(badr->reject_reason, "malformed R"),
          "non-hex R rejected as malformed");
    auto over = SignatureParser::parse_block(block(std::string(65, 'a'), "2", "abc", pk_hex));
    check(over.has_value() && !over->valid && has(over->reject_reason, "malformed R"),
          "over-length R (65 hex digits) rejected");
    auto noz = SignatureParser::parse_block(block("1", "2", "", pk_hex));
    check(noz.has_value() && !noz->valid && has(noz->reject_reason, "missing Z"),
          "missing Z field rejected");

    // Off-curve pubkey in a block rejected.
    secp256k1::Point bad = *secp256k1::pubkey_to_point(utils::compute_pubkey(d));
    bad.y = (bad.y + 1) % secp256k1::P;
    auto offc = SignatureParser::parse_block(block("1", "2", "abc",
                    secp256k1::point_to_pubkey(bad).get_str(16)));
    check(offc.has_value() && !offc->valid && has(offc->reject_reason, "not a valid secp256k1 point"),
          "off-curve PubKey in a block rejected");

    // ---- grouping / missing-pubkey policy ----
    auto mk = [](const mpz& pk) {
        Signature s; s.r = 1; s.s = 2; s.z = 3; s.pubkey = pk; s.valid = true;
        return s;
    };
    const mpz pkA = utils::compute_pubkey(d);
    const mpz pkB = utils::compute_pubkey(mpz("0x2222222222222222222222222222222222222222222222222222222222222222"));

    auto g_single = SignatureParser::validate_and_group({mk(pkA), mk(pkA), mk(pkA)}, false);
    check(g_single.ok && g_single.pubkey == pkA && has(g_single.policy, "strict"),
          "single-key group accepted under strict policy");

    auto g_mixed = SignatureParser::validate_and_group({mk(pkA), mk(pkB)}, false);
    check(!g_mixed.ok && has(g_mixed.error, "distinct public keys"),
          "mixed distinct keys rejected");

    auto g_miss = SignatureParser::validate_and_group({mk(pkA), mk(mpz(0))}, false);
    check(!g_miss.ok && has(g_miss.error, "missing a PubKey"),
          "missing PubKey rejected by default");

    auto g_allow = SignatureParser::validate_and_group({mk(pkA), mk(mpz(0))}, true);
    check(g_allow.ok && has(g_allow.policy, "best-effort"),
          "missing PubKey accepted best-effort with --allow-no-pubkey");
}

// ---------------------------------------------------------------------
// Telemetry timing is read by the live renderer while RecoveryEngine resets
// the same object. Exercise the public timing API concurrently so ThreadSanitizer
// can prove the start-time state is synchronized.
// ---------------------------------------------------------------------
void test_telemetry_timing() {
    std::cout << "-- telemetry timing synchronization --\n";
    Telemetry tel;
    tel.reset();
    tel.time_budget_sec = 1.0;

    std::atomic<bool> stop{false};
    std::atomic<bool> valid{true};
    std::thread reader([&]() {
        while (!stop.load()) {
            if (tel.elapsed_seconds() < 0.0) valid = false;
            (void)tel.deadline_exceeded();
            (void)tel.remaining_budget_seconds();
        }
    });

    for (int i = 0; i < 1000; ++i) {
        tel.reset();
        tel.time_budget_sec = 1.0;
    }
    stop = true;
    reader.join();

    check(valid.load(), "concurrent telemetry timing reads remain valid across reset");
}

// ---------------------------------------------------------------------
// secp256k1 point-arithmetic edge cases (Phase 4). Self-contained algebraic
// invariants that don't need an external reference; the exhaustive random
// cross-check against the `ecdsa` library lives in the ctest `ecc_differential`.
// ---------------------------------------------------------------------
void test_ec_point_arithmetic() {
    std::cout << "-- secp256k1 point arithmetic edge cases (Phase 4) --\n";
    using namespace secp256k1;
    const Point O{mpz(0), mpz(0), true};

    check(points_equal(point_add(G, O), G), "G + O == G (identity on the right)");
    check(points_equal(point_add(O, G), G), "O + G == G (identity on the left)");

    // Adding a point to its negation gives O.
    Point negG{G.x, (P - G.y) % P, false};
    check(point_add(G, negG).infinity, "G + (-G) == O");

    // Doubling via add and via double must agree, and be on-curve.
    Point dbl_add = point_add(G, G);
    Point dbl_fn = point_double(G);
    check(points_equal(dbl_add, dbl_fn), "point_add(G,G) == point_double(G)");
    check(is_on_curve(dbl_fn), "2G is on the curve");

    // Scalar-mult basics.
    check(points_equal(scalar_mult(mpz(1), G), G), "1*G == G");
    check(points_equal(scalar_mult(mpz(2), G), dbl_fn), "2*G == point_double(G)");
    check(scalar_mult(mpz(0), G).infinity, "0*G == O");

    // (n-1)*G == -G  (group order n), a strong end-of-range check.
    Point n_minus_1_G = scalar_mult(N - 1, G);
    check(points_equal(n_minus_1_G, negG), "(n-1)*G == -G");
    // n*G == O.
    check(scalar_mult(N, G).infinity, "n*G == O");
}

// Independent known-answer vectors for the verify/decide path. The private
// scalars, uncompressed+compressed pubkeys, and real ECDSA signatures (r,s,z)
// below were produced OUTSIDE this codebase (python `ecdsa`), so they exercise
// pubkey derivation, SEC1 parsing, the pubkey gate, and genuine ECDSA
// verification against an external oracle -- not against our own arithmetic.
// This is the coverage the synthetic recovery fixtures never provided: they
// compare recovered d as an integer and never touch this crypto. Case 1 is a
// deliberately HIGH-S signature, so it also locks the low-S normalization path.
void test_known_answer_verify() {
    std::cout << "-- known-answer verify/decide vectors (external oracle) --\n";
    struct KA { const char *tag,*d,*unc,*comp,*r,*s,*sHi,*z; };
    const KA cases[2] = {
        {"highS",
         "0x0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d",
         "0x04d0de0aaeaefad02b8bdc8a01a1b8b11c696bd3d66a2c5f10780d95b7df42645cd85228a6fb29940e858e7e55842ae2bd115d1ed7cc0e82d934e929c97648cb0a",
         "0x02d0de0aaeaefad02b8bdc8a01a1b8b11c696bd3d66a2c5f10780d95b7df42645c",
         "0xc1dbed1bfc44d58100bc55e23790026983a4d17b1b6acd0fd96d3a602e2318b3",
         "0xefc9bf65a63452c9f721b8a6a693afd0be3a889e9974f3a550a5d67d946732ca",
         "0x1036409a59cbad3608de4759596c502dfc74544815d3ac966f2c880f3bcf0e77",
         "0x171c58425664fcbcf27ffe26d6a6e1c56bc1ca47db252f4761ac29577819d0a0"},
        {"lowS",
         "0xdeadbeefcafebabe0000000000000000000000000000000000000000feedface",
         "0x04d4f4a53a5180ba7282bfe3492246bfcee5102b67d6279565ff26ed3d747c62b80ffccbf501a17cb8d3e7fc5b55df6dbc014cac71ac2121881db6e5ad8016ef92",
         "0x02d4f4a53a5180ba7282bfe3492246bfcee5102b67d6279565ff26ed3d747c62b8",
         "0x88427857323b5eb739cae8232e1e841b53e79c6cfc37df891d7e16f5ebd2f47f",
         "0x6dea50fe51671b3139229207a3c563667ea2c8caee18934a1cf249c87ea74ffe",
         "0x9215af01ae98e4cec6dd6df85c3a9c983c0c141bc1300cf1a2e014c4518ef143",
         "0x2a23cc5c9cddbffcc4b38aef6416fff287bb69a4cdeb361f3a0d6e7a24d5b5c0"},
    };
    for (const auto& c : cases) {
        mpz d(c.d), unc(c.unc), comp(c.comp), r(c.r), s(c.s), sHi(c.sHi), z(c.z);
        std::string t = c.tag;
        // Genuine ECDSA verification, both malleable signature forms.
        check(Verifier::verify_ecdsa_equation(d, r, s, z),
              t + ": real (r,s,z) verifies under d*G");
        check(Verifier::verify_ecdsa_equation(d, r, sHi, z),
              t + ": malleable (r,n-s,z) also verifies (low-S normalized)");
        check(!Verifier::verify_ecdsa_equation(d + 1, r, s, z),
              t + ": wrong d is rejected by the ECDSA equation");
        // Pubkey gate: derive + compare, uncompressed and compressed.
        check(utils::verify_pubkey(d, unc), t + ": d matches uncompressed pubkey");
        check(utils::verify_pubkey(d, comp), t + ": d matches compressed pubkey");
        check(!utils::verify_pubkey(d + 1, unc), t + ": wrong d fails the pubkey gate");
        // Pubkey derivation known-answer.
        check(utils::compute_pubkey(d) == unc, t + ": compute_pubkey(d) == known uncompressed");
    }
}

void test_fork_pool() {
    std::cout << "-- fork_pool: process-isolated reduction primitive --\n";
    // 1. round-trip: child returns an mpz -> fork_reduce returns exactly it.
    auto r1 = fork_pool::fork_reduce([]() -> std::optional<mpz> {
        return mpz("123456789abcdef", 16); }, 10.0);
    check(r1.has_value() && *r1 == mpz("123456789abcdef", 16),
          "fork_pool: fork_reduce round-trips a child result");

    // 2. kill-on-timeout: a child that sleeps past the timeout is killed, nullopt.
    auto t0 = std::chrono::steady_clock::now();
    auto r2 = fork_pool::fork_reduce([]() -> std::optional<mpz> {
        ::sleep(30); return mpz(1); }, 0.5);
    double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    int st; pid_t leftover = ::waitpid(-1, &st, WNOHANG);
    check(!r2.has_value() && el < 3.0 && leftover <= 0,
          "fork_pool: fork_reduce kills on timeout and reaps (no zombie)");

    // 3. run_until_first: one unit returns a value (others sleep) -> that value,
    //    promptly, and all children reaped.
    std::vector<fork_pool::Work> works;
    for (int i = 0; i < 4; ++i) {
        works.push_back([i]() -> std::optional<mpz> {
            if (i == 2) return mpz("abc", 16);
            ::sleep(30); return std::nullopt;
        });
    }
    auto t1 = std::chrono::steady_clock::now();
    auto r3 = fork_pool::run_until_first(works, 4, 20.0);
    double el3 = std::chrono::duration<double>(std::chrono::steady_clock::now() - t1).count();
    pid_t leftover3 = ::waitpid(-1, &st, WNOHANG);
    check(r3.has_value() && *r3 == mpz("abc", 16) && el3 < 5.0 && leftover3 <= 0,
          "fork_pool: run_until_first returns the winner and kills/reaps losers");

    // 4. any_spawned: set true on a normal run that successfully forks a child,
    //    regardless of that child's result (invariant 6 signal wiring).
    bool any_spawned = false;
    std::vector<fork_pool::Work> works4;
    works4.push_back([]() -> std::optional<mpz> { return mpz("42", 16); });
    auto r4 = fork_pool::run_until_first(works4, 1, 10.0, &any_spawned);
    check(r4.has_value() && *r4 == mpz("42", 16) && any_spawned,
          "fork_pool: run_until_first sets any_spawned=true on a successful spawn");
}

// ---------------------------------------------------------------------
// Tier 2.7 characterization: locks the SEMANTIC tuple {key, success,
// method_used} + determinism across every route-plan shape and acceptance
// policy, so the routing refactor is provably behavior-preserving. Each case
// builds signatures with a known d, so the expected key is self-evident.
// ---------------------------------------------------------------------
void test_route_characterization() {
    std::cout << "-- route characterization (Tier 2.7 semantic-equivalence lock) --\n";
    const mpz d("0x0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0");
    const mpz pubkey = utils::compute_pubkey(d);

    auto run_case = [](const std::vector<Signature>& sigs, RecoveryMethod force,
                       const mpz& omega, const mpz& bound,
                       const mpz& lcg_a, const mpz& lcg_b, double budget, bool explicit_budget) {
        Telemetry tel;
        auto pairs = PairComputer::compute_pairs(sigs, &tel);
        RecoveryEngine engine(tel);
        return engine.run(sigs, pairs, force, 0, budget, DEFAULT_SAMPLING_SEED,
                          omega, bound, lcg_a, lcg_b, 0.0, explicit_budget);
    };

    // (A) CLOSED_FORM: repeated nonce -> REPEATED_NONCE.
    {
        const mpz kr("0x00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef");
        std::vector<Signature> s;
        s.push_back(make_sig(d, mpz("0xdeadbeef01"), kr, pubkey, 1));
        s.push_back(make_sig(d, mpz("0xdeadbeef02"), kr, pubkey, 2));
        auto r = run_case(s, RecoveryMethod::AUTO, 0, 0, 0, 0, 0.0, false);
        check(r.success && r.method_used == RecoveryMethod::REPEATED_NONCE && r.private_key == d,
              "repeated-nonce -> {success, REPEATED_NONCE, key==d}");
    }

    // (B) CLOSED_FORM: unknown-(a,b) LCG -> LINEAR.
    {
        const mpz a("0x9e3779b97f4a7c15abcdef0123456789abcdef0123456789abcdef0123456789");
        const mpz b("0x1234567890fedcba1234567890fedcba1234567890fedcba1234567890fedcba");
        std::vector<Signature> s; mpz k = mpz("0xdeadbeefcafef00d1122334455667788990011223344556677889900aabbccdd") % SECP256K1_N;
        for (int i = 0; i < 8; ++i) { auto sg = make_sig(d, mpz(5000 + i), k, pubkey, i + 1);
            sg.timestamp = i + 1; sg.timestamp_present = true; s.push_back(sg); k = (a * k + b) % SECP256K1_N; }
        auto r = run_case(s, RecoveryMethod::AUTO, 0, 0, 0, 0, 0.0, false);
        check(r.success && r.method_used == RecoveryMethod::LINEAR && r.private_key == d,
              "unknown-(a,b) LCG -> {success, LINEAR, key==d}");
    }

    // (C) BEST_EFFORT dispatch: known-LSB -> LATTICE (fast: small high parts).
    {
        const int b = 32; const mpz two_b = mpz(1) << b;
        std::mt19937_64 rng(0xC0FFEEULL);
        std::vector<Signature> s;
        for (size_t i = 1; i <= 40; ++i) {
            mpz khigh = mpz(static_cast<unsigned long>(rng() % (1ull << 30))) + 1;
            mpz c = mpz(static_cast<unsigned long>((rng() % (1ull << b)) | 1ull));
            auto sg = make_sig(d, mpz(2000 + i), khigh * two_b + c, pubkey, i);
            sg.known_low_bits = b; sg.known_low_value = c; s.push_back(sg);
        }
        auto r = run_case(s, RecoveryMethod::AUTO, 0, 0, 0, 0, 0.0, false);
        check(r.success && r.method_used == RecoveryMethod::LATTICE && r.private_key == d,
              "known-LSB -> {success, LATTICE, key==d}");
        // Regression lock for the dispatch-win bias_profile fix: a LATTICE win via
        // the dispatch step must report the resolved profile (type/leaked bits/
        // detected), not the default NONE/0 that blanked out before the fix.
        check(r.bias_profile.type == BiasType::LSB && r.bias_profile.bias_detected &&
              r.bias_profile.estimated_leaked_bits == static_cast<double>(b),
              "dispatch LATTICE win reports resolved bias_profile (LSB, leaked==b), not NONE/0");
    }

    // (D) VERIFIED_ONLY hint: modulo/EHNP -> MODULO.
    {
        const mpz omega = mpz(1) << 48, bound = mpz(1) << 8;
        const mpz mu_bound = SECP256K1_N / omega;
        std::mt19937_64 rng(0x6d6f64756c6fULL);
        auto rb = [&](int bits){ mpz v=0; for(int i=0;i<bits;i+=32){v<<=32; v+=static_cast<unsigned long>(rng()&0xffffffffULL);} return v; };
        std::vector<Signature> s;
        for (size_t i = 1; i <= 16; ++i) { mpz k = (rb(64) % bound) + omega * (rb(256) % mu_bound); if (k==0) k=1;
            s.push_back(make_sig(d, mpz(3000 + static_cast<long>(i)), k, pubkey, i)); }
        auto r = run_case(s, RecoveryMethod::AUTO, omega, bound, 0, 0, 0.0, false);
        check(r.success && r.method_used == RecoveryMethod::MODULO && r.private_key == d,
              "modulo hint -> {success, MODULO, key==d}");

        // (D2) BEST_EFFORT no-pubkey modulo hint: recover_modulo returns an
        // UNVERIFIED best-effort candidate (no pubkey to gate against); the plan
        // has no last-resort steps, so it becomes the provisional result and the
        // final strict verify (against the signatures, not a pubkey) recovers d.
        // Regression lock for the VERIFIED_ONLY->BEST_EFFORT fix: VERIFIED_ONLY
        // dropped this candidate and reported "No candidate produced (modulo/EHNP)".
        auto nopk = s; for (auto& x : nopk) x.pubkey = 0;
        auto r2 = run_case(nopk, RecoveryMethod::AUTO, omega, bound, 0, 0, 0.0, false);
        check(r2.success && r2.private_key == d,
              "no-pubkey modulo hint -> {success, key==d} via final strict verify");
    }

    // (E) Determinism: repeated-nonce case twice yields identical tuple.
    {
        const mpz kr("0x00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef");
        std::vector<Signature> s;
        s.push_back(make_sig(d, mpz("0xdeadbeef01"), kr, pubkey, 1));
        s.push_back(make_sig(d, mpz("0xdeadbeef02"), kr, pubkey, 2));
        auto r1 = run_case(s, RecoveryMethod::AUTO, 0, 0, 0, 0, 0.0, false);
        auto r2 = run_case(s, RecoveryMethod::AUTO, 0, 0, 0, 0, 0.0, false);
        check(r1.success == r2.success && r1.method_used == r2.method_used &&
              r1.private_key_hex == r2.private_key_hex,
              "determinism: identical {success, method, key} across runs");
    }

    // (F) Failure paths: honest success==false, preserved exactly.
    {
        // Unbiased + pubkey + tiny explicit budget -> reaches last-resort, fails.
        std::mt19937_64 rng(0xabc); std::vector<Signature> s;
        for (size_t i = 1; i <= 20; ++i) { mpz k=0; for(int b=0;b<256;b+=32){k<<=32; k+=(unsigned long)(rng()&0xffffffffUL);}
            k %= SECP256K1_N; if(k==0)k=1; s.push_back(make_sig(d, mpz(7000+(long)i), k, pubkey, i)); }
        auto r = run_case(s, RecoveryMethod::AUTO, 0, 0, 0, 0, 0.5, true);
        check(!r.success, "unbiased+pubkey -> honest failure through last-resort");

        // Forced LINEAR on non-LCG data -> honest failure.
        auto rl = run_case(s, RecoveryMethod::LINEAR, 0, 0, 0, 0, 0.5, true);
        check(!rl.success, "forced-LINEAR on non-LCG -> honest failure");

        // No pubkey -> last-resort skipped, honest failure.
        auto nopk = s; for (auto& x : nopk) x.pubkey = 0;
        auto rn = run_case(nopk, RecoveryMethod::AUTO, 0, 0, 0, 0, 0.5, true);
        check(!rn.success, "no-pubkey unbiased -> honest failure, last-resort skipped");
    }
}

// ---------------------------------------------------------------------
// Tier 2.7 executor semantics: synthetic RouteSteps exercise every
// acceptance policy + the short-circuit that guarantees lazy profiling
// (later steps never run after a terminal win). Uses a real key/pubkey so
// the executor's pubkey-verify gate behaves as in production.
// ---------------------------------------------------------------------
void test_route_executor() {
    std::cout << "-- route executor acceptance semantics (Tier 2.7) --\n";
    const mpz d("0x0a1b2c3d4e5f60718293a4b5c6d7e8f9000102030405060708090a0b0c0d0e0f");
    const mpz pubkey = utils::compute_pubkey(d);
    const mpz wrong("0x000000000000000000000000000000000000000000000000000000000000002a"); // 42, wrong key
    const mpz wrong2("0x000000000000000000000000000000000000000000000000000000000000002b"); // 43, also wrong

    auto mk = [](const std::string& n, AcceptPolicy p, bool gated,
                 std::optional<mpz> cand, RecoveryMethod m, int* ran) {
        RouteStep s; s.name = n; s.accept = p; s.ceiling_gated = gated;
        s.attempt = [cand, ran]() { if (ran) (*ran)++; return cand; };
        s.on_win = [m](RecoveryResult& r) { r.method_used = m; };
        return s;
    };

    Telemetry tel; RecoveryEngine engine(tel);

    // (1) CLOSED_FORM short-circuits: step B (and its counter) never runs.
    int ranB = 0;
    RoutePlan p1 = {
        mk("A", AcceptPolicy::CLOSED_FORM, false, d, RecoveryMethod::REPEATED_NONCE, nullptr),
        mk("B", AcceptPolicy::VERIFIED_ONLY, false, d, RecoveryMethod::AUTO, &ranB),
    };
    RecoveryResult r1;
    bool ok1 = engine.execute_route_plan(p1, pubkey, 0.0, r1);
    check(ok1 && r1.private_key == d && r1.method_used == RecoveryMethod::REPEATED_NONCE && ranB == 0,
          "CLOSED_FORM winner short-circuits: later steps never invoked (laziness)");

    // (2) BEST_EFFORT unverified -> provisional; later VERIFIED_ONLY overrides.
    RoutePlan p2 = {
        mk("disp", AcceptPolicy::BEST_EFFORT, false, wrong, RecoveryMethod::LATTICE, nullptr),
        mk("lr",   AcceptPolicy::VERIFIED_ONLY, false, d, RecoveryMethod::AUTO, nullptr),
    };
    RecoveryResult r2;
    bool ok2 = engine.execute_route_plan(p2, pubkey, 0.0, r2);
    check(ok2 && r2.private_key == d && r2.method_used == RecoveryMethod::AUTO,
          "BEST_EFFORT unverified is provisional; later verified wins");

    // (3) All unverified BEST_EFFORT: keep FIRST provisional, method from step 1.
    // Both candidates must be genuinely unverifiable against `pubkey` (neither
    // is d) -- using the real key `d` here would itself pubkey-verify and
    // become a terminal winner per the executor's own contract, defeating
    // the point of this case.
    RoutePlan p3 = {
        mk("d1", AcceptPolicy::BEST_EFFORT, false, wrong,  RecoveryMethod::LATTICE,  nullptr),
        mk("d2", AcceptPolicy::BEST_EFFORT, false, wrong2, RecoveryMethod::FALLBACK, nullptr),
    };
    RecoveryResult r3;
    bool ok3 = engine.execute_route_plan(p3, pubkey, 0.0, r3);
    check(ok3 && r3.private_key == wrong && r3.method_used == RecoveryMethod::LATTICE,
          "keep-first-unverified: first BEST_EFFORT provisional survives");

    // (4) ceiling_gated step is skipped when overall_ceiling already exceeded.
    tel.reset(); tel.time_budget_sec = 0.0;
    // Force elapsed > ceiling by using a tiny ceiling and a short sleep.
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    int ranG = 0;
    RoutePlan p4 = { mk("gated", AcceptPolicy::VERIFIED_ONLY, true, d, RecoveryMethod::AUTO, &ranG) };
    RecoveryResult r4;
    bool ok4 = engine.execute_route_plan(p4, pubkey, 0.001, r4);
    check(!ok4 && ranG == 0, "ceiling_gated step skipped once overall_ceiling exceeded");

    // (5) No candidate anywhere -> returns false.
    RoutePlan p5 = { mk("miss", AcceptPolicy::VERIFIED_ONLY, false, std::nullopt, RecoveryMethod::AUTO, nullptr) };
    RecoveryResult r5;
    bool ok5 = engine.execute_route_plan(p5, pubkey, 0.0, r5);
    check(!ok5, "empty plan result -> false (no candidate)");
}

// ---------------------------------------------------------------------
// Tier 2.7 planner structure: build_route_plan is private, so assert plan
// SHAPE indirectly through run()-level behavior already covered by the
// characterization test, PLUS a direct laziness probe: a repeated-nonce win
// must not invoke the profiler. Observable: BiasProfiler sets tel.confidence
// (neg_log10_p) only when it runs; a pre-scan win leaves it at the reset 0.
// ---------------------------------------------------------------------
void test_route_planner() {
    std::cout << "-- route planner laziness (Tier 2.7) --\n";
    const mpz d("0x1122334455667788112233445566778811223344556677881122334455667788");
    const mpz pubkey = utils::compute_pubkey(d);
    const mpz kr("0x00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef");
    std::vector<Signature> s;
    s.push_back(make_sig(d, mpz("0xdeadbeef01"), kr, pubkey, 1));
    s.push_back(make_sig(d, mpz("0xdeadbeef02"), kr, pubkey, 2));
    Telemetry tel;
    auto pairs = PairComputer::compute_pairs(s, &tel);
    RecoveryEngine engine(tel);
    RecoveryResult r = engine.run(s, pairs);
    check(r.success && r.method_used == RecoveryMethod::REPEATED_NONCE,
          "repeated-nonce recovers via closed-form pre-scan");
    check(tel.confidence.load() == 0.0,
          "lazy profiling: profiler never ran on a pre-scan win (confidence stays 0)");
}

// Tier 2.8: durable per-run audit of every recovery route's disposition.
void test_route_log_telemetry() {
    std::cout << "-- Telemetry route_log (Tier 2.8) --\n";
    Telemetry tel;
    tel.reset();
    check(tel.get_route_log().empty(), "route_log empty after reset");
    tel.log_route("repeated-nonce", RouteOutcome::Attempted, "no candidate");
    tel.log_route("lcg", RouteOutcome::Recovered, "closed-form");
    tel.log_route("dispatch", RouteOutcome::NotReached, "recovered earlier");
    auto log = tel.get_route_log();
    check(log.size() == 3, "three records logged");
    check(log[0].name == "repeated-nonce" && log[0].outcome == RouteOutcome::Attempted &&
          log[0].detail == "no candidate", "record 0 fields");
    check(log[1].name == "lcg" && log[1].outcome == RouteOutcome::Recovered, "record 1 recovered");
    check(log[2].outcome == RouteOutcome::NotReached, "record 2 not-reached");
    tel.reset();
    check(tel.get_route_log().empty(), "reset clears route_log");
}

void test_route_log_executor() {
    std::cout << "-- executor route logging (Tier 2.8) --\n";
    const mpz d("0x0a1b2c3d4e5f60718293a4b5c6d7e8f9000102030405060708090a0b0c0d0e0f");
    const mpz pubkey = utils::compute_pubkey(d);
    const mpz wrong("0x000000000000000000000000000000000000000000000000000000000000002a");

    auto mk = [](const std::string& n, AcceptPolicy p, bool gated,
                 std::optional<mpz> cand) {
        RouteStep s; s.name = n; s.accept = p; s.ceiling_gated = gated;
        s.attempt = [cand]() { return cand; };
        s.on_win = [](RecoveryResult&) {};
        return s;
    };

    // (1) Verified winner -> Recovered; later step -> NotReached.
    {
        Telemetry tel; tel.reset(); RecoveryEngine engine(tel);
        RoutePlan p = { mk("a", AcceptPolicy::CLOSED_FORM, false, d),
                        mk("b", AcceptPolicy::VERIFIED_ONLY, false, d) };
        RecoveryResult r; engine.execute_route_plan(p, pubkey, 0.0, r);
        auto log = tel.get_route_log();
        check(log.size() == 2 && log[0].name == "a" && log[0].outcome == RouteOutcome::Recovered,
              "winner logged Recovered");
        check(log[1].name == "b" && log[1].outcome == RouteOutcome::NotReached,
              "post-winner step logged NotReached");
    }
    // (2) No candidate -> Attempted "no candidate".
    {
        Telemetry tel; tel.reset(); RecoveryEngine engine(tel);
        RoutePlan p = { mk("miss", AcceptPolicy::VERIFIED_ONLY, false, std::nullopt) };
        RecoveryResult r; engine.execute_route_plan(p, pubkey, 0.0, r);
        auto log = tel.get_route_log();
        check(log.size() == 1 && log[0].outcome == RouteOutcome::Attempted &&
              log[0].detail == "no candidate", "miss logged Attempted/no candidate");
    }
    // (3) Best-effort unverified that becomes the result -> stays Attempted at the
    // executor level; run() is the one that finalizes it to Recovered after strict
    // verify (Tier 2.8 refinement), so calling execute_route_plan directly (as here)
    // must NOT promote it.
    {
        Telemetry tel; tel.reset(); RecoveryEngine engine(tel);
        RoutePlan p = { mk("be", AcceptPolicy::BEST_EFFORT, false, wrong) };
        RecoveryResult r; engine.execute_route_plan(p, pubkey, 0.0, r);
        auto log = tel.get_route_log();
        check(log.size() == 1 && log[0].outcome == RouteOutcome::Attempted &&
              log[0].detail == "unverified best-effort",
              "sole unverified best-effort stays Attempted (executor alone does not promote)");
    }
    // (4) ceiling-gated skipped once ceiling exceeded -> Skipped.
    {
        Telemetry tel; tel.reset();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        RecoveryEngine engine(tel);
        RoutePlan p = { mk("g", AcceptPolicy::VERIFIED_ONLY, true, d) };
        RecoveryResult r; engine.execute_route_plan(p, pubkey, 0.001, r);
        auto log = tel.get_route_log();
        check(log.size() == 1 && log[0].outcome == RouteOutcome::Skipped &&
              log[0].detail == "budget/ceiling reached", "ceiling-skip logged Skipped");
    }
    // (5) step.detail() is used when set.
    {
        Telemetry tel; tel.reset(); RecoveryEngine engine(tel);
        RouteStep s = mk("disp", AcceptPolicy::CLOSED_FORM, false, d);
        s.detail = []() { return std::string("LATTICE (+alt-bias)"); };
        RoutePlan p = { s };
        RecoveryResult r; engine.execute_route_plan(p, pubkey, 0.0, r);
        auto log = tel.get_route_log();
        check(log.size() == 1 && log[0].detail == "LATTICE (+alt-bias)",
              "step.detail() overrides default detail");
    }
}

void test_route_log_scenarios() {
    std::cout << "-- route_log end-to-end scenarios (Tier 2.8) --\n";
    const mpz d("0x1122334455667788112233445566778811223344556677881122334455667788");
    const mpz pubkey = utils::compute_pubkey(d);

    auto find = [](const std::vector<RouteRecord>& log, const std::string& name)
        -> const RouteRecord* {
        for (const auto& r : log) if (r.name == name) return &r;
        return nullptr;
    };
    auto no_dupes = [](const std::vector<RouteRecord>& log) {
        for (size_t a = 0; a < log.size(); ++a)
            for (size_t b = a + 1; b < log.size(); ++b)
                if (log[a].name == log[b].name) return false;
        return true;
    };

    // (A) Repeated-nonce win: repeated-nonce Recovered; all later routes NotReached.
    {
        const mpz kr("0x00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef");
        std::vector<Signature> s;
        s.push_back(make_sig(d, mpz("0xdeadbeef01"), kr, pubkey, 1));
        s.push_back(make_sig(d, mpz("0xdeadbeef02"), kr, pubkey, 2));
        Telemetry tel; auto pairs = PairComputer::compute_pairs(s, &tel);
        RecoveryEngine engine(tel); engine.run(s, pairs);
        auto log = tel.get_route_log();
        check(no_dupes(log), "(A) no duplicate route names");
        auto* rn = find(log, "repeated-nonce");
        check(rn && rn->outcome == RouteOutcome::Recovered, "(A) repeated-nonce Recovered");
        auto* lr = find(log, "shared-prefix");
        check(lr && lr->outcome == RouteOutcome::NotReached, "(A) shared-prefix NotReached");
    }

    // (B) No-pubkey unbiased: last-resort routes Skipped "no pubkey"; dispatch Attempted.
    {
        std::mt19937_64 rng(0xabc); std::vector<Signature> s;
        for (size_t i = 1; i <= 20; ++i) { mpz k=0; for(int b=0;b<256;b+=32){k<<=32; k+=(unsigned long)(rng()&0xffffffffUL);}
            k %= SECP256K1_N; if(k==0)k=1; auto sg = make_sig(d, mpz(7000+(long)i), k, pubkey, i); sg.pubkey=0; s.push_back(sg); }
        Telemetry tel; auto pairs = PairComputer::compute_pairs(s, &tel);
        RecoveryEngine engine(tel);
        engine.run(s, pairs, RecoveryMethod::AUTO, 0, 0.5, DEFAULT_SAMPLING_SEED,
                   mpz(0), mpz(0), mpz(0), mpz(0), 0.0, true);
        auto log = tel.get_route_log();
        check(no_dupes(log), "(B) no duplicate route names");
        for (const char* n : {"shared-prefix", "ransac", "modulo-sweep", "sieve-ladder"}) {
            auto* r = find(log, n);
            check(r && r->outcome == RouteOutcome::Skipped && r->detail.find("no pubkey") != std::string::npos,
                  std::string("(B) ") + n + " Skipped no-pubkey");
        }
        auto* dp = find(log, "dispatch");
        check(dp && dp->outcome == RouteOutcome::Attempted, "(B) dispatch Attempted");
    }

    // (C) Forced LINEAR on non-LCG: dispatch + last-resort Skipped "excluded by forced LINEAR".
    {
        std::mt19937_64 rng(0xdd); std::vector<Signature> s;
        for (size_t i = 1; i <= 10; ++i) { mpz k=0; for(int b=0;b<256;b+=32){k<<=32; k+=(unsigned long)(rng()&0xffffffffUL);}
            k %= SECP256K1_N; if(k==0)k=1; s.push_back(make_sig(d, mpz(8000+(long)i), k, pubkey, i)); }
        Telemetry tel; auto pairs = PairComputer::compute_pairs(s, &tel);
        RecoveryEngine engine(tel);
        engine.run(s, pairs, RecoveryMethod::LINEAR, 0, 0.5, DEFAULT_SAMPLING_SEED,
                   mpz(0), mpz(0), mpz(0), mpz(0), 0.0, true);
        auto log = tel.get_route_log();
        check(no_dupes(log), "(C) no duplicate route names");
        auto* dp = find(log, "dispatch");
        check(dp && dp->outcome == RouteOutcome::Skipped &&
              dp->detail.find("forced LINEAR") != std::string::npos,
              "(C) dispatch Skipped excluded-by-forced-LINEAR");
    }

    // (D) Known-LSB LATTICE win: dispatch Recovered, detail contains "LATTICE".
    {
        const int b = 32; const mpz two_b = mpz(1) << b; std::mt19937_64 rng(0xC0FFEEULL);
        std::vector<Signature> s;
        for (size_t i = 1; i <= 40; ++i) {
            mpz khigh = mpz(static_cast<unsigned long>(rng() % (1ull << 30))) + 1;
            mpz c = mpz(static_cast<unsigned long>((rng() % (1ull << b)) | 1ull));
            auto sg = make_sig(d, mpz(2000 + i), khigh * two_b + c, pubkey, i);
            sg.known_low_bits = b; sg.known_low_value = c; s.push_back(sg);
        }
        Telemetry tel; auto pairs = PairComputer::compute_pairs(s, &tel);
        RecoveryEngine engine(tel); engine.run(s, pairs);
        auto log = tel.get_route_log();
        auto* dp = find(log, "dispatch");
        check(dp && dp->outcome == RouteOutcome::Recovered &&
              dp->detail.find("LATTICE") != std::string::npos,
              "(D) dispatch Recovered via LATTICE");
    }

    // (E) Determinism: two runs of the same input produce identical route_log.
    {
        const mpz kr("0x00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef00abcdef");
        std::vector<Signature> s;
        s.push_back(make_sig(d, mpz("0xdeadbeef01"), kr, pubkey, 1));
        s.push_back(make_sig(d, mpz("0xdeadbeef02"), kr, pubkey, 2));
        Telemetry t1; auto p1 = PairComputer::compute_pairs(s, &t1); RecoveryEngine(t1).run(s, p1);
        Telemetry t2; auto p2 = PairComputer::compute_pairs(s, &t2); RecoveryEngine(t2).run(s, p2);
        auto l1 = t1.get_route_log(), l2 = t2.get_route_log();
        bool same = l1.size() == l2.size();
        for (size_t k = 0; same && k < l1.size(); ++k)
            same = l1[k].name == l2[k].name && l1[k].outcome == l2[k].outcome && l1[k].detail == l2[k].detail;
        check(same, "(E) route_log deterministic across runs");
    }

    // (F) No-pubkey SUCCESS: mirror of (D) but with no pubkey on any signature.
    // The dispatch step's candidate is unverified at the executor level (no pubkey
    // to check against), so it stays provisional/Attempted there; run()'s final
    // strict verify recovers the real key and finalizes the route to Recovered.
    {
        const int b = 32; const mpz two_b = mpz(1) << b; std::mt19937_64 rng(0xC0FFEEULL);
        std::vector<Signature> s;
        for (size_t i = 1; i <= 40; ++i) {
            mpz khigh = mpz(static_cast<unsigned long>(rng() % (1ull << 30))) + 1;
            mpz c = mpz(static_cast<unsigned long>((rng() % (1ull << b)) | 1ull));
            auto sg = make_sig(d, mpz(2000 + i), khigh * two_b + c, pubkey, i);
            sg.known_low_bits = b; sg.known_low_value = c; sg.pubkey = 0; s.push_back(sg);
        }
        Telemetry tel; auto pairs = PairComputer::compute_pairs(s, &tel);
        RecoveryEngine engine(tel);
        RecoveryResult res = engine.run(s, pairs);
        check(res.success, "(F) no-pubkey known-LSB recovers via final strict verify");
        auto log = tel.get_route_log();
        check(no_dupes(log), "(F) no duplicate route names");
        auto* dp = find(log, "dispatch");
        check(dp && dp->outcome == RouteOutcome::Recovered,
              "(F) dispatch finalized to Recovered by run() after strict verify");
    }

    // (G) Modulo hint on non-windowed data: modulo-hint is a plan step (Attempted),
    //     dispatch + last-resort are excluded "forced/hinted MODULO", and the
    //     exactly-once invariant holds for the one mode whose plan step name
    //     (modulo-hint) shares a prefix with an excluded name (modulo-sweep).
    {
        const mpz omega = mpz(1) << 48, bound = mpz(1) << 8;
        std::mt19937_64 rng(0xef); std::vector<Signature> s;
        for (size_t i = 1; i <= 12; ++i) {
            mpz k = 0; for (int b = 0; b < 256; b += 32) { k <<= 32; k += (unsigned long)(rng() & 0xffffffffUL); }
            k %= SECP256K1_N; if (k == 0) k = 1;
            s.push_back(make_sig(d, mpz(9000 + (long)i), k, pubkey, i));
        }
        Telemetry tel; auto pairs = PairComputer::compute_pairs(s, &tel);
        RecoveryEngine engine(tel);
        engine.run(s, pairs, RecoveryMethod::AUTO, 0, 0.5, DEFAULT_SAMPLING_SEED,
                   omega, bound, mpz(0), mpz(0), 0.0, true);
        auto log = tel.get_route_log();
        check(no_dupes(log), "(G) modulo-hint: no duplicate route names");
        check(find(log, "modulo-hint") != nullptr, "(G) modulo-hint present as a plan step");
        for (const char* n : {"dispatch", "shared-prefix", "ransac", "modulo-sweep", "sieve-ladder"}) {
            auto* r = find(log, n);
            check(r && r->outcome == RouteOutcome::Skipped &&
                  r->detail.find("MODULO") != std::string::npos,
                  std::string("(G) ") + n + " Skipped forced/hinted MODULO");
        }
    }
}

} // namespace

int main() {
    std::cout << "=== Fast isolated unit tests ===\n\n";

    test_poisson_upper_tail();
    std::cout << "\n";
    test_lsb_transform_exactness();
    std::cout << "\n";
    test_pivot_elimination_algebra();
    std::cout << "\n";
    test_pubkey_roundtrip();
    std::cout << "\n";
    test_ecdsa_equation_verification();
    std::cout << "\n";
    test_lattice_basis_construction();
    std::cout << "\n";
    test_norm_ordered_harvest();
    std::cout << "\n";
    test_shared_prefix_construction();
    std::cout << "\n";
    test_ransac_resample();
    std::cout << "\n";
    test_norm_ordered_harvest_above_cap();
    std::cout << "\n";
    test_curve_membership();
    std::cout << "\n";
    test_repeated_nonce();
    std::cout << "\n";
    test_known_lsb();
    std::cout << "\n";
    test_per_signature_leaked_bits();
    std::cout << "\n";
    test_sieve_estimator();
    test_last_resort_helpers();
    std::cout << "\n";
    test_sieve_config();
    test_bounded_worker();
    std::cout << "\n";
    test_modulo_ehnp();
    std::cout << "\n";
    test_linear_nonce();
    test_last_resort_stage();
    std::cout << "\n";
    test_compressed_pubkey();
    std::cout << "\n";
    test_input_validation_and_grouping();
    std::cout << "\n";
    test_telemetry_timing();
    std::cout << "\n";
    test_ec_point_arithmetic();
    std::cout << "\n";
    test_known_answer_verify();
    std::cout << "\n";
    test_fork_pool();
    std::cout << "\n";
    test_route_characterization();
    std::cout << "\n";
    test_route_executor();
    std::cout << "\n";
    test_route_planner();
    std::cout << "\n";
    test_route_log_telemetry();
    std::cout << "\n";
    test_route_log_executor();
    std::cout << "\n";
    test_route_log_scenarios();

    std::cout << "\n=== " << (g_checks - g_failures) << "/" << g_checks << " checks passed ===\n";
    return g_failures == 0 ? 0 : 1;
}
