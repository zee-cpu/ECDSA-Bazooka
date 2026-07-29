#include "ec.h"
#include <secp256k1.h>
#include <cstring>
#include <cstdio>

// All elliptic-curve arithmetic is delegated to libsecp256k1 (the vetted
// Bitcoin Core implementation). This translation unit keeps the project's
// mpz-based `Point` API and SEC1-integer conventions, but every curve
// operation underneath -- scalar multiplication, point addition, on-curve
// validation, SEC1 parsing, and the verify/decide primitives -- runs through
// libsecp256k1. There is intentionally no hand-rolled field arithmetic here.

namespace secp256k1 {

const mpz P("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
const mpz N("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

// Generator G (secp256k1)
const Point G = {
    mpz("0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
    mpz("0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
    false
};

// ---------------------------------------------------------------------------
// libsecp256k1 context + mpz<->bytes helpers (file-local)
// ---------------------------------------------------------------------------

// One process-lifetime context. C++11 guarantees thread-safe initialization of
// the function-local static; all libsecp calls we make (create/parse/serialize/
// combine/tweak_mul/verify) only READ the context, so a single shared instance
// is safe for concurrent use. A NONE context suffices for both signing-side
// (pubkey_create) and verification in libsecp256k1 >= 0.2.0.
static secp256k1_context* ctx() {
    static secp256k1_context* c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    return c;
}

// Big-endian 32-byte serialization of a scalar/coordinate in [0, 2^256).
static void mpz_to_be32(const mpz& v, unsigned char out[32]) {
    std::memset(out, 0, 32);
    if (v <= 0) return;
    unsigned char tmp[64];
    size_t count = 0;
    mpz_export(tmp, &count, 1, 1, 1, 0, v.get_mpz_t()); // MSB-first, big-endian
    if (count > 32) count = 32;                          // guard (never for valid input)
    std::memcpy(out + (32 - count), tmp, count);
}

static mpz be_to_mpz(const unsigned char* p, size_t n) {
    mpz v;
    mpz_import(v.get_mpz_t(), n, 1, 1, 1, 0, p);
    return v;
}

// Finite, in-field, on-curve Point -> libsecp pubkey. Returns false unless the
// point parses as a genuine curve point (rejects infinity / out-of-field /
// off-curve).
static bool point_to_secp(const Point& pt, secp256k1_pubkey* out) {
    if (pt.infinity) return false;
    if (pt.x < 0 || pt.x >= P || pt.y < 0 || pt.y >= P) return false;
    unsigned char buf[65];
    buf[0] = 0x04;
    mpz_to_be32(pt.x, buf + 1);
    mpz_to_be32(pt.y, buf + 33);
    return secp256k1_ec_pubkey_parse(ctx(), out, buf, 65) == 1;
}

static Point secp_to_point(const secp256k1_pubkey* pk) {
    unsigned char buf[65];
    size_t len = 65;
    secp256k1_ec_pubkey_serialize(ctx(), buf, &len, pk, SECP256K1_EC_UNCOMPRESSED);
    Point pt;
    pt.x = be_to_mpz(buf + 1, 32);
    pt.y = be_to_mpz(buf + 33, 32);
    pt.infinity = false;
    return pt;
}

static const Point O = {mpz(0), mpz(0), true};

// ---------------------------------------------------------------------------
// Public API (libsecp256k1-backed)
// ---------------------------------------------------------------------------

Point point_add(const Point& a, const Point& b) {
    if (a.infinity) return b;
    if (b.infinity) return a;
    // a + (-a) = O. libsecp's pubkey_combine also reports "failure" for this
    // case, but detect it explicitly so the identity is unambiguous.
    if (a.x == b.x && (a.y + b.y) % P == 0) return O;

    secp256k1_pubkey pa, pb;
    if (!point_to_secp(a, &pa) || !point_to_secp(b, &pb)) return O; // invalid inputs
    const secp256k1_pubkey* ins[2] = {&pa, &pb};
    secp256k1_pubkey out;
    if (secp256k1_ec_pubkey_combine(ctx(), &out, ins, 2) != 1) return O; // sum is infinity
    return secp_to_point(&out);
}

Point point_double(const Point& a) {
    return point_add(a, a);
}

// k*P. The result depends only on k mod N (the group order), so we reduce
// first: k <= 0 or k == 0 (mod N) yields O, matching the old double-and-add
// (which produced O for k == 0 and for k == N since N*P == O).
Point scalar_mult(const mpz& k, const Point& p) {
    if (p.infinity) return O;
    mpz kk = k % N;
    if (kk < 0) kk += N;
    if (kk == 0) return O;

    secp256k1_pubkey pk;
    if (!point_to_secp(p, &pk)) return O; // invalid input point
    unsigned char tweak[32];
    mpz_to_be32(kk, tweak);
    // For kk in [1, N-1] and a real curve point of order N, kk*P is never the
    // point at infinity, so a failure here means an invalid input; return O.
    if (secp256k1_ec_pubkey_tweak_mul(ctx(), &pk, tweak) != 1) return O;
    return secp_to_point(&pk);
}

bool is_on_curve(const Point& pt) {
    if (pt.infinity) return false;
    secp256k1_pubkey pk;
    return point_to_secp(pt, &pk); // parse succeeds iff in-field AND on-curve
}

std::optional<Point> pubkey_to_point(const mpz& pubkey_mpz) {
    if (pubkey_mpz <= 0) return std::nullopt;
    std::string hex = pubkey_mpz.get_str(16);

    // GMP drops insignificant leading zero nibbles, so left-pad to the canonical
    // SEC1 width for whichever form this is. Uncompressed (0x04) => 130 hex /
    // 65 bytes; compressed (0x02/0x03) => 66 hex / 33 bytes. The two widths
    // never collide (marker's low nibble is nonzero at a fixed high position).
    if (hex.size() > 130) return std::nullopt;
    const bool compressed = hex.size() <= 66;
    const size_t width = compressed ? 66 : 130;
    if (hex.size() < width) hex = std::string(width - hex.size(), '0') + hex;

    const size_t nbytes = width / 2;
    unsigned char buf[65];
    for (size_t i = 0; i < nbytes; ++i) {
        unsigned v;
        if (std::sscanf(hex.c_str() + 2 * i, "%2x", &v) != 1) return std::nullopt;
        buf[i] = static_cast<unsigned char>(v);
    }

    // libsecp validates the marker, field membership, curve membership, and (for
    // compressed keys) recovers Y -- rejecting anything that is not a genuine
    // point. This is the parse gate a candidate target pubkey must pass.
    secp256k1_pubkey pk;
    if (secp256k1_ec_pubkey_parse(ctx(), &pk, buf, nbytes) != 1) return std::nullopt;
    return secp_to_point(&pk);
}

// Pure SEC1 serialization of already-computed coordinates (04 || x(32B) ||
// y(32B)) as an mpz. This is formatting, not curve arithmetic: it deliberately
// does NOT validate the point, so callers can render even a known-bad point.
mpz point_to_pubkey(const Point& p) {
    if (p.infinity) return mpz(0);
    std::string xstr = p.x.get_str(16);
    std::string ystr = p.y.get_str(16);
    xstr = std::string(64 - xstr.size(), '0') + xstr;
    ystr = std::string(64 - ystr.size(), '0') + ystr;
    return mpz("0x04" + xstr + ystr);
}

bool points_equal(const Point& a, const Point& b) {
    if (a.infinity && b.infinity) return true;
    if (a.infinity || b.infinity) return false;
    return a.x == b.x && a.y == b.y;
}

// --- Purpose-built verify/decide primitives (the high-stakes path) ----------

// d*G == pubkey? Accepts a compressed or uncompressed SEC1-integer pubkey.
// Derives d*G with libsecp's pubkey_create and compares serialized points --
// no hand-rolled arithmetic in the decision.
bool scalar_matches_pubkey(const mpz& d, const mpz& pubkey_mpz) {
    if (d <= 0 || d >= N) return false;
    if (pubkey_mpz <= 0) return false;

    unsigned char db[32];
    mpz_to_be32(d, db);
    secp256k1_pubkey computed;
    if (secp256k1_ec_pubkey_create(ctx(), &computed, db) != 1) return false;

    auto tgt = pubkey_to_point(pubkey_mpz); // libsecp parse + validate
    if (!tgt.has_value()) return false;
    secp256k1_pubkey target;
    if (!point_to_secp(*tgt, &target)) return false;

    unsigned char a[65], b[65];
    size_t la = 65, lb = 65;
    secp256k1_ec_pubkey_serialize(ctx(), a, &la, &computed, SECP256K1_EC_UNCOMPRESSED);
    secp256k1_ec_pubkey_serialize(ctx(), b, &lb, &target, SECP256K1_EC_UNCOMPRESSED);
    return la == lb && std::memcmp(a, b, la) == 0;
}

// Genuine ECDSA verification of (r,s) under P = d*G on message scalar z, via
// libsecp's secp256k1_ecdsa_verify. The signature is normalized to low-S first
// so a valid high-S signature still verifies -- the ECDSA verification equation
// is malleability-agnostic, whereas libsecp enforces low-S by policy.
bool ecdsa_verify(const mpz& d, const mpz& r, const mpz& s, const mpz& z) {
    if (r <= 0 || r >= N || s <= 0 || s >= N) return false;
    if (d <= 0 || d >= N) return false;

    unsigned char db[32];
    mpz_to_be32(d, db);
    secp256k1_pubkey P;
    if (secp256k1_ec_pubkey_create(ctx(), &P, db) != 1) return false;

    unsigned char sig64[64];
    mpz_to_be32(r, sig64);
    mpz_to_be32(s, sig64 + 32);
    secp256k1_ecdsa_signature sig;
    if (secp256k1_ecdsa_signature_parse_compact(ctx(), &sig, sig64) != 1) return false;
    secp256k1_ecdsa_signature_normalize(ctx(), &sig, &sig);

    unsigned char msg[32];
    mpz_to_be32(z, msg);
    return secp256k1_ecdsa_verify(ctx(), &sig, msg, &P) == 1;
}

} // namespace secp256k1
