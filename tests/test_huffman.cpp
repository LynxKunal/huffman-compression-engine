// Dependency-free unit tests for the Huffman compression & encryption engine.
#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "huffman/code_table.hpp"
#include "huffman/crc32.hpp"
#include "huffman/crypto_handler.hpp"
#include "huffman/decoder.hpp"
#include "huffman/encoder.hpp"
#include "huffman/errors.hpp"
#include "huffman/min_heap.hpp"

using Bytes = std::vector<std::uint8_t>;

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        ++g_checks;                                                                  \
        if (!(cond)) {                                                               \
            ++g_failures;                                                            \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << "  " #cond "\n"; \
        }                                                                            \
    } while (0)

#define CHECK_THROWS(expr)                                                                   \
    do {                                                                                     \
        ++g_checks;                                                                          \
        bool threw_ = false;                                                                 \
        try {                                                                                \
            (void)(expr);                                                                    \
        } catch (const huffman::HuffmanError&) {                                             \
            threw_ = true;                                                                   \
        }                                                                                    \
        if (!threw_) {                                                                       \
            ++g_failures;                                                                    \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << "  expected throw: " #expr \
                      << "\n";                                                               \
        }                                                                                    \
    } while (0)

// ---------- helpers ---------------------------------------------------------------------

struct Rng {  // deterministic xorshift64*
    std::uint64_t s;
    explicit Rng(std::uint64_t seed) : s(seed ? seed : 1) {}
    std::uint64_t next() {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        return s * 2685821657736338717ULL;
    }
};

static Bytes random_bytes(std::size_t n, std::uint64_t seed) {
    Rng r(seed);
    Bytes b(n);
    for (auto& x : b) x = static_cast<std::uint8_t>(r.next() >> 32);
    return b;
}

static Bytes text_like(std::size_t n, std::uint64_t seed) {
    static const char* words[] = {"the", "of", "and", "to", "in", "a", "is", "that", "for",
                                  "it", "huffman", "tree", "symbol", "code", "bit", "heap"};
    Rng r(seed);
    Bytes out;
    while (out.size() < n) {
        const char* w = words[(r.next() >> 33) % 16];
        for (const char* p = w; *p; ++p) out.push_back(static_cast<std::uint8_t>(*p));
        out.push_back(' ');
    }
    out.resize(n);
    return out;
}

static std::string compress(const Bytes& data, const std::string& key = "") {
    std::istringstream in(std::string(data.begin(), data.end()), std::ios::binary);
    std::ostringstream out(std::ios::binary);
    huffman::Encoder().compress(in, out, key);
    return out.str();
}

static Bytes decompress(const std::string& packed, const std::string& key = "") {
    std::istringstream in(packed, std::ios::binary);
    std::ostringstream out(std::ios::binary);
    huffman::Decoder().decompress(in, out, key);
    const std::string s = out.str();
    return Bytes(s.begin(), s.end());
}

static bool roundtrips(const Bytes& data, const std::string& key = "") {
    return decompress(compress(data, key), key) == data;
}

// ---------- min-heap ----------------------------------------------------------------------

static void test_min_heap() {
    huffman::MinHeap<int> h;
    CHECK(h.empty());
    Rng r(7);
    std::vector<int> values;
    for (int i = 0; i < 1000; ++i) {
        int v = static_cast<int>(r.next() % 500);
        values.push_back(v);
        h.push(v);
    }
    CHECK(h.size() == 1000);
    std::sort(values.begin(), values.end());
    bool ordered = true;
    for (int expected : values) {
        if (h.top() != expected || h.pop() != expected) ordered = false;
    }
    CHECK(ordered);
    CHECK(h.empty());

    // single element and custom comparator (max-heap through std::greater)
    huffman::MinHeap<int, std::greater<int>> mx;
    mx.push(3);
    mx.push(9);
    mx.push(5);
    CHECK(mx.pop() == 9);
    CHECK(mx.pop() == 5);
    CHECK(mx.pop() == 3);
}

// ---------- CRC-32 -------------------------------------------------------------------------

static void test_crc32() {
    const std::string s = "123456789";
    huffman::Crc32 c;
    c.update(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    CHECK(c.value() == 0xCBF43926u);  // standard CRC-32 check value

    huffman::Crc32 split;  // incremental == one shot
    split.update(reinterpret_cast<const std::uint8_t*>(s.data()), 4);
    split.update(reinterpret_cast<const std::uint8_t*>(s.data()) + 4, 5);
    CHECK(split.value() == 0xCBF43926u);
    CHECK(huffman::Crc32().value() == 0u);  // empty input
}

// ---------- crypto handler -----------------------------------------------------------------

static void test_crypto() {
    Bytes original = random_bytes(10000, 3);
    Bytes work = original;
    huffman::CryptoHandler enc("secret", 42);
    enc.apply(work.data(), work.size());
    CHECK(work != original);

    huffman::CryptoHandler dec("secret", 42);
    dec.apply(work.data(), work.size());
    CHECK(work == original);  // XOR is its own inverse

    // Chunked application must equal one-shot application (stateful keystream).
    Bytes one = original, chunked = original;
    huffman::CryptoHandler a("k", 1), b("k", 1);
    a.apply(one.data(), one.size());
    for (std::size_t off = 0; off < chunked.size(); off += 777) {
        b.apply(chunked.data() + off, std::min<std::size_t>(777, chunked.size() - off));
    }
    CHECK(one == chunked);

    // Different key or salt -> different keystream.
    Bytes zeros(64, 0), k1(64, 0), k2(64, 0), k3(64, 0);
    huffman::CryptoHandler("alpha", 5).apply(k1.data(), 64);
    huffman::CryptoHandler("beta", 5).apply(k2.data(), 64);
    huffman::CryptoHandler("alpha", 6).apply(k3.data(), 64);
    CHECK(k1 != zeros && k1 != k2 && k1 != k3);
}

// ---------- code construction ---------------------------------------------------------------

static huffman::FrequencyTable freqs_of(const std::vector<std::pair<int, std::uint64_t>>& v) {
    huffman::FrequencyTable f{};
    for (auto [s, n] : v) f[static_cast<std::size_t>(s)] = n;
    return f;
}

static void test_code_lengths() {
    // Classic textbook example (CLRS): optimal weighted cost is 224 bits.
    auto f = freqs_of({{'a', 45}, {'b', 13}, {'c', 12}, {'d', 16}, {'e', 9}, {'f', 5}});
    auto len = huffman::compute_code_lengths(f);
    std::uint64_t cost = 0;
    for (std::size_t s = 0; s < 256; ++s) cost += f[s] * len[s];
    CHECK(cost == 224);
    CHECK(len['a'] == 1);
    CHECK(len['e'] == 4 && len['f'] == 4);

    // Empty and single-symbol inputs.
    huffman::FrequencyTable none{};
    auto l0 = huffman::compute_code_lengths(none);
    CHECK(std::all_of(l0.begin(), l0.end(), [](auto v) { return v == 0; }));
    auto l1 = huffman::compute_code_lengths(freqs_of({{'x', 1000}}));
    CHECK(l1['x'] == 1);

    // Kraft equality holds for random distributions.
    Rng r(99);
    for (int trial = 0; trial < 50; ++trial) {
        huffman::FrequencyTable ft{};
        const int k = 2 + static_cast<int>(r.next() % 255);
        for (int i = 0; i < k; ++i) ft[r.next() % 256] += 1 + r.next() % 10000;
        auto lens = huffman::compute_code_lengths(ft);
        std::uint64_t kraft = 0;
        int symbols = 0;
        for (auto l : lens) {
            if (l) {
                kraft += std::uint64_t{1} << (62 - l);
                ++symbols;
            }
        }
        if (symbols >= 2) CHECK(kraft == (std::uint64_t{1} << 62));
    }

    // Deterministic.
    CHECK(huffman::compute_code_lengths(f) == huffman::compute_code_lengths(f));
}

static void test_canonical_codes_are_prefix_free() {
    Bytes data = text_like(5000, 11);
    huffman::FrequencyTable f{};
    for (auto b : data) ++f[b];
    auto table = huffman::assign_canonical_codes(huffman::compute_code_lengths(f));
    bool prefix_free = true;
    for (int a = 0; a < 256; ++a) {
        for (int b = 0; b < 256; ++b) {
            if (a == b || !table.length[a] || !table.length[b]) continue;
            if (table.length[a] <= table.length[b]) {
                const auto shifted = table.code[b] >> (table.length[b] - table.length[a]);
                if (shifted == table.code[a]) prefix_free = false;
            }
        }
    }
    CHECK(prefix_free);
}

static void test_invalid_tables_rejected() {
    huffman::LengthTable bad{};
    bad[0] = 1;
    bad[1] = 1;
    bad[2] = 1;  // oversubscribed
    CHECK_THROWS(huffman::CanonicalDecoder{bad});

    huffman::LengthTable incomplete{};
    incomplete[0] = 2;
    incomplete[1] = 2;  // leaves half the code space unused
    CHECK_THROWS(huffman::CanonicalDecoder{incomplete});

    huffman::LengthTable ok{};
    ok[10] = 1;
    ok[20] = 1;
    huffman::CanonicalDecoder good(ok);
    CHECK(good.symbol_count() == 2);
}

// ---------- round trips (edge cases) -----------------------------------------------------

static void test_edge_cases() {
    CHECK(roundtrips({}));                          // empty file
    CHECK(roundtrips({'A'}));                       // one byte
    CHECK(roundtrips(Bytes(1000, 'z')));            // one distinct symbol
    CHECK(roundtrips(Bytes{0, 1, 0, 1, 1, 0}));     // two symbols
    CHECK(roundtrips(Bytes(777, 0)));               // zero bytes
    CHECK(roundtrips(Bytes(65536, 0xFF)));          // exactly one buffer of one symbol

    Bytes all;  // every byte value, several times
    for (int rep = 0; rep < 4; ++rep)
        for (int b = 0; b < 256; ++b) all.push_back(static_cast<std::uint8_t>(b));
    CHECK(roundtrips(all));
    huffman::FrequencyTable f{};
    for (auto b : all) ++f[b];
    auto lens = huffman::compute_code_lengths(f);
    CHECK(std::all_of(lens.begin(), lens.end(), [](auto l) { return l == 8; }));

    // Sizes around the 64 KiB buffer boundary.
    for (std::size_t n : {65535u, 65536u, 65537u, 131071u, 131072u, 131073u}) {
        CHECK(roundtrips(text_like(n, n)));
        CHECK(roundtrips(random_bytes(n, n)));
    }
}

static void test_random_and_text() {
    CHECK(roundtrips(random_bytes(100000, 1)));
    CHECK(roundtrips(text_like(1500000, 2)));  // ~1.5 MB, many buffers
}

static void test_deep_tree() {
    // Fibonacci frequencies force the deepest possible tree for the number of symbols.
    Bytes data;
    std::uint64_t a = 1, b = 1;
    for (int sym = 0; sym < 20; ++sym) {
        for (std::uint64_t i = 0; i < a; ++i) data.push_back(static_cast<std::uint8_t>(sym));
        std::uint64_t next = a + b;
        a = b;
        b = next;
    }
    huffman::FrequencyTable f{};
    for (auto x : data) ++f[x];
    auto lens = huffman::compute_code_lengths(f);
    CHECK(*std::max_element(lens.begin(), lens.end()) >= 15);
    CHECK(roundtrips(data));
    CHECK(roundtrips(data, "deep"));
}

// ---------- compression quality -----------------------------------------------------------

static void test_compression_effect() {
    Bytes skewed(100000, 'a');
    for (std::size_t i = 0; i < skewed.size(); i += 50) skewed[i] = 'b';
    CHECK(compress(skewed).size() < skewed.size() / 6);

    Bytes text = text_like(200000, 5);
    CHECK(compress(text).size() < text.size() * 6 / 10);  // well below 60 %

    // Random data cannot be compressed; overhead stays small (<= table + header).
    Bytes noise = random_bytes(100000, 8);
    CHECK(compress(noise).size() < noise.size() + 700);

    // Deterministic output without a key.
    CHECK(compress(text) == compress(text));
}

// ---------- encryption layer ---------------------------------------------------------------

static void test_encryption() {
    Bytes data = text_like(50000, 21);
    const std::string plain = compress(data);
    const std::string enc1 = compress(data, "correct horse");
    const std::string enc2 = compress(data, "correct horse");

    CHECK(decompress(enc1, "correct horse") == data);
    CHECK(enc1.size() == plain.size() + 8);  // only the 8-byte salt is added
    CHECK(enc1 != plain);
    CHECK(enc1 != enc2);  // fresh salt every time
    CHECK(decompress(enc2, "correct horse") == data);

    // Encrypted payload does not contain the plaintext table: header bytes differ.
    CHECK(enc1.substr(5 + 8, 40) != plain.substr(5, 40));

    CHECK_THROWS(decompress(enc1, "wrong key"));
    CHECK_THROWS(decompress(enc1, ""));  // key required
    CHECK(decompress(plain, "ignored key") == data);  // key on an unencrypted file is ignored
}

// ---------- corruption / malformed input ---------------------------------------------------

static void test_corruption() {
    Bytes data = text_like(30000, 31);
    const std::string packed = compress(data);

    std::string bad_magic = packed;
    bad_magic[0] = 'X';
    CHECK_THROWS(decompress(bad_magic));

    std::string flipped = packed;
    flipped[packed.size() / 2] = static_cast<char>(flipped[packed.size() / 2] ^ 0x10);
    CHECK_THROWS(decompress(flipped));

    CHECK_THROWS(decompress(packed.substr(0, packed.size() - 20)));  // truncated payload
    CHECK_THROWS(decompress(packed.substr(0, 10)));                  // truncated header
    CHECK_THROWS(decompress(std::string()));                         // empty input
    CHECK_THROWS(decompress(std::string("not a huffman file at all")));

    std::string bad_flags = packed;
    bad_flags[4] = 0x7F;
    CHECK_THROWS(decompress(bad_flags));

    // Corruption inside an encrypted file is also detected.
    const std::string enc = compress(data, "k");
    std::string enc_flipped = enc;
    enc_flipped[enc.size() / 2] = static_cast<char>(enc_flipped[enc.size() / 2] ^ 0x01);
    CHECK_THROWS(decompress(enc_flipped, "k"));
}

static void test_info() {
    Bytes data = text_like(1234, 41);
    const std::string packed = compress(data, "pw");
    std::istringstream in(packed, std::ios::binary);
    auto info = huffman::Decoder().read_info(in, "pw");
    CHECK(info.encrypted);
    CHECK(info.original_size == 1234);
    CHECK(info.distinct_symbols > 0);

    huffman::Crc32 crc;
    crc.update(data.data(), data.size());
    CHECK(info.crc32 == crc.value());
}

int main() {
    test_min_heap();
    test_crc32();
    test_crypto();
    test_code_lengths();
    test_canonical_codes_are_prefix_free();
    test_invalid_tables_rejected();
    test_edge_cases();
    test_random_and_text();
    test_deep_tree();
    test_compression_effect();
    test_encryption();
    test_corruption();
    test_info();

    std::cout << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? 0 : 1;
}
