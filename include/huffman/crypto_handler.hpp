// crypto_handler.hpp - XOR keystream cipher layer applied on top of the compressed bytes.
//
// How it works
//   keystream = SplitMix64 PRNG seeded with  FNV-1a-64(key) XOR salt
//   cipher    = data XOR keystream            (bitwise XOR, so encrypt == decrypt)
//
// The salt is random per file and stored in the header, so the same key never produces the
// same keystream for two different files (no "two-time pad" between files).
//
// IMPORTANT: this is an educational obfuscation layer, NOT modern cryptography. It provides no
// authentication and is not secure against a determined attacker (SplitMix64 is not a
// cryptographic generator, and known plaintext trivially reveals the keystream). For real
// secrecy, encrypt with AES-GCM / ChaCha20-Poly1305 (e.g. via libsodium or OpenSSL).

#ifndef HUFFMAN_CRYPTO_HANDLER_HPP
#define HUFFMAN_CRYPTO_HANDLER_HPP

#include <cstddef>
#include <cstdint>
#include <string>

namespace huffman {

class CryptoHandler {
public:
    CryptoHandler(const std::string& key, std::uint64_t salt);

    // XORs `n` bytes in place with the next `n` keystream bytes. Stateful: successive calls
    // continue the keystream, so a file can be processed buffer by buffer.
    void apply(std::uint8_t* data, std::size_t n) noexcept;

    // Fresh random salt from the OS entropy source.
    static std::uint64_t random_salt();

private:
    std::uint64_t next_block() noexcept;

    std::uint64_t state_;
    std::uint64_t block_ = 0;
    int pos_ = 8;  // 8 = block exhausted, refill on first use
};

}  // namespace huffman

#endif  // HUFFMAN_CRYPTO_HANDLER_HPP
