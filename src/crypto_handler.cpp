#include "huffman/crypto_handler.hpp"

#include <random>

namespace huffman {

namespace {

std::uint64_t fnv1a64(const std::string& s) noexcept {
    std::uint64_t h = 0xCBF29CE484222325ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 0x100000001B3ULL;
    }
    return h;
}

}  // namespace

CryptoHandler::CryptoHandler(const std::string& key, std::uint64_t salt)
    : state_(fnv1a64(key) ^ salt) {
    next_block();  // scramble the raw seed once
    pos_ = 8;
}

// SplitMix64
std::uint64_t CryptoHandler::next_block() noexcept {
    state_ += 0x9E3779B97F4A7C15ULL;
    std::uint64_t z = state_;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void CryptoHandler::apply(std::uint8_t* data, std::size_t n) noexcept {
    for (std::size_t i = 0; i < n; ++i) {
        if (pos_ == 8) {
            block_ = next_block();
            pos_ = 0;
        }
        data[i] ^= static_cast<std::uint8_t>(block_ >> (8 * pos_));
        ++pos_;
    }
}

std::uint64_t CryptoHandler::random_salt() {
    std::random_device rd;
    return (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
}

}  // namespace huffman
