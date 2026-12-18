// crc32.hpp - incremental CRC-32 (IEEE 802.3, same polynomial as zip/gzip/PNG).
// Used to prove, after decompression, that the output equals the original bytes.

#ifndef HUFFMAN_CRC32_HPP
#define HUFFMAN_CRC32_HPP

#include <array>
#include <cstddef>
#include <cstdint>

namespace huffman {

class Crc32 {
public:
    void update(const std::uint8_t* data, std::size_t n) noexcept {
        const auto& table = lookup();
        for (std::size_t i = 0; i < n; ++i) {
            state_ = table[(state_ ^ data[i]) & 0xFFu] ^ (state_ >> 8);
        }
    }

    std::uint32_t value() const noexcept { return state_ ^ 0xFFFFFFFFu; }

private:
    static const std::array<std::uint32_t, 256>& lookup() {
        static const std::array<std::uint32_t, 256> table = [] {
            std::array<std::uint32_t, 256> t{};
            for (std::uint32_t i = 0; i < 256; ++i) {
                std::uint32_t c = i;
                for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                t[i] = c;
            }
            return t;
        }();
        return table;
    }

    std::uint32_t state_ = 0xFFFFFFFFu;
};

}  // namespace huffman

#endif  // HUFFMAN_CRC32_HPP
