// code_table.hpp - Huffman tree construction, canonical code assignment and decoding tables.
//
// Pipeline:  frequencies --(min-heap + tree)--> code lengths --(canonical)--> codes
//
// Canonical Huffman: once the optimal code LENGTH of each symbol is known, codes are assigned
// in order of (length, symbol). That makes the codes fully determined by the lengths, so the
// file only has to store lengths, and decoding needs no explicit tree.

#ifndef HUFFMAN_CODE_TABLE_HPP
#define HUFFMAN_CODE_TABLE_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "huffman/errors.hpp"

namespace huffman {

// A code can only exceed this length for inputs of many terabytes (Fibonacci-like frequencies),
// so it is a hard, documented limit. It keeps every code inside a 64-bit integer.
inline constexpr int kMaxCodeLength = 62;

using FrequencyTable = std::array<std::uint64_t, 256>;
using LengthTable = std::array<std::uint8_t, 256>;

struct CodeTable {
    LengthTable length{};                   // 0 = symbol unused
    std::array<std::uint64_t, 256> code{};  // valid in the low `length` bits
};

// Builds the Huffman tree with a MinHeap and returns each symbol's code length (0 if unused).
// Ties are broken by creation order, so the result is deterministic.
// A single distinct symbol gets length 1.
LengthTable compute_code_lengths(const FrequencyTable& freq);

// Assigns canonical codes from lengths.
CodeTable assign_canonical_codes(const LengthTable& lengths);

// Decodes canonical codes bit by bit using per-length tables (no tree walk, no pointers).
class CanonicalDecoder {
public:
    // Validates that `lengths` describe a usable prefix code (Kraft equality) and throws
    // HuffmanError otherwise.
    explicit CanonicalDecoder(const LengthTable& lengths);

    std::size_t symbol_count() const noexcept { return symbols_.size(); }

    // `next_bit` is a callable returning the next bit (0/1). Throws on an invalid code.
    template <typename NextBit>
    std::uint8_t decode(NextBit&& next_bit) const {
        std::uint64_t code = 0;
        for (int len = 1; len <= max_length_; ++len) {
            code = (code << 1) | static_cast<std::uint64_t>(next_bit());
            const std::uint64_t n = count_[len];
            if (n != 0 && code >= first_code_[len] && code - first_code_[len] < n) {
                return symbols_[first_index_[len] + (code - first_code_[len])];
            }
        }
        throw HuffmanError("corrupt data: invalid Huffman code");
    }

private:
    int max_length_ = 0;
    std::array<std::uint64_t, kMaxCodeLength + 2> count_{};
    std::array<std::uint64_t, kMaxCodeLength + 2> first_code_{};
    std::array<std::uint64_t, kMaxCodeLength + 2> first_index_{};
    std::vector<std::uint8_t> symbols_;  // sorted by (length, symbol)
};

}  // namespace huffman

#endif  // HUFFMAN_CODE_TABLE_HPP
