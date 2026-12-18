// encoder.hpp - Huffman compressor (optionally encrypting the output).

#ifndef HUFFMAN_ENCODER_HPP
#define HUFFMAN_ENCODER_HPP

#include <cstddef>
#include <cstdint>
#include <istream>
#include <ostream>
#include <string>

namespace huffman {

struct CompressionStats {
    std::uint64_t original_size = 0;
    std::uint64_t compressed_size = 0;  // everything written, header included
    std::size_t distinct_symbols = 0;
    bool encrypted = false;

    // compressed / original (1.0 for an empty file)
    double ratio() const noexcept {
        return original_size == 0 ? 1.0
                                  : static_cast<double>(compressed_size) /
                                        static_cast<double>(original_size);
    }
    // Percentage of space saved; negative if the output grew.
    double savings_percent() const noexcept { return (1.0 - ratio()) * 100.0; }
};

class Encoder {
public:
    // Two streaming passes over `in` (it must be seekable):
    //   1. count byte frequencies and the CRC-32  -> build the Huffman code
    //   2. emit header + encoded bits through 64 KiB buffers
    // A non-empty `key` turns on the XOR encryption layer. Throws HuffmanError on failure.
    CompressionStats compress(std::istream& in, std::ostream& out,
                              const std::string& key = "") const;
};

}  // namespace huffman

#endif  // HUFFMAN_ENCODER_HPP
