// decoder.hpp - Huffman decompressor (decrypts first when the file is encrypted).

#ifndef HUFFMAN_DECODER_HPP
#define HUFFMAN_DECODER_HPP

#include <cstddef>
#include <cstdint>
#include <istream>
#include <ostream>
#include <string>

namespace huffman {

struct FileInfo {
    bool encrypted = false;
    std::uint64_t original_size = 0;
    std::uint32_t crc32 = 0;
    std::size_t distinct_symbols = 0;
};

class Decoder {
public:
    // Reads a file produced by Encoder and writes the original bytes to `out`.
    // The CRC-32 stored in the header is verified at the end; a mismatch (corruption or a wrong
    // key) throws HuffmanError. Callers that care should write to a temporary file and only
    // keep it when this function returns normally (the CLI does exactly that).
    // Returns the number of bytes written.
    std::uint64_t decompress(std::istream& in, std::ostream& out,
                             const std::string& key = "") const;

    // Parses just the header (needs the key for encrypted files).
    FileInfo read_info(std::istream& in, const std::string& key = "") const;
};

}  // namespace huffman

#endif  // HUFFMAN_DECODER_HPP
