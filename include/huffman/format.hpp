// format.hpp - on-disk container format (all integers little-endian).
//
//   offset  size  field
//   ------  ----  -----------------------------------------------------------
//   0       4     magic "HFZ1"
//   4       1     flags (bit 0 = payload encrypted)
//   5       8     salt            -- only present when encrypted (plaintext)
//   ....          ---- everything below is XOR-encrypted when the flag is set ----
//           8     original size in bytes
//           4     CRC-32 of the original data
//           2     number of distinct symbols (0..256)
//           2*k   (symbol, code length) pairs, symbols strictly ascending
//           ...   payload: canonical Huffman codes, MSB-first, last byte zero padded
//
// Only code LENGTHS are stored. Both sides rebuild the identical canonical codes from them,
// which keeps the table to at most 512 bytes.

#ifndef HUFFMAN_FORMAT_HPP
#define HUFFMAN_FORMAT_HPP

#include <cstddef>
#include <cstdint>

namespace huffman {

inline constexpr char kMagic[4] = {'H', 'F', 'Z', '1'};
inline constexpr std::uint8_t kFlagEncrypted = 0x01;
inline constexpr std::size_t kChunkSize = 1u << 16;  // 64 KiB I/O buffers

}  // namespace huffman

#endif  // HUFFMAN_FORMAT_HPP
