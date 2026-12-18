#include "huffman/encoder.hpp"

#include <array>
#include <memory>
#include <vector>

#include "huffman/code_table.hpp"
#include "huffman/crc32.hpp"
#include "huffman/crypto_handler.hpp"
#include "huffman/errors.hpp"
#include "huffman/format.hpp"
#include "huffman/io.hpp"

namespace huffman {

CompressionStats Encoder::compress(std::istream& in, std::ostream& out,
                                   const std::string& key) const {
    const auto start = in.tellg();
    if (start == std::istream::pos_type(-1)) {
        throw HuffmanError("input stream is not seekable");
    }

    // ---- pass 1: frequencies, size, checksum ------------------------------------------
    FrequencyTable freq{};
    Crc32 crc;
    std::uint64_t total = 0;
    std::vector<std::uint8_t> buf(kChunkSize);
    while (true) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = in.gcount();
        if (got <= 0) break;
        for (std::streamsize i = 0; i < got; ++i) ++freq[buf[static_cast<std::size_t>(i)]];
        crc.update(buf.data(), static_cast<std::size_t>(got));
        total += static_cast<std::uint64_t>(got);
    }
    if (in.bad()) throw HuffmanError("read failed");
    in.clear();
    in.seekg(start);
    if (!in) throw HuffmanError("could not rewind input");

    // ---- build the code -----------------------------------------------------------------
    const LengthTable lengths = compute_code_lengths(freq);
    const CodeTable codes = assign_canonical_codes(lengths);
    std::uint16_t distinct = 0;
    for (std::size_t s = 0; s < 256; ++s) {
        if (lengths[s] != 0) ++distinct;
    }

    // ---- header -------------------------------------------------------------------------
    const bool encrypted = !key.empty();
    std::unique_ptr<CryptoHandler> crypto;
    std::uint64_t raw_header = 0;

    out.write(kMagic, sizeof kMagic);
    out.put(static_cast<char>(encrypted ? kFlagEncrypted : 0));
    raw_header += sizeof kMagic + 1;
    if (encrypted) {
        const std::uint64_t salt = CryptoHandler::random_salt();
        std::array<char, 8> salt_bytes{};
        for (std::size_t i = 0; i < 8; ++i) salt_bytes[i] = static_cast<char>(salt >> (8 * i));
        out.write(salt_bytes.data(), 8);
        raw_header += 8;
        crypto = std::make_unique<CryptoHandler>(key, salt);
    }
    if (!out) throw HuffmanError("write failed");

    ByteSink sink(out, crypto.get());
    sink.put_u64(total);
    sink.put_u32(crc.value());
    sink.put_u16(distinct);
    for (std::size_t s = 0; s < 256; ++s) {
        if (lengths[s] == 0) continue;
        sink.put(static_cast<std::uint8_t>(s));
        sink.put(lengths[s]);
    }

    // ---- pass 2: encode -----------------------------------------------------------------
    BitWriter bits(sink);
    std::uint64_t seen = 0;
    while (true) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = in.gcount();
        if (got <= 0) break;
        seen += static_cast<std::uint64_t>(got);
        if (seen > total) throw HuffmanError("input changed while compressing");
        for (std::streamsize i = 0; i < got; ++i) {
            const std::uint8_t b = buf[static_cast<std::size_t>(i)];
            bits.write(codes.code[b], codes.length[b]);
        }
    }
    if (in.bad()) throw HuffmanError("read failed");
    if (seen != total) throw HuffmanError("input changed while compressing");

    bits.finish();
    sink.flush();
    out.flush();
    if (!out) throw HuffmanError("write failed");

    CompressionStats stats;
    stats.original_size = total;
    stats.compressed_size = raw_header + sink.bytes_written();
    stats.distinct_symbols = distinct;
    stats.encrypted = encrypted;
    return stats;
}

}  // namespace huffman
