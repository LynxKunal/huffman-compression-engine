#include "huffman/decoder.hpp"

#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "huffman/code_table.hpp"
#include "huffman/crc32.hpp"
#include "huffman/crypto_handler.hpp"
#include "huffman/errors.hpp"
#include "huffman/format.hpp"
#include "huffman/io.hpp"

namespace huffman {

namespace {

struct ParsedHeader {
    FileInfo info;
    std::optional<CanonicalDecoder> table;
};

// Parses the header. On return `source` is positioned at the first payload byte.
ParsedHeader read_header(std::istream& in, const std::string& key,
                         std::unique_ptr<CryptoHandler>& crypto,
                         std::unique_ptr<ByteSource>& source) {
    char magic[4] = {};
    in.read(magic, sizeof magic);
    if (in.gcount() != static_cast<std::streamsize>(sizeof magic) ||
        std::memcmp(magic, kMagic, sizeof magic) != 0) {
        throw HuffmanError("not a Huffman-compressed file (bad magic number)");
    }
    const int flags = in.get();
    if (flags == std::istream::traits_type::eof()) throw HuffmanError("file truncated");
    if ((flags & ~static_cast<int>(kFlagEncrypted)) != 0) {
        throw HuffmanError("unsupported file flags");
    }

    ParsedHeader parsed;
    parsed.info.encrypted = (flags & kFlagEncrypted) != 0;

    if (parsed.info.encrypted) {
        if (key.empty()) throw HuffmanError("file is encrypted: a key is required");
        char salt_bytes[8] = {};
        in.read(salt_bytes, sizeof salt_bytes);
        if (in.gcount() != static_cast<std::streamsize>(sizeof salt_bytes)) {
            throw HuffmanError("file truncated");
        }
        std::uint64_t salt = 0;
        for (int i = 0; i < 8; ++i) {
            salt |= static_cast<std::uint64_t>(static_cast<unsigned char>(salt_bytes[i]))
                    << (8 * i);
        }
        crypto = std::make_unique<CryptoHandler>(key, salt);
    }
    source = std::make_unique<ByteSource>(in, crypto.get());

    try {
        parsed.info.original_size = source->get_u64();
        parsed.info.crc32 = source->get_u32();
        const std::uint16_t count = source->get_u16();
        if (count > 256) throw HuffmanError("invalid header: too many symbols");

        LengthTable lengths{};
        int previous = -1;
        for (std::uint16_t i = 0; i < count; ++i) {
            const std::uint8_t symbol = source->get();
            const std::uint8_t length = source->get();
            if (static_cast<int>(symbol) <= previous) {
                throw HuffmanError("invalid header: symbols out of order");
            }
            if (length == 0 || length > kMaxCodeLength) {
                throw HuffmanError("invalid header: bad code length");
            }
            previous = symbol;
            lengths[symbol] = length;
        }
        if ((parsed.info.original_size == 0) != (count == 0)) {
            throw HuffmanError("invalid header: size and symbol table disagree");
        }
        parsed.info.distinct_symbols = count;
        parsed.table.emplace(lengths);  // validates the prefix code
    } catch (const HuffmanError& e) {
        if (parsed.info.encrypted) {
            throw HuffmanError(std::string("invalid header (wrong key or corrupted file): ") +
                               e.what());
        }
        throw;
    }
    return parsed;
}

}  // namespace

FileInfo Decoder::read_info(std::istream& in, const std::string& key) const {
    std::unique_ptr<CryptoHandler> crypto;
    std::unique_ptr<ByteSource> source;
    return read_header(in, key, crypto, source).info;
}

std::uint64_t Decoder::decompress(std::istream& in, std::ostream& out,
                                  const std::string& key) const {
    std::unique_ptr<CryptoHandler> crypto;
    std::unique_ptr<ByteSource> source;
    ParsedHeader header = read_header(in, key, crypto, source);

    const CanonicalDecoder& table = *header.table;
    BitReader bits(*source);

    std::vector<std::uint8_t> buf(kChunkSize);
    std::size_t used = 0;
    std::uint64_t written = 0;
    Crc32 crc;

    auto flush = [&] {
        crc.update(buf.data(), used);
        out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(used));
        if (!out) throw HuffmanError("write failed");
        written += used;
        used = 0;
    };

    for (std::uint64_t i = 0; i < header.info.original_size; ++i) {
        buf[used++] = table.decode([&] { return bits.next_bit(); });
        if (used == buf.size()) flush();
    }
    if (used > 0) flush();
    out.flush();
    if (!out) throw HuffmanError("write failed");

    if (crc.value() != header.info.crc32) {
        throw HuffmanError(header.info.encrypted
                               ? "checksum mismatch: wrong key or corrupted data"
                               : "checksum mismatch: data is corrupted");
    }
    return written;
}

}  // namespace huffman
