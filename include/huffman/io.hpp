// io.hpp - buffered byte/bit streams used by the encoder and decoder.
//
// All file I/O goes through fixed 64 KiB buffers, so memory use stays constant (O(1) in the
// file size) and the optional encryption is applied once per buffer instead of once per byte
// call. That is the "optimized buffer management" of the engine.

#ifndef HUFFMAN_IO_HPP
#define HUFFMAN_IO_HPP

#include <cstddef>
#include <cstdint>
#include <istream>
#include <ostream>
#include <vector>

#include "huffman/crypto_handler.hpp"
#include "huffman/errors.hpp"
#include "huffman/format.hpp"

namespace huffman {

// Buffered output. When a CryptoHandler is given, each buffer is encrypted just before it is
// written to the stream.
class ByteSink {
public:
    explicit ByteSink(std::ostream& out, CryptoHandler* crypto = nullptr,
                      std::size_t capacity = kChunkSize)
        : out_(out), crypto_(crypto), buf_(capacity) {}

    void put(std::uint8_t b) {
        buf_[used_++] = b;
        if (used_ == buf_.size()) flush();
    }

    void put_u16(std::uint16_t v) { put_le(v, 2); }
    void put_u32(std::uint32_t v) { put_le(v, 4); }
    void put_u64(std::uint64_t v) { put_le(v, 8); }

    void flush() {
        if (used_ == 0) return;
        if (crypto_) crypto_->apply(buf_.data(), used_);
        out_.write(reinterpret_cast<const char*>(buf_.data()),
                   static_cast<std::streamsize>(used_));
        if (!out_) throw HuffmanError("write failed");
        total_ += used_;
        used_ = 0;
    }

    // Bytes handed to the stream so far (flushed bytes only; call flush() first).
    std::uint64_t bytes_written() const noexcept { return total_; }

private:
    void put_le(std::uint64_t v, int bytes) {
        for (int i = 0; i < bytes; ++i) put(static_cast<std::uint8_t>(v >> (8 * i)));
    }

    std::ostream& out_;
    CryptoHandler* crypto_;
    std::vector<std::uint8_t> buf_;
    std::size_t used_ = 0;
    std::uint64_t total_ = 0;
};

// Buffered input. Each refilled buffer is decrypted in one pass when a CryptoHandler is given.
class ByteSource {
public:
    explicit ByteSource(std::istream& in, CryptoHandler* crypto = nullptr,
                        std::size_t capacity = kChunkSize)
        : in_(in), crypto_(crypto), buf_(capacity) {}

    std::uint8_t get() {
        if (pos_ == len_) refill();
        return buf_[pos_++];
    }

    std::uint16_t get_u16() { return static_cast<std::uint16_t>(get_le(2)); }
    std::uint32_t get_u32() { return static_cast<std::uint32_t>(get_le(4)); }
    std::uint64_t get_u64() { return get_le(8); }

private:
    std::uint64_t get_le(int bytes) {
        std::uint64_t v = 0;
        for (int i = 0; i < bytes; ++i) v |= static_cast<std::uint64_t>(get()) << (8 * i);
        return v;
    }

    void refill() {
        in_.read(reinterpret_cast<char*>(buf_.data()), static_cast<std::streamsize>(buf_.size()));
        const std::streamsize got = in_.gcount();
        if (got <= 0) throw HuffmanError("unexpected end of data (file truncated?)");
        len_ = static_cast<std::size_t>(got);
        pos_ = 0;
        if (crypto_) crypto_->apply(buf_.data(), len_);
    }

    std::istream& in_;
    CryptoHandler* crypto_;
    std::vector<std::uint8_t> buf_;
    std::size_t pos_ = 0;
    std::size_t len_ = 0;
};

// Writes variable-length codes MSB-first.
class BitWriter {
public:
    explicit BitWriter(ByteSink& sink) : sink_(sink) {}

    // Appends the low `len` bits of `code` (len <= 62).
    void write(std::uint64_t code, int len) {
        while (len > 0) {
            const int n = len > 32 ? 32 : len;
            const std::uint64_t part = (code >> (len - n)) & ((std::uint64_t{1} << n) - 1);
            acc_ = (acc_ << n) | part;
            nbits_ += n;
            len -= n;
            while (nbits_ >= 8) {
                nbits_ -= 8;
                sink_.put(static_cast<std::uint8_t>(acc_ >> nbits_));
            }
            acc_ &= (std::uint64_t{1} << nbits_) - 1;
        }
    }

    // Pads the final partial byte with zero bits.
    void finish() {
        if (nbits_ > 0) {
            sink_.put(static_cast<std::uint8_t>(acc_ << (8 - nbits_)));
            nbits_ = 0;
            acc_ = 0;
        }
    }

private:
    ByteSink& sink_;
    std::uint64_t acc_ = 0;
    int nbits_ = 0;  // always < 8 between calls
};

class BitReader {
public:
    explicit BitReader(ByteSource& src) : src_(src) {}

    int next_bit() {
        if (nbits_ == 0) {
            cur_ = src_.get();
            nbits_ = 8;
        }
        --nbits_;
        return (cur_ >> nbits_) & 1;
    }

private:
    ByteSource& src_;
    std::uint8_t cur_ = 0;
    int nbits_ = 0;
};

}  // namespace huffman

#endif  // HUFFMAN_IO_HPP
