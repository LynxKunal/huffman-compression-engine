# Huffman File Compression & Encryption Engine (C++17)

[![CI](https://github.com/OWNER/huffman-compression-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/huffman-compression-engine/actions/workflows/ci.yml)
![C++17](https://img.shields.io/badge/C%2B%2B-17-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A lossless file compressor built on **Huffman coding** with a **hand-written min-heap**, plus an optional
**XOR-based encryption layer** applied to the compressed output. It ships as a reusable library and a
command line tool (`huff`).

![Pipeline](assets/pipeline.svg)

## Highlights

- **Huffman coding with a custom min-heap**: frequency counting is O(n), tree construction is O(k log k) with k ≤ 256 distinct byte values, encoding is O(n). Overall O(n log n) worst-case bound, in practice linear in the file size.
- **Canonical codes**: only the code *lengths* are stored (at most 512 bytes), and decoding uses compact per-length tables instead of a pointer tree.
- **XOR encryption layer**: the compressed bytes are XORed with a salted keystream derived from your key. Applied once per 64 KiB buffer.
- **Optimized buffer management**: two streaming passes through fixed 64 KiB buffers, so memory use does not grow with file size.
- **Modular OOP design**: `Encoder`, `Decoder` and `CryptoHandler` classes, plus `MinHeap`, `CanonicalDecoder`, `ByteSink/ByteSource` and `BitWriter/BitReader`.
- **Integrity checking**: a CRC-32 of the original data is stored and verified after decoding. A wrong key or corrupted file is detected instead of silently producing garbage.
- **Safe CLI**: output goes to a temporary file that is renamed only on success, so a failed decompress never leaves a bogus file behind.
- **Tested**: 124 unit-test checks (edge cases, buffer boundaries, deep trees, corruption, wrong keys), AddressSanitizer + UBSan, and a script that round-trips **15 file types** through the CLI, plain and encrypted.

## Quick start

```bash
make            # builds build/huff and build/tests
make check      # unit tests + 15-file-type round trip
```

```bash
# compress / decompress
./build/huff compress   examples/sample.txt              # -> examples/sample.txt.huf
./build/huff decompress examples/sample.txt.huf -o restored.txt

# with encryption (the same key is needed to decompress)
./build/huff compress   notes.txt -k "my passphrase"
./build/huff decompress notes.txt.huf -k "my passphrase"

# safer: keep the key out of shell history and the process list
HUFF_KEY="my passphrase" ./build/huff compress notes.txt

# inspect a compressed file
./build/huff info notes.txt.huf -k "my passphrase"
```

Or with CMake:

```bash
cmake -S . -B build-cmake && cmake --build build-cmake
ctest --test-dir build-cmake --output-on-failure
```

Options: `-o <output>`, `-k <key>`, `-f` (overwrite). Exit code `0` on success, `1` on error, `2` on bad usage.

## How it works

**Encoding (two streaming passes)**

1. Read the file in 64 KiB chunks, counting byte frequencies and a CRC-32.
2. Push every used byte into the `MinHeap`; repeatedly pop the two lowest-frequency nodes and merge them. Leaf depths are the code lengths.
3. Assign **canonical** codes from the lengths (sorted by length, then byte value).
4. Write the header, then read the file again and emit each byte's code through the `BitWriter`. If a key was given, every output buffer goes through the `CryptoHandler` first.

**Decoding**: parse (and, if needed, decrypt) the header, validate the code lengths (Kraft equality), decode bit by bit with the canonical tables, and finally compare the CRC-32.

### File format

```
magic "HFZ1" | flags | [salt, 8 bytes, if encrypted]
-- from here on XOR-encrypted when the flag is set --
original size (8) | CRC-32 (4) | symbol count (2) | (symbol, code length) x k | payload bits
```

## Results

Measured with `tests/test_formats.sh` on the files that script generates (CLI round trip, all byte-for-byte identical after decompression):

| File type | Original | Compressed | Space saved |
|-----------|---------:|-----------:|------------:|
| CSV table | 117,366 B | 58,432 B | 50.2% |
| JSON | 152,827 B | 83,877 B | 45.1% |
| XML | 130,578 B | 73,052 B | 44.1% |
| HTML | 115,930 B | 68,516 B | 40.9% |
| English text (`examples/sample.txt`) | 2,892 B | 1,741 B | 39.8% |
| C++ header | 2,513 B | 1,651 B | 34.3% |
| SVG | 4,178 B | 2,881 B | 31.0% |
| 100 KB of zero bytes | 100,000 B | 12,521 B | 87.5% |
| Random bytes (incompressible) | 200,000 B | about 200,500 B | about -0.3% |

Throughput on an 8.7 MB text file (one run on a cloud VM, so treat it as a rough guide): compress about 50 ms, decompress about 113 ms.

What to expect: text-like and structured data typically shrinks by 30 to 50%. Data that is already compressed or random (zip, gzip, JPEG, encrypted files) cannot shrink and grows slightly because of the 19-byte header and the code-length table. Very small files can grow too: even an empty file takes 19 bytes. Huffman coding only exploits byte frequencies, not repeated phrases, so general-purpose tools such as gzip or zstd compress better.

## Tests

```bash
make test        # 124 unit-test checks
make formats     # 15 file types x (plain + encrypted + wrong-key rejection)
make sanitize    # unit tests under AddressSanitizer + UndefinedBehaviorSanitizer
```

The unit tests cover: the min-heap (against `std::sort`), CRC-32 against the standard check value, keystream symmetry and chunking, the textbook Huffman example (optimal cost 224 bits), Kraft equality on random distributions, prefix-freeness, invalid code tables, empty / one-byte / one-symbol / two-symbol / all-256-values inputs, sizes around the 64 KiB buffer boundary, Fibonacci-frequency deep trees, a 1.5 MB multi-buffer file, wrong or missing keys, truncated and bit-flipped files, and a bad magic number.

The 15 file types in `tests/test_formats.sh`: text, Markdown, SVG, C++ source, CSV, JSON, HTML, XML, random binary, all-zero binary, an empty file, a one-byte file, a gzip archive, a tar archive and an executable.

## Security note

The encryption layer is **educational**. It XORs the data with a keystream from a non-cryptographic generator (SplitMix64) seeded from the key and a random per-file salt. It hides the content from casual inspection, but it provides no authentication and is **not secure against a determined attacker** (for example, known plaintext reveals the keystream). Do not use it to protect sensitive data; use AES-GCM or ChaCha20-Poly1305 (libsodium, OpenSSL) for that. The CRC-32 detects accidental corruption and wrong keys, not deliberate tampering.

## Limits

- Code lengths are capped at 62 bits. Reaching that needs pathological (Fibonacci-like) frequencies in terabytes of data; the encoder reports a clear error in that case.
- Input must be a seekable file or stream (the encoder reads it twice).

## Project layout

```
.
├── include/huffman/
│   ├── min_heap.hpp        # custom binary min-heap
│   ├── code_table.hpp      # tree -> code lengths -> canonical codes, CanonicalDecoder
│   ├── crypto_handler.hpp  # XOR keystream layer
│   ├── io.hpp              # ByteSink/ByteSource (buffered) and BitWriter/BitReader
│   ├── encoder.hpp         # Encoder
│   ├── decoder.hpp         # Decoder
│   ├── crc32.hpp, format.hpp, errors.hpp
├── src/                    # implementations + main.cpp (CLI)
├── tests/                  # unit tests + 15-file-type round-trip script
├── examples/sample.txt
├── assets/pipeline.svg
├── Makefile, CMakeLists.txt
└── .github/workflows/ci.yml
```

## License

MIT, see [LICENSE](LICENSE).
