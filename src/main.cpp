// huff - command line front end for the Huffman compression & encryption engine.
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#include "huffman/decoder.hpp"
#include "huffman/encoder.hpp"
#include "huffman/errors.hpp"

namespace fs = std::filesystem;

namespace {

constexpr const char* kExtension = ".huf";

void print_usage(std::ostream& os) {
    os << "huff - Huffman file compression with optional XOR encryption\n\n"
          "Usage:\n"
          "  huff compress   <input> [-o <output>] [-k <key>] [-f]\n"
          "  huff decompress <input> [-o <output>] [-k <key>] [-f]\n"
          "  huff info       <file>  [-k <key>]\n\n"
          "Options:\n"
          "  -o <output>  output path (default: <input>.huf, or <input> minus .huf)\n"
          "  -k <key>     enable (compress) / supply (decompress) the encryption key\n"
          "  -f           overwrite the output file if it exists\n"
          "  -h, --help   show this help\n\n"
          "The key can also be given through the HUFF_KEY environment variable, which keeps it\n"
          "out of your shell history and the process list.\n"
          "Note: the XOR layer is educational, not strong cryptography (see README).\n";
}

struct Options {
    std::string command;
    std::string input;
    std::string output;
    std::string key;
    bool force = false;
};

bool parse_args(int argc, char** argv, Options& opt) {
    if (argc < 2) return false;
    opt.command = argv[1];
    if (opt.command == "-h" || opt.command == "--help") return false;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-o" || arg == "-k") {
            if (i + 1 >= argc) {
                std::cerr << "error: " << arg << " needs a value\n";
                return false;
            }
            (arg == "-o" ? opt.output : opt.key) = argv[++i];
            if (arg == "-k" && opt.key.empty()) {
                std::cerr << "error: the key must not be empty\n";
                return false;
            }
        } else if (arg == "-f") {
            opt.force = true;
        } else if (arg == "-h" || arg == "--help") {
            return false;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "error: unknown option " << arg << "\n";
            return false;
        } else if (opt.input.empty()) {
            opt.input = arg;
        } else {
            std::cerr << "error: unexpected argument " << arg << "\n";
            return false;
        }
    }
    if (opt.input.empty()) {
        std::cerr << "error: missing input file\n";
        return false;
    }
    if (opt.key.empty()) {
        if (const char* env = std::getenv("HUFF_KEY")) opt.key = env;
    }
    return true;
}

std::string default_output(const Options& opt) {
    if (opt.command == "compress") return opt.input + kExtension;
    const std::string ext = kExtension;
    if (opt.input.size() > ext.size() &&
        opt.input.compare(opt.input.size() - ext.size(), ext.size(), ext) == 0) {
        return opt.input.substr(0, opt.input.size() - ext.size());
    }
    return opt.input + ".out";
}

// Writes into "<output>.tmp" and renames it over `output` only if `work` succeeds, so a failed
// run (wrong key, corrupt input, full disk) never leaves a half-written or bogus output file.
template <typename Work>
void write_atomically(const std::string& output, bool force, Work&& work) {
    if (fs::exists(output) && !force) {
        throw huffman::HuffmanError("output file already exists: " + output + " (use -f)");
    }
    const std::string tmp = output + ".tmp";
    try {
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            if (!out) throw huffman::HuffmanError("cannot create " + tmp);
            work(out);
        }
        std::error_code ec;
        fs::remove(output, ec);  // needed on Windows, harmless elsewhere
        fs::rename(tmp, output);
    } catch (...) {
        std::error_code ec;
        fs::remove(tmp, ec);
        throw;
    }
}

int run_compress(const Options& opt) {
    const std::string output = opt.output.empty() ? default_output(opt) : opt.output;
    std::ifstream in(opt.input, std::ios::binary);
    if (!in) throw huffman::HuffmanError("cannot open input: " + opt.input);
    if (fs::exists(output) && fs::equivalent(opt.input, output)) {
        throw huffman::HuffmanError("input and output are the same file");
    }

    huffman::CompressionStats stats;
    const auto t0 = std::chrono::steady_clock::now();
    write_atomically(output, opt.force, [&](std::ostream& out) {
        stats = huffman::Encoder().compress(in, out, opt.key);
    });
    const double ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    std::cout << std::fixed << std::setprecision(2);
    std::cout << "Compressed " << opt.input << " -> " << output << "\n"
              << "  original:    " << stats.original_size << " bytes\n"
              << "  compressed:  " << stats.compressed_size << " bytes ("
              << stats.ratio() * 100.0 << "% of original, saved " << stats.savings_percent()
              << "%)\n"
              << "  symbols:     " << stats.distinct_symbols << " distinct bytes\n"
              << "  encrypted:   " << (stats.encrypted ? "yes" : "no") << "\n"
              << "  time:        " << ms << " ms\n";
    return 0;
}

int run_decompress(const Options& opt) {
    const std::string output = opt.output.empty() ? default_output(opt) : opt.output;
    std::ifstream in(opt.input, std::ios::binary);
    if (!in) throw huffman::HuffmanError("cannot open input: " + opt.input);
    if (fs::exists(output) && fs::equivalent(opt.input, output)) {
        throw huffman::HuffmanError("input and output are the same file");
    }

    std::uint64_t bytes = 0;
    const auto t0 = std::chrono::steady_clock::now();
    write_atomically(output, opt.force, [&](std::ostream& out) {
        bytes = huffman::Decoder().decompress(in, out, opt.key);
    });
    const double ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    std::cout << std::fixed << std::setprecision(2);
    std::cout << "Decompressed " << opt.input << " -> " << output << "\n"
              << "  restored:    " << bytes << " bytes (checksum verified)\n"
              << "  time:        " << ms << " ms\n";
    return 0;
}

int run_info(const Options& opt) {
    std::ifstream in(opt.input, std::ios::binary);
    if (!in) throw huffman::HuffmanError("cannot open input: " + opt.input);
    const huffman::FileInfo info = huffman::Decoder().read_info(in, opt.key);
    std::cout << "File:           " << opt.input << "\n"
              << "Encrypted:      " << (info.encrypted ? "yes" : "no") << "\n"
              << "Original size:  " << info.original_size << " bytes\n"
              << "Distinct bytes: " << info.distinct_symbols << "\n"
              << "CRC-32:         " << std::hex << std::setw(8) << std::setfill('0')
              << info.crc32 << std::dec << "\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    Options opt;
    if (!parse_args(argc, argv, opt)) {
        print_usage(std::cerr);
        return 2;
    }
    try {
        if (opt.command == "compress") return run_compress(opt);
        if (opt.command == "decompress") return run_decompress(opt);
        if (opt.command == "info") return run_info(opt);
        std::cerr << "error: unknown command '" << opt.command << "'\n";
        print_usage(std::cerr);
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
