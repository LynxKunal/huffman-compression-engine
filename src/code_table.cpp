#include "huffman/code_table.hpp"

#include <algorithm>
#include <string>
#include <utility>

#include "huffman/min_heap.hpp"

namespace huffman {

namespace {

struct TreeNode {
    std::uint64_t freq = 0;
    int left = -1;
    int right = -1;
    int symbol = -1;  // >= 0 for leaves
};

struct HeapEntry {
    std::uint64_t freq;
    std::uint32_t order;  // creation order: deterministic tie-break
    int node;
};

struct HeapLess {
    bool operator()(const HeapEntry& a, const HeapEntry& b) const noexcept {
        return a.freq != b.freq ? a.freq < b.freq : a.order < b.order;
    }
};

}  // namespace

LengthTable compute_code_lengths(const FrequencyTable& freq) {
    LengthTable lengths{};

    std::vector<TreeNode> nodes;  // arena: no raw pointers, nothing to leak
    nodes.reserve(511);
    MinHeap<HeapEntry, HeapLess> heap;
    std::uint32_t order = 0;

    for (int s = 0; s < 256; ++s) {
        if (freq[s] == 0) continue;
        nodes.push_back(TreeNode{freq[s], -1, -1, s});
        heap.push(HeapEntry{freq[s], order++, static_cast<int>(nodes.size()) - 1});
    }

    if (heap.empty()) return lengths;
    if (heap.size() == 1) {
        lengths[static_cast<std::size_t>(nodes[0].symbol)] = 1;
        return lengths;
    }

    // Repeatedly merge the two least frequent subtrees.
    while (heap.size() > 1) {
        HeapEntry a = heap.pop();
        HeapEntry b = heap.pop();
        nodes.push_back(TreeNode{a.freq + b.freq, a.node, b.node, -1});
        heap.push(HeapEntry{a.freq + b.freq, order++, static_cast<int>(nodes.size()) - 1});
    }

    // Leaf depth = code length (iterative walk, so no recursion depth concerns).
    std::vector<std::pair<int, int>> stack{{heap.pop().node, 0}};
    while (!stack.empty()) {
        auto [index, depth] = stack.back();
        stack.pop_back();
        const TreeNode& n = nodes[static_cast<std::size_t>(index)];
        if (n.symbol >= 0) {
            if (depth > kMaxCodeLength) {
                throw HuffmanError("input too skewed: Huffman code length exceeds " +
                                   std::to_string(kMaxCodeLength) + " bits");
            }
            lengths[static_cast<std::size_t>(n.symbol)] = static_cast<std::uint8_t>(depth);
        } else {
            stack.emplace_back(n.left, depth + 1);
            stack.emplace_back(n.right, depth + 1);
        }
    }
    return lengths;
}

CodeTable assign_canonical_codes(const LengthTable& lengths) {
    CodeTable table;
    std::vector<int> symbols;
    for (int s = 0; s < 256; ++s) {
        if (lengths[static_cast<std::size_t>(s)] > 0) symbols.push_back(s);
    }
    if (symbols.empty()) return table;

    std::sort(symbols.begin(), symbols.end(), [&](int a, int b) {
        const auto la = lengths[static_cast<std::size_t>(a)];
        const auto lb = lengths[static_cast<std::size_t>(b)];
        return la != lb ? la < lb : a < b;
    });

    std::uint64_t code = 0;
    int prev_len = lengths[static_cast<std::size_t>(symbols.front())];
    for (int s : symbols) {
        const int len = lengths[static_cast<std::size_t>(s)];
        code <<= (len - prev_len);
        prev_len = len;
        table.code[static_cast<std::size_t>(s)] = code;
        table.length[static_cast<std::size_t>(s)] = static_cast<std::uint8_t>(len);
        ++code;
    }
    return table;
}

CanonicalDecoder::CanonicalDecoder(const LengthTable& lengths) {
    for (int s = 0; s < 256; ++s) {
        const int len = lengths[static_cast<std::size_t>(s)];
        if (len == 0) continue;
        if (len > kMaxCodeLength) throw HuffmanError("invalid code table: code too long");
        ++count_[static_cast<std::size_t>(len)];
        max_length_ = std::max(max_length_, len);
    }

    for (int len = 1; len <= max_length_; ++len) {
        for (int s = 0; s < 256; ++s) {
            if (lengths[static_cast<std::size_t>(s)] == len) {
                symbols_.push_back(static_cast<std::uint8_t>(s));
            }
        }
    }

    if (symbols_.empty()) return;  // empty file: nothing to decode

    if (symbols_.size() == 1) {
        if (max_length_ != 1) throw HuffmanError("invalid code table: bad single-symbol code");
    }

    std::uint64_t code = 0;
    std::uint64_t index = 0;
    for (int len = 1; len <= max_length_; ++len) {
        code = (code + count_[static_cast<std::size_t>(len) - 1]) << 1;
        first_code_[static_cast<std::size_t>(len)] = code;
        first_index_[static_cast<std::size_t>(len)] = index;
        index += count_[static_cast<std::size_t>(len)];
        if (code + count_[static_cast<std::size_t>(len)] > (std::uint64_t{1} << len)) {
            throw HuffmanError("invalid code table: oversubscribed");
        }
    }

    // Kraft equality: with 2+ symbols the code must be complete.
    if (symbols_.size() >= 2) {
        const auto m = static_cast<std::size_t>(max_length_);
        if (first_code_[m] + count_[m] != (std::uint64_t{1} << max_length_)) {
            throw HuffmanError("invalid code table: incomplete");
        }
    }
}

}  // namespace huffman
