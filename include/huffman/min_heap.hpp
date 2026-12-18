// min_heap.hpp - hand-written binary min-heap (the priority queue behind Huffman's algorithm).
//
// Stored implicitly in a std::vector: children of index i live at 2i+1 and 2i+2.
//   push : O(log n)   (sift up)
//   pop  : O(log n)   (move last to root, sift down)
//   top  : O(1)
//
// Building a Huffman tree from k distinct symbols does k pushes and 2(k-1) pops plus
// k-1 pushes, i.e. O(k log k). With k <= 256 that is tiny; the O(n log n) of the whole
// encoder is dominated by the O(n) counting/encoding passes over the n input bytes
// plus this small O(k log k) tree construction (k is bounded by 256).

#ifndef HUFFMAN_MIN_HEAP_HPP
#define HUFFMAN_MIN_HEAP_HPP

#include <cstddef>
#include <functional>
#include <utility>
#include <vector>

namespace huffman {

template <typename T, typename Less = std::less<T>>
class MinHeap {
public:
    explicit MinHeap(Less less = Less()) : less_(std::move(less)) {}

    bool empty() const noexcept { return data_.empty(); }
    std::size_t size() const noexcept { return data_.size(); }

    // Precondition: !empty()
    const T& top() const { return data_.front(); }

    void push(T value) {
        data_.push_back(std::move(value));
        sift_up(data_.size() - 1);
    }

    // Removes and returns the smallest element. Precondition: !empty()
    T pop() {
        T smallest = std::move(data_.front());
        if (data_.size() > 1) {
            data_.front() = std::move(data_.back());
            data_.pop_back();
            sift_down(0);
        } else {
            data_.pop_back();
        }
        return smallest;
    }

private:
    void sift_up(std::size_t i) {
        T value = std::move(data_[i]);
        while (i > 0) {
            std::size_t parent = (i - 1) / 2;
            if (!less_(value, data_[parent])) break;
            data_[i] = std::move(data_[parent]);
            i = parent;
        }
        data_[i] = std::move(value);
    }

    void sift_down(std::size_t i) {
        const std::size_t n = data_.size();
        T value = std::move(data_[i]);
        while (true) {
            std::size_t child = 2 * i + 1;
            if (child >= n) break;
            if (child + 1 < n && less_(data_[child + 1], data_[child])) ++child;
            if (!less_(data_[child], value)) break;
            data_[i] = std::move(data_[child]);
            i = child;
        }
        data_[i] = std::move(value);
    }

    std::vector<T> data_;
    Less less_;
};

}  // namespace huffman

#endif  // HUFFMAN_MIN_HEAP_HPP
