// errors.hpp - single exception type used by the whole library.
#ifndef HUFFMAN_ERRORS_HPP
#define HUFFMAN_ERRORS_HPP

#include <stdexcept>

namespace huffman {

// Thrown for I/O failures, malformed/corrupt input, wrong keys and misuse.
class HuffmanError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

}  // namespace huffman

#endif  // HUFFMAN_ERRORS_HPP
