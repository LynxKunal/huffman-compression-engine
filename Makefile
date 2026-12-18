CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude

BUILD := build
LIB_SRC := src/code_table.cpp src/crypto_handler.cpp src/encoder.cpp src/decoder.cpp
LIB_OBJ := $(LIB_SRC:src/%.cpp=$(BUILD)/%.o)
HEADERS := $(wildcard include/huffman/*.hpp)

all: $(BUILD)/huff $(BUILD)/tests

$(BUILD)/%.o: src/%.cpp $(HEADERS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/huff: src/main.cpp $(LIB_OBJ) $(HEADERS) | $(BUILD)
	$(CXX) $(CXXFLAGS) src/main.cpp $(LIB_OBJ) -o $@

$(BUILD)/tests: tests/test_huffman.cpp $(LIB_OBJ) $(HEADERS) | $(BUILD)
	$(CXX) $(CXXFLAGS) tests/test_huffman.cpp $(LIB_OBJ) -o $@

$(BUILD):
	mkdir -p $(BUILD)

# Unit tests
test: $(BUILD)/tests
	./$(BUILD)/tests

# Round-trip 15 file types through the CLI (plain + encrypted)
formats: $(BUILD)/huff
	bash tests/test_formats.sh $(BUILD)/huff

# Everything
check: test formats

# Unit tests under AddressSanitizer + UndefinedBehaviorSanitizer
sanitize: | $(BUILD)
	$(CXX) -std=c++17 -g -O1 -Wall -Wextra -Iinclude -fsanitize=address,undefined \
		$(LIB_SRC) tests/test_huffman.cpp -o $(BUILD)/tests_san
	./$(BUILD)/tests_san

clean:
	rm -rf $(BUILD)

.PHONY: all test formats check sanitize clean
