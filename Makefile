CXX ?= g++
CXXFLAGS ?= -O3 -DNDEBUG
build/ghassan-edge: src/main.cpp src/config.hpp src/relay.hpp src/reactor.hpp
	mkdir -p build
	$(CXX) -std=c++23 -Wall -Wextra -Wpedantic -pthread $(CXXFLAGS) src/main.cpp -o $@ -lssl -lcrypto
test: build/ghassan-edge
	python3 tests/integration.py $<
.PHONY: test
