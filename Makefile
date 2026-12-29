CXX ?= g++
CXXFLAGS ?= -O3 -DNDEBUG
build/ghassan-edge: src/main.cpp src/config.hpp src/relay.hpp src/reactor.hpp src/net.hpp src/runtime.hpp src/slots.hpp
	mkdir -p build
	$(CXX) -std=c++23 -Wall -Wextra -Wpedantic -pthread $(CXXFLAGS) src/main.cpp -o $@ -lssl -lcrypto
build/ghassan-mux: src/mux.cpp src/config.hpp src/net.hpp src/runtime.hpp src/slots.hpp
	mkdir -p build
	$(CXX) -std=c++23 -Wall -Wextra -Wpedantic -pthread $(CXXFLAGS) src/mux.cpp -o $@ -lssl -lcrypto

test: build/ghassan-edge
	python3 tests/integration.py $<

test-mux: build/ghassan-mux
	python3 tests/mux.py $<
.PHONY: test test-mux

build/traffic: bench/traffic.cpp
	mkdir -p build
	$(CXX) -std=c++23 -Wall -Wextra -Wpedantic -pthread $(CXXFLAGS) $< -o $@

bench: build/ghassan-edge build/traffic
	python3 bench/run.py build/ghassan-edge

check: test
	TEST_WORKERS=4 python3 tests/integration.py build/ghassan-edge
	TEST_SMALL=1 python3 tests/integration.py build/ghassan-edge
	TEST_TICKETS=1 python3 tests/integration.py build/ghassan-edge

.PHONY: bench check
