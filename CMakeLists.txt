cmake_minimum_required(VERSION 3.22)
project(GhassanEdgeGateway VERSION 0.3.1 LANGUAGES CXX)
find_package(OpenSSL 3 REQUIRED)
find_package(Threads REQUIRED)
add_executable(ghassan-edge src/main.cpp)
target_compile_features(ghassan-edge PRIVATE cxx_std_23)
target_compile_options(ghassan-edge PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(ghassan-edge PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
enable_testing()
find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_test(NAME integration COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/integration.py $<TARGET_FILE:ghassan-edge>)
add_test(NAME multiworker COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/integration.py $<TARGET_FILE:ghassan-edge>)
set_tests_properties(multiworker PROPERTIES ENVIRONMENT "TEST_WORKERS=4")

option(GHASSAN_IPO "Link-time optimization for the gateway" OFF)
option(GHASSAN_NATIVE "Optimize only for this build machine" OFF)
if(GHASSAN_IPO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT has_ipo OUTPUT ipo_error)
    if(NOT has_ipo)
        message(FATAL_ERROR "${ipo_error}")
    endif()
    set_property(TARGET ghassan-edge PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
endif()
if(GHASSAN_NATIVE)
    target_compile_options(ghassan-edge PRIVATE -march=native)
endif()
add_test(NAME compact COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/integration.py $<TARGET_FILE:ghassan-edge>)
set_tests_properties(compact PROPERTIES ENVIRONMENT "TEST_SMALL=1")
add_test(NAME tickets COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/integration.py $<TARGET_FILE:ghassan-edge>)
set_tests_properties(tickets PROPERTIES ENVIRONMENT "TEST_TICKETS=1")
add_executable(ghassan-mux src/mux.cpp)
target_compile_features(ghassan-mux PRIVATE cxx_std_20)
target_compile_options(ghassan-mux PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(ghassan-mux PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
add_test(NAME mux_integration COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/mux.py $<TARGET_FILE:ghassan-mux>)

option(GHASSAN_BENCH "Build the local load driver" OFF)
if(GHASSAN_BENCH)
    add_executable(traffic bench/traffic.cpp)
    target_compile_features(traffic PRIVATE cxx_std_23)
    target_link_libraries(traffic PRIVATE Threads::Threads)
    add_test(NAME bench_smoke COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/bench/run.py
        $<TARGET_FILE:ghassan-edge> --driver $<TARGET_FILE:traffic> --clients 4 --repeat 1 --requests 800)
endif()

option(GHASSAN_HTTP "Build optional loopback HTTP frontend and fixed-origin client" OFF)
if(GHASSAN_HTTP)
    enable_language(C)
    find_package(Boost 1.81 REQUIRED)
    include(FetchContent)
    # Compile only the published single-file libraries. Do not run dependency
    # test suites or install scripts as part of this application build.
    FetchContent_Declare(simdjson
        GIT_REPOSITORY https://github.com/simdjson/simdjson.git
        GIT_TAG 7382dc2be88e53fbc35cb50369b831855656f0fd
        SOURCE_SUBDIR ghassan_no_subbuild)
    FetchContent_Declare(yyjson
        GIT_REPOSITORY https://github.com/ibireme/yyjson.git
        GIT_TAG 8b4a38dc994a110abaec8a400615567bd996105f
        SOURCE_SUBDIR ghassan_no_subbuild)
    FetchContent_MakeAvailable(simdjson yyjson)
    add_library(site_json STATIC ${simdjson_SOURCE_DIR}/singleheader/simdjson.cpp
                                 ${yyjson_SOURCE_DIR}/src/yyjson.c)
    target_include_directories(site_json SYSTEM PUBLIC ${simdjson_SOURCE_DIR}/singleheader
                                                       ${yyjson_SOURCE_DIR}/src)
    target_compile_features(site_json PUBLIC cxx_std_20)
    add_executable(ghassan-http src/http/server.cpp src/http/settings.cpp)
    target_compile_features(ghassan-http PRIVATE cxx_std_23)
    target_compile_options(ghassan-http PRIVATE -Wall -Wextra -Wpedantic)
    target_link_libraries(ghassan-http PRIVATE Boost::headers site_json Threads::Threads)
    add_test(NAME http_frontend COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/frontend.py
        $<TARGET_FILE:ghassan-http> $<TARGET_FILE:ghassan-edge>)
endif()
