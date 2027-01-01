cmake_minimum_required(VERSION 3.10)
PROJECT(SDK)

# 禁止源码内构建：所有 CMake 中间过程文件统一放进 build/ 目录
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR "禁止在源码目录内构建，请使用: cmake -S . -B build && cmake --build build")
endif()

# 默认安装到项目根目录下的 sdk/（可通过 -DCMAKE_INSTALL_PREFIX=... 覆盖）
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX ${CMAKE_CURRENT_SOURCE_DIR}/sdk CACHE PATH "SDK install prefix" FORCE)
endif()


set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(THIRD_PARTY_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_part)

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${THIRD_PARTY_DIR}/boost/include
    ${THIRD_PARTY_DIR}/openssl/include
    ${THIRD_PARTY_DIR}/libsrtp/include
    ${THIRD_PARTY_DIR}/sctp/include
)

link_directories(
    ${THIRD_PARTY_DIR}/boost/lib
    ${THIRD_PARTY_DIR}/openssl/lib
    ${THIRD_PARTY_DIR}/libsrtp/lib
    ${THIRD_PARTY_DIR}/sctp/lib
)

# ---- third_part 依赖库 ----

# Boost 1.74.0
set(BOOST_INCLUDE_DIR ${THIRD_PARTY_DIR}/boost/include)
set(BOOST_LIB_DIR ${THIRD_PARTY_DIR}/boost/lib)

# OpenSSL 3.0.2
set(OPENSSL_INCLUDE_DIR ${THIRD_PARTY_DIR}/openssl/include)
set(OPENSSL_LIBRARIES
    ${THIRD_PARTY_DIR}/openssl/lib/libssl.a
    ${THIRD_PARTY_DIR}/openssl/lib/libcrypto.a
)

# libsrtp 2.4.2（Ubuntu 打包版本为 NSS 后端，静态链接需额外链接 NSS 相关库）
set(SRTP_INCLUDE_DIR ${THIRD_PARTY_DIR}/libsrtp/include)
set(SRTP_LIBRARIES ${THIRD_PARTY_DIR}/libsrtp/lib/libsrtp2.a)
set(SRTP_DEPENDENCIES nss3 nssutil3 smime3 ssl3 plds4 plc4 nspr4)

# lksctp 1.0.19
set(SCTP_INCLUDE_DIR ${THIRD_PARTY_DIR}/sctp/include)
set(SCTP_LIBRARIES ${THIRD_PARTY_DIR}/sctp/lib/libsctp.a)

find_package(Threads REQUIRED)

# 通用接口目标：target_link_libraries(<target> PRIVATE third_party)
add_library(third_party INTERFACE)
target_include_directories(third_party INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${BOOST_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
    ${SRTP_INCLUDE_DIR}
    ${SCTP_INCLUDE_DIR}
)
target_link_libraries(third_party INTERFACE
    ${OPENSSL_LIBRARIES}
    ${SRTP_LIBRARIES}
    ${SCTP_LIBRARIES}
    ${SRTP_DEPENDENCIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
)

# ---- 项目源码 ----
file(GLOB_RECURSE SDK_SOURCES CONFIGURE_DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cc
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cxx
)
file(GLOB_RECURSE SDK_HEADERS CONFIGURE_DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/include/*.h
    ${CMAKE_CURRENT_SOURCE_DIR}/include/*.hh
    ${CMAKE_CURRENT_SOURCE_DIR}/include/*.hpp
    ${CMAKE_CURRENT_SOURCE_DIR}/include/*.hxx
    ${CMAKE_CURRENT_SOURCE_DIR}/include/*.inl
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.hh
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.hpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.hxx
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.inl
)

if(SDK_SOURCES)
    add_library(sdk STATIC ${SDK_SOURCES} ${SDK_HEADERS})
    target_include_directories(sdk PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(sdk PUBLIC third_party)

    # make install: include/ 内容 -> <prefix>/include，静态库 -> <prefix>/lib
    install(TARGETS sdk ARCHIVE DESTINATION lib)
    install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/ DESTINATION include)
else()
    message(STATUS "src/ 下暂无源文件，跳过 sdk 目标")
endif()

include(CTest)
if(BUILD_TESTING AND TARGET sdk)
    add_executable(taskqueue_test tests/taskqueue_test.cpp)
    target_link_libraries(taskqueue_test PRIVATE sdk)
    add_test(NAME taskqueue COMMAND taskqueue_test)

    add_executable(udpsocket_test tests/udpsocket_test.cpp)
    target_link_libraries(udpsocket_test PRIVATE sdk)
    add_test(NAME udpsocket COMMAND udpsocket_test)

    add_executable(candidate_test tests/candidate_test.cpp)
    target_link_libraries(candidate_test PRIVATE sdk)
    add_test(NAME candidate COMMAND candidate_test)

    add_executable(stunpacket_test tests/stunpacket_test.cpp)
    target_link_libraries(stunpacket_test PRIVATE sdk)
    add_test(NAME stunpacket COMMAND stunpacket_test)

    add_executable(stun_test tests/stun_test.cpp)
    target_link_libraries(stun_test PRIVATE sdk)
    add_test(NAME stun COMMAND stun_test)

    add_executable(turn_test tests/turn_test.cpp)
    target_link_libraries(turn_test PRIVATE sdk)
    add_test(NAME turn COMMAND turn_test)

    add_executable(iceagent_test tests/iceagent_test.cpp)
    target_link_libraries(iceagent_test PRIVATE sdk)
    add_test(NAME iceagent COMMAND iceagent_test)

    add_executable(ice_connectivity_test tests/ice_connectivity_test.cpp)
    target_link_libraries(ice_connectivity_test PRIVATE sdk)
    add_test(NAME ice_connectivity COMMAND ice_connectivity_test)

    add_executable(dtls_test tests/dtls_test.cpp)
    target_link_libraries(dtls_test PRIVATE sdk)
    add_test(NAME dtls COMMAND dtls_test)

    add_executable(srtp_test tests/srtp_test.cpp)
    target_link_libraries(srtp_test PRIVATE sdk)
    add_test(NAME srtp COMMAND srtp_test)
    set_tests_properties(taskqueue udpsocket candidate stunpacket stun turn iceagent ice_connectivity dtls srtp PROPERTIES TIMEOUT 10)
endif()
