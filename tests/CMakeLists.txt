# Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE.
INCLUDE_DIRECTORIES(../src/liblsquic)

ENABLE_TESTING()

SET(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DLSQUIC_TEST=1")

IF (MSVC)
    SET(LIB_FLAGS "-FORCE:MULTIPLE")
ELSE()
    IF (WIN32)
        SET(LIB_FLAGS "-Wl,--allow-multiple-definition")
    ENDIF()
    SET(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-unused-value")
    IF (CMAKE_C_COMPILER_ID STREQUAL GNU)
        SET(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-override-init")
    ENDIF()
    IF (CMAKE_C_COMPILER_ID STREQUAL Clang)
        SET(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-initializer-overrides")
    ENDIF()
ENDIF()

include_directories(../src/liblsquic/ls-qpack)
INCLUDE_DIRECTORIES(../src/lshpack)

SET(TESTS
    ack
    ackgen_gquic_be
    ackparse_gquic_be
    ackparse_ietf
    alarmset
    alt_svc_ver
    arr
    attq
    bbr
    blocked_gquic_be
    bbr3
    bw_sampler
    cert_chain
    conn_close_gquic_be
    conn_close_ietf
    crypto_gen
    cubic
    dcid
    dcid_model
    dec
    di_nocopy
    elision
    ecn_ietf
    engine_ctor
    engine_attq_use_after_free
    export_key
    frame_chop
    frame_reader
    frame_writer
    goaway_gquic_be
    hkdf
    hpi
    http_prio_header
    http1x_if
    lsquic_hash
    mini_conn_delay
    mini_conn_retry
    packet_out
    packet_resize
    path_ietf
    packno_len
    parse_packet_in
    purga
    push_disabled
    qenc_hdl
    qlog
    quic_be_floats
    reg_pkt_headergen
    rst_stream_gquic_be
    rtt
    send_headers
    send_ctl_accounting
    send_ctl_bw_lifecycle
    senhist
    sess_resume
    set
    sfcw
    shi
    spi
    stop_waiting_gquic_be
    stk
    streamgen
    streamparse
    tokgen
    trapa
    varint
    ver_nego
    wuf_gquic_be
)

IF (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Linux has fmemopen
    SET(TESTS ${TESTS} frame_rw)
ENDIF()

IF (NOT CMAKE_SYSTEM_NAME STREQUAL "Windows")
    SET(TESTS ${TESTS} bounds_helpers)
    # No regexes on Windows
    SET(TESTS ${TESTS} ack_merge)
    # No open_memstream() on Windows
    SET(TESTS ${TESTS} hcsi_reader)
    # Uses POSIX networking headers and clocks
    SET(TESTS ${TESTS} dcid_e2e)
    # h3_framing test is split into subsets for parallel execution
    # The main test is not added to TESTS list, but handled separately below
ENDIF()


FOREACH(TEST_NAME ${TESTS})
    ADD_EXECUTABLE(test_${TEST_NAME} test_${TEST_NAME}.c ${ADDL_SOURCES})
    IF(NOT MSVC)
        TARGET_LINK_LIBRARIES(test_${TEST_NAME} ${LIBS} ${LIB_FLAGS})
    ELSE()
        TARGET_LINK_LIBRARIES(test_${TEST_NAME} ${LIBS} ${GETOPT_LIB} ${LIB_FLAGS})
        # copy any dependencies local to the tests
      #IF (${CMAKE_VERSION} VERSION_LESS "3.21.0")
        ADD_CUSTOM_COMMAND(TARGET test_${TEST_NAME} POST_BUILD
          COMMAND ${CMAKE_COMMAND} -E copy \"$ENV{VCPKG_ROOT}/installed/x64-windows$<$<CONFIG:Debug>:/debug>/bin/getopt.dll\" \"$<TARGET_FILE_DIR:test_${TEST_NAME}>\"
          COMMAND_EXPAND_LISTS
        )
      #ELSE()
      #  ADD_CUSTOM_COMMAND(TARGET test_${TEST_NAME} POST_BUILD
      #    COMMAND if not \"\"=="$<TARGET_RUNTIME_DLLS:test_${TEST_NAME}>" ${CMAKE_COMMAND} -E copy $<TARGET_RUNTIME_DLLS:test_${TEST_NAME}> $<TARGET_FILE_DIR:test_${TEST_NAME}>
      #    COMMAND_EXPAND_LISTS
      #  )
      #ENDIF()
    ENDIF()
    ADD_TEST(${TEST_NAME} test_${TEST_NAME})
ENDFOREACH()

IF(LSQUIC_BIN)
    ADD_EXECUTABLE(test_cbr_client test_cbr_client.c ../bin/prog.c
                                    ../bin/test_common.c ../bin/test_cert.c)
    TARGET_INCLUDE_DIRECTORIES(test_cbr_client PRIVATE ${PROJECT_BINARY_DIR}/bin
                                                    ${EVENT_INCLUDE_DIR})
    GET_TARGET_PROPERTY(CBR_CLIENT_LIBRARIES cbr_client LINK_LIBRARIES)
    TARGET_LINK_LIBRARIES(test_cbr_client ${CBR_CLIENT_LIBRARIES} ${LIB_FLAGS})
    ADD_TEST(cbr_client test_cbr_client)

    ADD_EXECUTABLE(test_perf_client test_perf_client.c ../bin/prog.c
                                    ../bin/test_common.c ../bin/test_cert.c)
    TARGET_INCLUDE_DIRECTORIES(test_perf_client PRIVATE
                                ${PROJECT_BINARY_DIR}/bin ${EVENT_INCLUDE_DIR})
    GET_TARGET_PROPERTY(PERF_CLIENT_LIBRARIES perf_client LINK_LIBRARIES)
    TARGET_LINK_LIBRARIES(test_perf_client ${PERF_CLIENT_LIBRARIES}
                                                                ${LIB_FLAGS})
    ADD_TEST(perf_client test_perf_client)
ENDIF()

ADD_EXECUTABLE(test_stream test_stream.c ${ADDL_SOURCES})
TARGET_LINK_LIBRARIES(test_stream ${LIBS} ${LIB_FLAGS})
IF(MSVC)
    TARGET_LINK_LIBRARIES(test_stream ${GETOPT_LIB})
ENDIF()
ADD_TEST(stream test_stream)
ADD_TEST(stream_hash test_stream -h)
ADD_TEST(stream_A test_stream -A)
ADD_TEST(stream_hash_A test_stream -A -h)

# Split h3_framing test into subsets for parallel execution
IF(NOT CMAKE_SYSTEM_NAME STREQUAL "Windows")
    ADD_EXECUTABLE(test_h3_framing test_h3_framing.c ${ADDL_SOURCES})
    TARGET_LINK_LIBRARIES(test_h3_framing ${LIBS} ${LIB_FLAGS})
    # Split pwritev test by combo index (6 combos, each ~207k iterations)
    ADD_TEST(h3_framing_pwritev_combo0 test_h3_framing -s 0)
    ADD_TEST(h3_framing_pwritev_combo1 test_h3_framing -s 1)
    ADD_TEST(h3_framing_pwritev_combo2 test_h3_framing -s 2)
    ADD_TEST(h3_framing_pwritev_combo3 test_h3_framing -s 3)
    ADD_TEST(h3_framing_pwritev_combo4 test_h3_framing -s 4)
    ADD_TEST(h3_framing_pwritev_combo5 test_h3_framing -s 5)
    # Other h3_framing subtests
    ADD_TEST(h3_framing_hq test_h3_framing -s 10)
    ADD_TEST(h3_framing_header_split test_h3_framing -s 11)
    ADD_TEST(h3_framing_zero_size test_h3_framing -s 12)
ENDIF()

IF(NOT MSVC)
ADD_EXECUTABLE(graph_cubic graph_cubic.c ${ADDL_SOURCES})
TARGET_LINK_LIBRARIES(graph_cubic ${LIBS})
ENDIF()

# Uses open(), O_RDONLY and getopt directly
IF(NOT WIN32)
ADD_EXECUTABLE(mini_parse mini_parse.c ${ADDL_SOURCES})
TARGET_LINK_LIBRARIES(mini_parse ${LIBS})
ENDIF()

ADD_EXECUTABLE(test_min_heap test_min_heap.c ../src/liblsquic/lsquic_min_heap.c)
ADD_TEST(min_heap test_min_heap)

SET(MALO_SRC test_malo.c ../src/liblsquic/lsquic_malo.c)
ADD_EXECUTABLE(test_malo_pooled ${MALO_SRC})
IF(LSQUIC_FIU)
    TARGET_LINK_LIBRARIES(test_malo_pooled fiu)
ENDIF()
IF(MSVC)
    TARGET_LINK_LIBRARIES(test_malo_pooled ${GETOPT_LIB})
ENDIF()
SET_TARGET_PROPERTIES(test_malo_pooled
    PROPERTIES COMPILE_FLAGS "${CMAKE_C_FLAGS} -DLSQUIC_USE_POOLS=1")
ADD_TEST(malo_pooled test_malo_pooled)

ADD_EXECUTABLE(test_malo_nopool ${MALO_SRC})
IF(LSQUIC_FIU)
    TARGET_LINK_LIBRARIES(test_malo_nopool fiu)
ENDIF()
IF(MSVC)
    TARGET_LINK_LIBRARIES(test_malo_nopool ${GETOPT_LIB})
ENDIF()
SET_TARGET_PROPERTIES(test_malo_nopool
    PROPERTIES COMPILE_FLAGS "${CMAKE_C_FLAGS} -DLSQUIC_USE_POOLS=0")
ADD_TEST(malo_nopool test_malo_nopool)

ADD_EXECUTABLE(test_minmax test_minmax.c ../src/liblsquic/lsquic_minmax.c)
IF(MSVC)
    TARGET_LINK_LIBRARIES(test_minmax ${GETOPT_LIB})
ENDIF()
ADD_TEST(minmax test_minmax)

ADD_EXECUTABLE(test_rechist test_rechist.c ../src/liblsquic/lsquic_rechist.c)
ADD_TEST(rechist test_rechist)

ADD_EXECUTABLE(test_trechist test_trechist.c ../src/liblsquic/lsquic_trechist.c)
ADD_TEST(trechist test_trechist)

# The host-side harness regression uses mocks and does not require Docker.
IF (UNIX)
    FIND_PROGRAM(BASH_EXECUTABLE bash)
    FIND_PROGRAM(JQ_EXECUTABLE jq)
    IF (BASH_EXECUTABLE AND JQ_EXECUTABLE AND EXISTS
            "${PROJECT_SOURCE_DIR}/perf-harness/scripts/run-comparison-suite.sh")
        ADD_TEST(bbr3_comparison_suite ${BASH_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test_bbr3_comparison_suite.sh
            ${PROJECT_SOURCE_DIR})
    ENDIF()
ENDIF()
