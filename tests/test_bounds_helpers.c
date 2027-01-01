/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <stdint.h>
#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_parse_common.h"

static int
test_check_stream_space (uint64_t need)
{
    const unsigned char buf[1] = { 0, };

    CHECK_STREAM_SPACE(need, buf, buf + sizeof(buf));
    return 0;
}


static void
test_check_stream_space_macro (void)
{
    assert(0 == test_check_stream_space(1));
    assert(test_check_stream_space(0x80000000ULL) < 0);
}


int
main (void)
{
    test_check_stream_space_macro();
    return 0;
}
