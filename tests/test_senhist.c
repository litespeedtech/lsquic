/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#ifdef _MSC_VER
#include "vc_compat.h"
#endif
#include "lsquic_int_types.h"
#include "lsquic_senhist.h"
#include "lsquic_types.h"
#include "lsquic_logger.h"


int
main (void)
{
    struct lsquic_senhist hist = { 0, 0
#if !LSQUIC_SENHIST_FATAL
        , 0
#endif        
    };
    lsquic_packno_t packno;

    lsquic_senhist_init(&hist);

    assert(UINT64_MAX == lsquic_senhist_largest(&hist));

    for (packno = 0; packno < 100; ++packno)
        lsquic_senhist_add(&hist, packno);

    assert(99 == lsquic_senhist_largest(&hist));

    lsquic_senhist_cleanup(&hist);

    return 0;
}
