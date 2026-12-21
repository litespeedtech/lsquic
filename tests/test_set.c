/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lsquic_set.h"

#ifdef FIU_ENABLE
#include <fiu.h>
#include <fiu-control.h>
#endif


static void
test_bounded_set32 (void)
{
    struct lsquic_set32 set;

    lsquic_set32_init_ext(&set, 0);
    assert(0 == lsquic_set32_add(&set, 63));
    assert(-1 == lsquic_set32_add(&set, 64));
    assert(errno == EOVERFLOW && !set.elems);
    lsquic_set32_cleanup(&set);

    lsquic_set32_init_ext(&set, 2);
    assert(0 == lsquic_set32_add(&set, 70));
    assert(0 == lsquic_set32_add(&set, 73));
    assert(set.n_alloc == 2);
    assert(-1 == lsquic_set32_add(&set, 75));
    assert(errno == EOVERFLOW);
    assert(!lsquic_set32_has(&set, 75));
    assert(-1 == lsquic_set32_add(&set, 64));
    assert(!lsquic_set32_has(&set, 64));
    assert(0 == lsquic_set32_add(&set, 63));
    assert(0 == lsquic_set32_add(&set, 70));
    assert(0 == lsquic_set32_add(&set, 72));
    assert(0 == lsquic_set32_add(&set, 71));
    assert(set.n_elems == 1);
    assert(0 == lsquic_set32_add(&set, UINT32_MAX));
    assert(0 == lsquic_set32_add(&set, UINT32_MAX - 1));
    assert(lsquic_set32_has(&set, UINT32_MAX));
    lsquic_set32_cleanup(&set);
}


static void
test_bounded_set64 (void)
{
    struct lsquic_set64 set;

    lsquic_set64_init_ext(&set, 0);
    assert(0 == lsquic_set64_add(&set, 63));
    assert(-1 == lsquic_set64_add(&set, 64));
    assert(errno == EOVERFLOW && !set.elems);
    lsquic_set64_cleanup(&set);

    lsquic_set64_init_ext(&set, 2);
    assert(0 == lsquic_set64_add(&set, 70));
    assert(0 == lsquic_set64_add(&set, 73));
    assert(set.n_alloc == 2);
    assert(-1 == lsquic_set64_add(&set, 75));
    assert(errno == EOVERFLOW);
    assert(!lsquic_set64_has(&set, 75));
    assert(-1 == lsquic_set64_add(&set, 64));
    assert(!lsquic_set64_has(&set, 64));
    assert(0 == lsquic_set64_add(&set, 63));
    assert(0 == lsquic_set64_add(&set, 70));
    assert(0 == lsquic_set64_add(&set, 72));
    assert(0 == lsquic_set64_add(&set, 71));
    assert(set.n_elems == 1);
    assert(0 == lsquic_set64_add(&set, UINT64_MAX));
    assert(0 == lsquic_set64_add(&set, UINT64_MAX - 1));
    assert(lsquic_set64_has(&set, UINT64_MAX));
    assert(!lsquic_set64_has(&set, UINT32_MAX));
    lsquic_set64_cleanup(&set);
}


#ifdef FIU_ENABLE
static void
test_set32_realloc_failure (void)
{
    struct lsquic_set32 set;
    unsigned i;

    lsquic_set32_init(&set);
    for (i = 0; i < 4; ++i)
        assert(0 == lsquic_set32_add(&set, 100 + i * 2));
    assert(0 == fiu_enable("set32/realloc", 1, NULL, FIU_ONETIME));
    assert(-1 == lsquic_set32_add(&set, 108));
    assert(set.n_elems == 4 && set.n_alloc == 4);
    assert(!lsquic_set32_has(&set, 108));
    assert(0 == lsquic_set32_add(&set, 108));
    for (i = 0; i < 5; ++i)
        assert(lsquic_set32_has(&set, 100 + i * 2));
    lsquic_set32_cleanup(&set);
}


static void
test_set64_realloc_failure (void)
{
    struct lsquic_set64 set;
    unsigned i;

    lsquic_set64_init(&set);
    for (i = 0; i < 4; ++i)
        assert(0 == lsquic_set64_add(&set, 100 + i * 2));
    assert(0 == fiu_enable("set64/realloc", 1, NULL, FIU_ONETIME));
    assert(-1 == lsquic_set64_add(&set, 108));
    assert(set.n_elems == 4 && set.n_alloc == 4);
    assert(!lsquic_set64_has(&set, 108));
    assert(0 == lsquic_set64_add(&set, 108));
    for (i = 0; i < 5; ++i)
        assert(lsquic_set64_has(&set, 100 + i * 2));
    lsquic_set64_cleanup(&set);
}
#endif


static void
test_lsquic_set32 (void)
{
    lsquic_set32_t set;
    int i, s;

    lsquic_set32_init(&set);
    assert(set.max_ranges == INT_MAX);

    for (i = 2; i < 100; ++i)
    {
        assert(("Value is not yet in the set", !lsquic_set32_has(&set, i)));
        s = lsquic_set32_add(&set, i);
        assert(0 == s);
    }

    assert(("Value is not yet in the set", !lsquic_set32_has(&set, 0)));
    s = lsquic_set32_add(&set, 0);
    assert(0 == s);
    assert(("Value is not yet in the set", !lsquic_set32_has(&set, 1)));
    s = lsquic_set32_add(&set, 1);
    assert(0 == s);

    for (i = 0; i < 100; ++i)
        assert(("Value is in the set", lsquic_set32_has(&set, i)));

    for (i = 300; i > 200; --i)
    {
        assert(("Value is not yet in the set", !lsquic_set32_has(&set, i)));
        s = lsquic_set32_add(&set, i);
        assert(0 == s);
    }

    for (i = 300; i > 200; --i)
        assert(("Value is in the set", lsquic_set32_has(&set, i)));

    for (i = 100; i <= 200; ++i)
        assert(("Value is not in the set", !lsquic_set32_has(&set, i)));

    for (i = 1000; i < 2000; i += 4)
    {
        assert(("Value is not yet in the set", !lsquic_set32_has(&set, i)));
        lsquic_set32_add(&set, i);
    }

    for (i = 1000; i < 2000; i += 4)
        assert(("Value is in the set", lsquic_set32_has(&set, i)));

    for (i = 1000; i < 2000; i += 4)
    {
        assert(("Value is not yet in the set", !lsquic_set32_has(&set, i + 1)));
        lsquic_set32_add(&set, i + 1);
        assert(("Value is not yet in the set", !lsquic_set32_has(&set, i + 3)));
        lsquic_set32_add(&set, i + 3);
        assert(("Value is not yet in the set", !lsquic_set32_has(&set, i + 2)));
        lsquic_set32_add(&set, i + 2);
    }

    for (i = 0; i < 100; ++i)
        assert(("Value is in the set", lsquic_set32_has(&set, i)));
    for (i = 100; i <= 200; ++i)
        assert(("Value is not in the set", !lsquic_set32_has(&set, i)));
    for (i = 201; i <= 300; ++i)
        assert(("Value is in the set", lsquic_set32_has(&set, i)));
    for (i = 1000; i < 2000; ++i)
        assert(("Value is in the set", lsquic_set32_has(&set, i)));

    lsquic_set32_cleanup(&set);
}


static void
test_lsquic_set64 (void)
{
    lsquic_set64_t set;
    int i;

    lsquic_set64_init(&set);
    assert(set.max_ranges == INT_MAX);

    for (i = 2; i < 100; ++i)
    {
        assert(("Value is not yet in the set", !lsquic_set64_has(&set, i)));
        lsquic_set64_add(&set, i);
    }

    assert(("Value is not yet in the set", !lsquic_set64_has(&set, 0)));
    lsquic_set64_add(&set, 0);
    assert(("Value is not yet in the set", !lsquic_set64_has(&set, 1)));
    lsquic_set64_add(&set, 1);

    for (i = 0; i < 100; ++i)
        assert(("Value is in the set", lsquic_set64_has(&set, i)));

    for (i = 300; i > 200; --i)
    {
        assert(("Value is not yet in the set", !lsquic_set64_has(&set, i)));
        lsquic_set64_add(&set, i);
    }

    for (i = 300; i > 200; --i)
        assert(("Value is in the set", lsquic_set64_has(&set, i)));

    for (i = 100; i <= 200; ++i)
        assert(("Value is not in the set", !lsquic_set64_has(&set, i)));

    for (i = 1000; i < 2000; i += 4)
    {
        assert(("Value is not yet in the set", !lsquic_set64_has(&set, i)));
        lsquic_set64_add(&set, i);
    }

    for (i = 1000; i < 2000; i += 4)
        assert(("Value is in the set", lsquic_set64_has(&set, i)));

    for (i = 1000; i < 2000; i += 4)
    {
        assert(("Value is not yet in the set", !lsquic_set64_has(&set, i + 1)));
        lsquic_set64_add(&set, i + 1);
        assert(("Value is not yet in the set", !lsquic_set64_has(&set, i + 3)));
        lsquic_set64_add(&set, i + 3);
        assert(("Value is not yet in the set", !lsquic_set64_has(&set, i + 2)));
        lsquic_set64_add(&set, i + 2);
    }

    for (i = 0; i < 100; ++i)
        assert(("Value is in the set", lsquic_set64_has(&set, i)));
    for (i = 100; i <= 200; ++i)
        assert(("Value is not in the set", !lsquic_set64_has(&set, i)));
    for (i = 201; i <= 300; ++i)
        assert(("Value is in the set", lsquic_set64_has(&set, i)));
    for (i = 1000; i < 2000; ++i)
        assert(("Value is in the set", lsquic_set64_has(&set, i)));

    lsquic_set64_cleanup(&set);
}


int
main (void)
{
    test_bounded_set32();
    test_bounded_set64();
#ifdef FIU_ENABLE
    assert(0 == fiu_init(0));
    test_set32_realloc_failure();
    test_set64_realloc_failure();
#endif
    test_lsquic_set32();
    test_lsquic_set64();
    return 0;
}
