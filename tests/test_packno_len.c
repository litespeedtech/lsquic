/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#ifndef WIN32
#include <sys/time.h>
#endif

#include "lsquic.h"
#include "lsquic_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_int_types.h"
#include "lsquic_parse.h"


lsquic_packno_t
lsquic_test_decode_packno (lsquic_packno_t, unsigned, lsquic_packno_t);


static const struct parse_funcs *const pf = &lsquic_parse_funcs_ietf_v1;


static void
test_restore (enum packno_bits bits)
{
    unsigned len, n;
    enum { OP_PLUS, OP_MINUS, N_OPS } op;
    uint64_t epoch, epoch_delta;
    lsquic_packno_t orig_packno, cur_packno, restored_packno;

#ifdef WIN32
    orig_packno = 0;
#endif
    len = pf->pf_packno_bits2len(bits);
    epoch_delta = 1ULL << (len << 3);
    epoch = epoch_delta * 11 /* Just some number */;

    /* Test current epoch: */
    for (op = 0; op < N_OPS; ++op)
        for (n = 0; n < 5; ++n)
        {
            /* Test at the ends of the epoch */
            if (op == OP_MINUS)
                orig_packno = epoch - epoch_delta / 2 + n;
            else if (op == OP_PLUS)
                orig_packno = epoch + epoch_delta / 2 - n - 1;
            else
                assert(0);
            cur_packno = orig_packno & (epoch_delta - 1);
            restored_packno = lsquic_test_decode_packno(cur_packno, len, epoch);
            assert(orig_packno == restored_packno);
            /* Test in the middle of the epoch */
            if (op == OP_MINUS)
                orig_packno = epoch - n;
            else
                orig_packno = epoch + n;
            cur_packno = orig_packno & (epoch_delta - 1);
            restored_packno = lsquic_test_decode_packno(cur_packno, len, epoch);
            assert(orig_packno == restored_packno);
        }

    /* Test previous epoch (max is to the left) */
    for (n = 0; n < 5; ++n)
    {
        /* Test at the end of the epoch */
        orig_packno = epoch + epoch_delta / 2 - n - 1;
        cur_packno = orig_packno & (epoch_delta - 1);
        restored_packno = lsquic_test_decode_packno(cur_packno, len,
                                                epoch - epoch_delta * 3 / 4);
        assert(orig_packno == restored_packno + epoch_delta);
        /* Test in the middle of the epoch */
        orig_packno = epoch + 2 - n;
        cur_packno = orig_packno & (epoch_delta - 1);
        restored_packno = lsquic_test_decode_packno(cur_packno, len,
                                                epoch - epoch_delta * 3 / 4);
        assert(orig_packno == restored_packno + epoch_delta);
    }

    /* Test previous epoch (max is to the right) */
    for (n = 0; n < 5; ++n)
    {
        /* Test at the end of the epoch */
        orig_packno = epoch - epoch_delta / 2 + n;
        cur_packno = orig_packno & (epoch_delta - 1);
        restored_packno = lsquic_test_decode_packno(cur_packno, len,
                                                epoch + epoch_delta * 3 / 4);
        assert(orig_packno == restored_packno - epoch_delta);
        /* Test in the middle of the epoch */
        orig_packno = epoch + 2 - n;
        cur_packno = orig_packno & (epoch_delta - 1);
        restored_packno = lsquic_test_decode_packno(cur_packno, len,
                                                epoch + epoch_delta * 3 / 4);
        assert(orig_packno == restored_packno - epoch_delta);
    }

}


int
main (void)
{
    enum packno_bits bits;
    uint64_t limit;

    assert(pf->pf_calc_packno_bits(0, 0, 0) == PACKNO_BITS_0);
    assert(lsquic_test_decode_packno(0, 1, 0) == 0);
    for (bits = PACKNO_BITS_0; bits <= PACKNO_BITS_3; ++bits)
    {
        assert(pf->pf_packno_bits2len(bits) == 1u + bits);
        test_restore(bits);
        if (bits < PACKNO_BITS_3)
        {
            limit = 1ULL << (8 * (bits + 1) - 2);
            assert(pf->pf_calc_packno_bits(limit, 1, 0) == bits);
            assert(pf->pf_calc_packno_bits(limit, 0, 0) == bits + 1);
            assert(pf->pf_calc_packno_bits(1, 1, limit) == bits + 1);
        }
    }
    return 0;
}
