/* Copyright (c) 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <string.h>
#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_hash.h"
#include "lsquic_ietf.h"
#include "lsquic_sizes.h"
#include "lsquic_set.h"
#include "lsquic_dcid_set.h"
#include "lsquic_malo.h"
#include "lsquic_int_types.h"
#include "lsquic_mm.h"
#include "lsquic_engine_public.h"
#include "lsquic_conn.h"
#include "lsquic_conn_flow.h"
#include "lsquic_rtt.h"
#include "lsquic_sfcw.h"
#include "lsquic_varint.h"
#include "lsquic_hq.h"
#include "lsquic_stream.h"
#include "lsquic_conn_public.h"

#ifdef FIU_ENABLE
#include <fiu.h>
#include <fiu-control.h>
#endif


#define DCID_LOG_PREFIX "[DEBUG] [QUIC:1234] dcid: "
#define DCID_INFO_PREFIX "[INFO] [QUIC:1234] dcid: "

static const char *const expected_logs[] = {
    DCID_LOG_PREFIX "Admitted DCID seqno 0 from transport parameters\n",
    DCID_LOG_PREFIX "Assigned DCID seqno 0\n",
    DCID_LOG_PREFIX "Admitted DCID seqno 1\n",
    DCID_LOG_PREFIX "Duplicate CID seqno 1\n",
    DCID_LOG_PREFIX "Assigned DCID seqno 1\n",
    DCID_LOG_PREFIX "Advanced Retire Prior To from 0 to 2\n",
    DCID_LOG_PREFIX "Queued retirement of DCID seqno 0\n",
    DCID_LOG_PREFIX "Queued retirement of DCID seqno 1\n",
    DCID_LOG_PREFIX "retired 2 DCIDs due to Retire Prior To=2\n",
    DCID_INFO_PREFIX "DCID history limit of 32 ranges reached at seqno 128\n",
#if defined(FIU_ENABLE) && LSQUIC_USE_POOLS
    DCID_INFO_PREFIX "Cannot allocate DCID history for seqno 100\n",
    DCID_INFO_PREFIX "Cannot allocate DCID history for seqno 100\n",
#endif
};


static int
check_log (void *ctx, const char *buf, size_t len)
{
    unsigned *const n_logged = ctx;

    if (strstr(buf, " dcid: "))
    {
        assert(*n_logged < sizeof(expected_logs) / sizeof(expected_logs[0]));
        assert(len == strlen(expected_logs[*n_logged]));
        assert(0 == memcmp(buf, expected_logs[*n_logged], len));
        ++*n_logged;
    }
    return len;
}


static void
test_assignment (const struct lsquic_conn_public *conn_pub)
{
    struct lsquic_hash *const hash = conn_pub->enpub->enp_srst_hash;
    struct lsquic_cid initial = { .len = 8 }, spare = { .len = 8 }, path;
    unsigned char token[IQUIC_SRESET_TOKEN_SZ] = { 1 };
    struct dcid_set set;
    struct dcid_elem *first, *second, *match;

    lsquic_dcid_set_init(&set, conn_pub);
    spare.idbuf[0] = 1;
    first = lsquic_dcid_set_add_from_tp(&set, 0, &initial, NULL);
    assert(first && lsquic_dcid_set_find_unused(&set) == first);
    assert(0 == lsquic_dcid_set_assign(&set, first, &path));
    assert(LSQUIC_CIDS_EQ(&initial, &path));
    assert(!lsquic_dcid_set_find_unused(&set));
    assert(lsquic_hash_count(hash) == 0);

    assert(DCID_NEW == lsquic_dcid_set_admit(&set, 1, &spare, token,
                                                                    &second));
    assert(DCID_DUPLICATE == lsquic_dcid_set_admit(&set, 1, &spare, token,
                                                                    &match));
    assert(match == second);
    assert(lsquic_hash_count(hash) == 0);
    assert(DCID_CID_REUSED == lsquic_dcid_set_admit(&set, 2, &spare,
                                                            token, &match));
    assert(DCID_SEQ_CONFLICT == lsquic_dcid_set_admit(&set, 0, &spare,
                                                            token, &match));
    assert(DCID_TOKEN_REUSED == lsquic_dcid_set_admit(&set, 0, &initial,
                                                            token, &match));
    assert(match == second && !(first->de_flags & DE_SRST));
    spare.idbuf[0] = 2;
    assert(DCID_TOKEN_REUSED == lsquic_dcid_set_admit(&set, 2, &spare,
                                                            token, &match));
    spare.idbuf[0] = 1;
    ++token[0];
    assert(DCID_TOKEN_CHANGED == lsquic_dcid_set_admit(&set, 1, &spare,
                                                            token, &match));
    --token[0];

    assert(!lsquic_dcid_set_find(&set, &spare, DE_ASSIGNED));
    assert(lsquic_dcid_set_find_unused(&set) == second);
    assert(0 == lsquic_dcid_set_assign(&set, second, &path));
    assert(LSQUIC_CIDS_EQ(&path, &spare));
    assert(*lsquic_dcid_set_find(&set, &spare, DE_ASSIGNED) == second);
    assert(0 == lsquic_dcid_set_assign(&set, second, &path));
    assert(lsquic_hash_count(hash) == 1);
    assert(lsquic_hash_find(hash, token, sizeof(token)) == &second->de_hash_el);
    assert(2 == lsquic_dcid_set_maybe_retire_prior_to(&set, 2, NULL, NULL));
    assert(!lsquic_hash_find(hash, token, sizeof(token)));
    assert(!lsquic_dcid_set_find(&set, &path, 0));
    assert(lsquic_dcid_set_peek_retirement(&set) == 0);
    lsquic_dcid_set_consume_retirement(&set);
    assert(lsquic_dcid_set_peek_retirement(&set) == 1);
    lsquic_dcid_set_cleanup(&set);
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
}


static void
test_initial_token (const struct lsquic_conn_public *conn_pub)
{
    struct lsquic_hash *const hash = conn_pub->enpub->enp_srst_hash;
    struct lsquic_cid cid = { .len = 8 }, path;
    unsigned char token[IQUIC_SRESET_TOKEN_SZ] = { 1 };
    unsigned char changed[IQUIC_SRESET_TOKEN_SZ] = { 2 };
    struct dcid_elem *initial, *match;
    struct dcid_set set;

    lsquic_dcid_set_init(&set, conn_pub);
    initial = lsquic_dcid_set_add_from_tp(&set, 0, &cid, NULL);
    assert(initial && 0 == lsquic_dcid_set_assign(&set, initial, &path));
    assert(DCID_DUPLICATE == lsquic_dcid_set_admit(&set, 0, &cid, token,
                                                                    &match));
    assert(match == initial && (initial->de_flags & DE_SRST));
    assert(0 == memcmp(initial->de_srst, token, sizeof(token)));
    if (hash)
        assert(lsquic_hash_find(hash, token, sizeof(token))
                                                    == &initial->de_hash_el);
    assert(DCID_DUPLICATE == lsquic_dcid_set_admit(&set, 0, &cid, token,
                                                                    &match));
    assert(DCID_TOKEN_CHANGED == lsquic_dcid_set_admit(&set, 0, &cid,
                                                            changed, &match));
    assert(0 == memcmp(initial->de_srst, token, sizeof(token)));
    if (hash)
        assert(lsquic_hash_count(hash) == 1);
    assert(1 == lsquic_dcid_set_maybe_retire_prior_to(&set, 1, NULL, NULL));
    if (hash)
        assert(lsquic_hash_count(hash) == 0);
    lsquic_dcid_set_cleanup(&set);
}


static void
check_retired_cid (void *ctx, const struct lsquic_cid *cid)
{
    unsigned *const n_retired = ctx;

    assert(cid->len == 8);
    assert(cid->idbuf[0] == *n_retired);
    ++*n_retired;
}


static void
test_retire_prior_to (const struct lsquic_conn_public *conn_pub)
{
    struct lsquic_hash *const hash = conn_pub->enpub->enp_srst_hash;
    struct dcid_set set;
    struct dcid_elem *dce, *duplicate;
    struct lsquic_cid cid = { .len = 8 }, path;
    unsigned char token[IQUIC_SRESET_TOKEN_SZ] = { 0 };
    unsigned i, n_retired = 0;

    lsquic_dcid_set_init(&set, conn_pub);
    for (i = 0; i < MAX_IETF_CONN_DCIDS; ++i)
    {
        cid.idbuf[0] = token[0] = i;
        assert(DCID_NEW == lsquic_dcid_set_admit(&set, i, &cid, token, &dce));
    }
    assert(DCID_DUPLICATE == lsquic_dcid_set_admit(&set, i - 1, &cid,
                                                        token, &duplicate));
    assert(duplicate == dce);
    cid.idbuf[0] = token[0] = i;
    assert(DCID_LIMIT == lsquic_dcid_set_admit(&set, i, &cid, token, &dce));
    assert(!dce);

    assert(0 == lsquic_dcid_set_maybe_retire_prior_to(&set, 0,
                                                check_retired_cid, &n_retired));
    assert(n_retired == 0);
    assert(2 == lsquic_dcid_set_maybe_retire_prior_to(&set, 2,
                                                check_retired_cid, &n_retired));
    assert(0 == lsquic_dcid_set_maybe_retire_prior_to(&set, 2,
                                                check_retired_cid, &n_retired));
    assert(0 == lsquic_dcid_set_maybe_retire_prior_to(&set, 1,
                                                check_retired_cid, &n_retired));
    assert(n_retired == 2);
    assert(lsquic_dcid_set_n_pending(&set) == 2);
    assert(DCID_NEW == lsquic_dcid_set_admit(&set, i, &cid, token, &dce));
    assert(0 == lsquic_dcid_set_assign(&set, dce, &path));
    assert(lsquic_hash_count(hash) == 1);

    assert(0 == lsquic_dcid_set_maybe_queue_retirement(&set, 2));
    assert(lsquic_dcid_set_is_retired(&set, 0));
    assert(lsquic_dcid_set_is_retired(&set, 1));
    assert(!lsquic_dcid_set_is_retired(&set, 2));
    assert(lsquic_dcid_set_n_pending(&set) == 2);
    assert(lsquic_dcid_set_peek_retirement(&set) == 0);
    assert(lsquic_dcid_set_peek_retirement(&set) == 0);
    lsquic_dcid_set_consume_retirement(&set);
    assert(lsquic_dcid_set_peek_retirement(&set) == 1);
    lsquic_dcid_set_consume_retirement(&set);
    assert(!lsquic_dcid_set_has_pending(&set));

    /* Voluntary retirement above the watermark is remembered, too */
    assert(!lsquic_dcid_set_is_retired(&set, 5));
    lsquic_dcid_set_retire(&set, lsquic_dcid_set_find(&set, &cid,
                                                                DE_ASSIGNED));
    assert(lsquic_dcid_set_is_retired(&set, i));
    assert(lsquic_hash_count(hash) == 0);
    assert(!lsquic_dcid_set_is_retired(&set, 5));
    lsquic_dcid_set_cleanup(&set);
    assert(lsquic_dcid_set_n_pending(&set) == 0);
    assert(lsquic_hash_count(hash) == 0);
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
}


static void
test_retired_window (const struct lsquic_conn_public *conn_pub)
{
    struct dcid_set set;
    unsigned seqno;

    lsquic_dcid_set_init(&set, conn_pub);
    assert(0 == lsquic_dcid_set_maybe_retire_prior_to(&set, 300, NULL, NULL));
    assert(!lsquic_dcid_set_is_retired(&set, 0));
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, 1));
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, 0));
    assert(lsquic_dcid_set_is_retired(&set, 0));
    assert(lsquic_dcid_set_is_retired(&set, 1));
    assert(!lsquic_dcid_set_is_retired(&set, 2));

    /* Offsets 63 and 64 straddle the bitmap boundary. */
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, 65));
    assert(!set.dcs_seen.elems);
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, 66));
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, 100));
    assert(!lsquic_dcid_set_is_retired(&set, 36));
    assert(!lsquic_dcid_set_is_retired(&set, 99));
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, 299));
    assert(!lsquic_dcid_set_is_retired(&set, 235));
    assert(lsquic_dcid_set_n_pending(&set) == 6);
    while (lsquic_dcid_set_has_pending(&set))
        lsquic_dcid_set_consume_retirement(&set);

    for (seqno = 2; seqno < 300; ++seqno)
        if (seqno == 65 || seqno == 66 || seqno == 100 || seqno == 299)
            assert(lsquic_dcid_set_is_retired(&set, seqno));
        else
        {
            assert(!lsquic_dcid_set_is_retired(&set, seqno));
            assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, seqno));
            assert(lsquic_dcid_set_peek_retirement(&set) == seqno);
            lsquic_dcid_set_consume_retirement(&set);
            assert(lsquic_dcid_set_is_retired(&set, seqno));
        }
    assert(!lsquic_dcid_set_is_retired(&set, 300));
    lsquic_dcid_set_cleanup(&set);
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
}


static void
test_seen_limits (const struct lsquic_conn_public *conn_pub)
{
    struct dcid_set set;
    struct dcid_elem *dce;
    struct lsquic_cid cid = { .len = 8 };
    unsigned char token[IQUIC_SRESET_TOKEN_SZ] = { 0 };
    unsigned seqno;

    lsquic_dcid_set_init(&set, conn_pub);
    assert(0 == lsquic_dcid_set_maybe_retire_prior_to(&set, UINT32_MAX,
                                                                NULL, NULL));
    for (seqno = 64; seqno < 128; seqno += 2)
    {
        assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, seqno));
        lsquic_dcid_set_consume_retirement(&set);
    }
    assert(-1 == lsquic_dcid_set_maybe_queue_retirement(&set, 128));
    assert(!lsquic_dcid_set_is_retired(&set, 128));
    assert(!lsquic_dcid_set_has_pending(&set));
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, 65));
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, UINT32_MAX - 1));
    assert(!lsquic_dcid_set_is_retired(&set, UINT32_MAX - 2));
    assert(DCID_NEW == lsquic_dcid_set_admit(&set, UINT32_MAX, &cid, token,
                                                                        &dce));
    lsquic_dcid_set_retire(&set, lsquic_dcid_set_find(&set, &cid, 0));
    assert(lsquic_dcid_set_is_retired(&set, UINT32_MAX));
    lsquic_dcid_set_cleanup(&set);

    /* Simulate a contiguous prefix ending just before the last value. */
    lsquic_dcid_set_init(&set, conn_pub);
    set.dcs_seen_base = UINT32_MAX;
    assert(DCID_NEW == lsquic_dcid_set_admit(&set, UINT32_MAX, &cid, token,
                                                                        &dce));
    lsquic_dcid_set_retire(&set, lsquic_dcid_set_find(&set, &cid, 0));
    assert(lsquic_dcid_set_is_retired(&set, UINT32_MAX));
    assert(lsquic_dcid_set_is_retired(&set, 0));
    lsquic_dcid_set_cleanup(&set);
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
}


/* A CID that stays live while many later ones are retired, such as the
 * current path's CID during repeated migrations, must not be treated as
 * retired when the window moves past it.
 */
static void
test_long_lived_dcid (const struct lsquic_conn_public *conn_pub)
{
    struct dcid_set set;
    struct dcid_elem *dce;
    struct lsquic_cid cid = { .len = 8 };
    unsigned char token[IQUIC_SRESET_TOKEN_SZ] = { 0 };
    unsigned seqno;

    lsquic_dcid_set_init(&set, conn_pub);
    assert(lsquic_dcid_set_add_from_tp(&set, 0, &cid, NULL));
    for (seqno = 1; seqno <= 200; ++seqno)
    {
        cid.idbuf[0] = token[0] = seqno;
        cid.idbuf[1] = token[1] = 1;
        assert(DCID_NEW == lsquic_dcid_set_admit(&set, seqno, &cid, token,
                                                                        &dce));
        lsquic_dcid_set_retire(&set, lsquic_dcid_set_find(&set, &cid, 0));
    }
    assert(!lsquic_dcid_set_is_retired(&set, 0));
    assert(lsquic_dcid_set_is_retired(&set, 1));
    assert(!set.dcs_seen.elems);
    assert(lsquic_dcid_set_is_retired(&set, 200));
    assert(!lsquic_dcid_set_is_retired(&set, 201));
    lsquic_dcid_set_cleanup(&set);
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
}


static void
test_shared_hash (const struct lsquic_conn_public *conn_pub)
{
    struct lsquic_hash *const hash = conn_pub->enpub->enp_srst_hash;
    struct lsquic_conn other_conn = { 0 };
    struct lsquic_conn_public other_pub = {
        .mm = conn_pub->mm, .enpub = conn_pub->enpub, .lconn = &other_conn,
    };
    struct dcid_set first, second;
    struct dcid_elem *a, *b;
    struct lsquic_hash_elem *entry;
    struct lsquic_cid cid = { .len = 8 }, path;
    const unsigned char token_a[IQUIC_SRESET_TOKEN_SZ] = { 1 };
    const unsigned char token_b[IQUIC_SRESET_TOKEN_SZ] = { 2 };

    lsquic_dcid_set_init(&first, conn_pub);
    lsquic_dcid_set_init(&second, &other_pub);
    a = lsquic_dcid_set_add_from_tp(&first, 0, &cid, token_a);
    cid.idbuf[0] = 1;
    b = lsquic_dcid_set_add_from_tp(&second, 0, &cid, token_b);
    assert(a && b);
    assert(0 == lsquic_dcid_set_assign(&first, a, &path));
    assert(0 == lsquic_dcid_set_assign(&second, b, &path));
    assert(lsquic_hash_count(hash) == 2);
    entry = lsquic_hash_find(hash, token_a, sizeof(token_a));
    assert(entry == &a->de_hash_el);
    assert(lsquic_hashelem_getdata(entry) == conn_pub->lconn);
    entry = lsquic_hash_find(hash, token_b, sizeof(token_b));
    assert(entry == &b->de_hash_el);
    assert(lsquic_hashelem_getdata(entry) == &other_conn);

    lsquic_dcid_set_cleanup(&first);
    assert(lsquic_hash_count(hash) == 1);
    assert(!lsquic_hash_find(hash, token_a, sizeof(token_a)));
    assert(lsquic_hash_find(hash, token_b, sizeof(token_b)) == entry);
    assert(lsquic_hashelem_getdata(entry) == &other_conn);
    lsquic_dcid_set_cleanup(&second);
    assert(lsquic_hash_count(hash) == 0);
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
}


static void
test_without_reset_hash (const struct lsquic_conn_public *conn_pub)
{
    struct dcid_set set;
    struct lsquic_cid cid = { .len = 8 }, path;
    unsigned char token[IQUIC_SRESET_TOKEN_SZ] = { 1 };
    struct dcid_elem *dce;

    lsquic_dcid_set_init(&set, conn_pub);
    dce = lsquic_dcid_set_add_from_tp(&set, 1, &cid, token);
    assert(dce);
    assert(0 == lsquic_dcid_set_assign(&set, dce, &path));
    assert(LSQUIC_CIDS_EQ(&path, &cid));
    assert(dce->de_flags & DE_ASSIGNED);
    assert(!(dce->de_hash_el.qhe_flags & QHE_HASHED));
    lsquic_dcid_set_cleanup(&set);
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
}


#if defined(FIU_ENABLE) && LSQUIC_USE_POOLS
static void
test_allocation_failure (const struct lsquic_conn_public *conn_pub)
{
    struct dcid_set set;
    struct lsquic_cid cid = { .len = 8 };
    unsigned char token[IQUIC_SRESET_TOKEN_SZ] = { 1 };
    struct dcid_elem *dce;

    lsquic_dcid_set_init(&set, conn_pub);
    assert(0 == fiu_init(0));
    assert(0 == fiu_enable("set32/realloc", 1, NULL, FIU_ONETIME));
    assert(DCID_NOMEM == lsquic_dcid_set_admit(&set, 100, &cid, token, &dce));
    assert(!dce && !lsquic_dcid_set_find(&set, &cid, 0));
    assert(!lsquic_dcid_set_is_retired(&set, 100));
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
    assert(DCID_NEW == lsquic_dcid_set_admit(&set, 100, &cid, token, &dce));
    lsquic_dcid_set_cleanup(&set);

    lsquic_dcid_set_init(&set, conn_pub);
    assert(0 == lsquic_dcid_set_maybe_retire_prior_to(&set, 101, NULL, NULL));
    assert(0 == fiu_enable("set32/realloc", 1, NULL, FIU_ONETIME));
    assert(-1 == lsquic_dcid_set_maybe_queue_retirement(&set, 100));
    assert(!lsquic_dcid_set_is_retired(&set, 100));
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
    assert(1 == lsquic_dcid_set_maybe_queue_retirement(&set, 100));
    lsquic_dcid_set_consume_retirement(&set);
    lsquic_dcid_set_cleanup(&set);

    lsquic_dcid_set_init(&set, conn_pub);
    assert(0 == lsquic_dcid_set_maybe_retire_prior_to(&set, 1, NULL, NULL));
    assert(0 == fiu_enable("malo/get", 1, NULL, FIU_ONETIME));
    assert(-1 == lsquic_dcid_set_maybe_queue_retirement(&set, 0));
    assert(lsquic_dcid_set_n_pending(&set) == 0);
    assert(0 == fiu_enable("malo/get", 1, NULL, FIU_ONETIME));
    assert(DCID_NOMEM == lsquic_dcid_set_admit(&set, 1, &cid, token, &dce));
    assert(!dce && !lsquic_dcid_set_find(&set, &cid, 0));
    assert(DCID_NEW == lsquic_dcid_set_admit(&set, 1, &cid, token, &dce));
    lsquic_dcid_set_cleanup(&set);
    assert(!lsquic_malo_first(conn_pub->mm->malo.dcid_elem));
}
#endif


int
main (void)
{
    static const struct lsquic_logger_if logger_if = { .log_buf = check_log };
    struct lsquic_engine_public enpub = { 0 };
    struct lsquic_conn conn = {
        .cn_logid = { .len = 2, .idbuf = { 0x12, 0x34 } },
    };
    struct lsquic_conn_public conn_pub = {
        .mm = &enpub.enp_mm, .enpub = &enpub, .lconn = &conn,
    };
    unsigned n_logged = 0;

    assert(0 == lsquic_global_init(LSQUIC_GLOBAL_CLIENT));
    enpub.enp_mm.malo.dcid_elem = lsquic_malo_create(sizeof(struct dcid_elem));
    enpub.enp_srst_hash = lsquic_hash_create();
    assert(enpub.enp_mm.malo.dcid_elem && enpub.enp_srst_hash);
    lsquic_logger_init(&logger_if, &n_logged, LLTS_NONE);
    assert(0 == lsquic_logger_lopt("dcid=debug"));
    test_assignment(&conn_pub);
    assert(0 == lsquic_logger_lopt("dcid=info"));
    test_initial_token(&conn_pub);
    test_retire_prior_to(&conn_pub);
    test_retired_window(&conn_pub);
    test_seen_limits(&conn_pub);
    test_long_lived_dcid(&conn_pub);
    test_shared_hash(&conn_pub);
    lsquic_hash_destroy(enpub.enp_srst_hash);
    enpub.enp_srst_hash = NULL;
    test_initial_token(&conn_pub);
    test_without_reset_hash(&conn_pub);
#if defined(FIU_ENABLE) && LSQUIC_USE_POOLS
    test_allocation_failure(&conn_pub);
#endif
    assert(n_logged == sizeof(expected_logs) / sizeof(expected_logs[0]));
    lsquic_malo_destroy(enpub.enp_mm.malo.dcid_elem);
    lsquic_global_cleanup();
    return 0;
}
