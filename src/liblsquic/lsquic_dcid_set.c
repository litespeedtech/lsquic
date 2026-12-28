/* Copyright (c) 2026 LiteSpeed Technologies Inc.  See LICENSE. */

#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_hash.h"
#include "lsquic_ietf.h"
#include "lsquic_sizes.h"
#include "lsquic_set.h"
#include "lsquic_dcid_set.h"
#include "lsquic_malo.h"
#include "lsquic_mm.h"
#include "lsquic_engine_public.h"
#include "lsquic_conn_flow.h"
#include "lsquic_rtt.h"
#include "lsquic_sfcw.h"
#include "lsquic_varint.h"
#include "lsquic_hq.h"
#include "lsquic_stream.h"
#include "lsquic_conn_public.h"

#define LSQUIC_LOGGER_MODULE LSQLM_DCID
#define LSQUIC_LOG_CONN_ID lsquic_conn_log_cid(set->dcs_conn_pub->lconn)
#include "lsquic_logger.h"


/* Slide the bitmap only over a contiguous prefix.  Once an offset needs
 * a separate range, keep the base fixed so all offsets stay valid.  Bound
 * the memory a peer can consume by sending disjoint sequences.
 */
static int
mark_seen (struct dcid_set *set, unsigned seqno)
{
    if (seqno < set->dcs_seen_base)
        return 0;

    if (0 != lsquic_set32_add(&set->dcs_seen, seqno - set->dcs_seen_base))
    {
        if (errno == EOVERFLOW)
            LSQ_INFO("DCID history limit of %d ranges reached at seqno %u",
                                            set->dcs_seen.max_ranges, seqno);
        else
            LSQ_INFO("Cannot allocate DCID history for seqno %u", seqno);
        return -1;
    }

    if (!set->dcs_seen.n_elems)
        while ((set->dcs_seen.lowset & 1) && set->dcs_seen_base < UINT32_MAX)
        {
            set->dcs_seen.lowset >>= 1;
            ++set->dcs_seen_base;
        }
    return 0;
}


static int
is_seen (const struct dcid_set *set, unsigned seqno)
{
    return seqno < set->dcs_seen_base
        || lsquic_set32_has(&set->dcs_seen, seqno - set->dcs_seen_base);
}


void
lsquic_dcid_set_init (struct dcid_set *set,
                                    const struct lsquic_conn_public *conn_pub)
{
    enum { MAX_SEEN_RANGES = 32 };

    memset(set, 0, sizeof(*set));
    lsquic_set32_init_ext(&set->dcs_seen, MAX_SEEN_RANGES);
    set->dcs_conn_pub = conn_pub;
    TAILQ_INIT(&set->dcs_pending);
}


/* Success also records the sequence number as seen.  The caller must
 * install the DCE in a live slot or queue it for retirement.  Discarding
 * it would make the sequence appear retired without queuing a frame.
 */
static struct dcid_elem *
alloc_dce (struct dcid_set *set, unsigned seqno,
                const struct lsquic_cid *cid, const unsigned char *token)
{
    struct dcid_elem *dce;

    dce = lsquic_malo_get(set->dcs_conn_pub->mm->malo.dcid_elem);
    if (dce)
    {
        if (0 != mark_seen(set, seqno))
        {
            lsquic_malo_put(dce);
            return NULL;
        }
        memset(dce, 0, sizeof(*dce));
        dce->de_seqno = seqno;
        if (cid)
            dce->de_cid = *cid;
        if (token)
        {
            memcpy(dce->de_srst, token, sizeof(dce->de_srst));
            dce->de_flags = DE_SRST;
        }
    }
    return dce;
}


struct dcid_elem *
lsquic_dcid_set_add_from_tp (struct dcid_set *set, unsigned seqno,
                    const struct lsquic_cid *cid, const unsigned char *token)
{
    struct dcid_elem **el, *dce;

    for (el = set->dcs_live; el < DCE_END(set); ++el)
        if (!*el)
        {
            dce = *el = alloc_dce(set, seqno, cid, token);
            if (dce)
                LSQ_DEBUG("Admitted DCID seqno %u from transport parameters",
                                                                        seqno);
            return dce;
        }
    return NULL;
}


static int
maybe_register_token (struct dcid_set *set, struct dcid_elem *dce)
{
    struct lsquic_hash *const hash = set->dcs_conn_pub->enpub->enp_srst_hash;

    if (hash && !(dce->de_hash_el.qhe_flags & QHE_HASHED)
            && !lsquic_hash_insert(hash, dce->de_srst, sizeof(dce->de_srst),
                                    set->dcs_conn_pub->lconn, &dce->de_hash_el))
        return -1;
    else
        return 0;
}


enum dcid_status
lsquic_dcid_set_admit (struct dcid_set *set, unsigned seqno,
                    const struct lsquic_cid *cid, const unsigned char *token,
                    struct dcid_elem **result)
{
    struct dcid_elem **el, **empty, *dce, *initial;

    empty = NULL;
    initial = NULL;
    for (el = set->dcs_live; el < DCE_END(set); ++el)
    {
        dce = *el;
        if (!dce)
        {
            if (!empty)
                empty = el;
            continue;
        }

        *result = dce;
        if (dce->de_seqno == seqno)
        {
            if (!LSQUIC_CIDS_EQ(&dce->de_cid, cid))
                return DCID_SEQ_CONFLICT;
            else if (!(dce->de_flags & DE_SRST))
                /* Check the remaining IDs for token reuse before storing it. */
                initial = dce;
            else if (0 != memcmp(dce->de_srst, token, sizeof(dce->de_srst)))
                return DCID_TOKEN_CHANGED;
            else
            {
                LSQ_DEBUG("Duplicate CID seqno %u", seqno);
                return DCID_DUPLICATE;
            }
        }
        else if (LSQUIC_CIDS_EQ(&dce->de_cid, cid))
            return DCID_CID_REUSED;
        else if ((dce->de_flags & DE_SRST)
                    && 0 == memcmp(dce->de_srst, token, sizeof(dce->de_srst)))
            return DCID_TOKEN_REUSED;
    }

    /* The initial CID can get its first token in NEW_CONNECTION_ID.
     * See [RFC 9000], Section 10.3.
     */
    if (initial)
    {
        *result = initial;
        memcpy(initial->de_srst, token, sizeof(initial->de_srst));
        if ((initial->de_flags & DE_ASSIGNED)
                                    && 0 != maybe_register_token(set, initial))
            return DCID_NOMEM;
        initial->de_flags |= DE_SRST;
        return DCID_DUPLICATE;
    }

    *result = NULL;
    if (!empty)
        return DCID_LIMIT;

    *result = *empty = alloc_dce(set, seqno, cid, token);
    if (*result)
    {
        LSQ_DEBUG("Admitted DCID seqno %u", seqno);
        return DCID_NEW;
    }
    else
        return DCID_NOMEM;
}


struct dcid_elem *
lsquic_dcid_set_find_unused (const struct dcid_set *set)
{
    struct dcid_elem *const *el;

    for (el = set->dcs_live; el < DCE_END(set); ++el)
        if (*el && !((*el)->de_flags & DE_ASSIGNED))
            return *el;
    return NULL;
}


int
lsquic_dcid_set_assign (struct dcid_set *set, struct dcid_elem *dce,
                                                        struct lsquic_cid *out)
{
    if ((dce->de_flags & DE_SRST) && 0 != maybe_register_token(set, dce))
        return -1;

    if (!(dce->de_flags & DE_ASSIGNED))
        LSQ_DEBUG("Assigned DCID seqno %u", dce->de_seqno);
    dce->de_flags |= DE_ASSIGNED;
    *out = dce->de_cid;
    return 0;
}


unsigned
lsquic_dcid_set_maybe_retire_prior_to (struct dcid_set *set,
                        unsigned retire_prior_to,
                        void (*on_retire)(void *, const struct lsquic_cid *),
                        void *ctx)
{
    struct dcid_elem **el;
    unsigned count;

    if (retire_prior_to <= set->dcs_retire_prior_to)
        return 0;

    LSQ_DEBUG("Advanced Retire Prior To from %u to %u",
                                    set->dcs_retire_prior_to, retire_prior_to);
    set->dcs_retire_prior_to = retire_prior_to;
    count = 0;
    for (el = set->dcs_live; el < DCE_END(set); ++el)
        if (*el && (*el)->de_seqno < retire_prior_to)
        {
            if (on_retire)
                on_retire(ctx, &(*el)->de_cid);
            lsquic_dcid_set_retire(set, el);
            ++count;
        }

    LSQ_DEBUG("retired %u DCID%s due to Retire Prior To=%u",
                                count, count != 1 ? "s" : "", retire_prior_to);
    return count;
}


struct dcid_elem **
lsquic_dcid_set_find (struct dcid_set *set, const struct lsquic_cid *cid,
                                                        unsigned required_flags)
{
    struct dcid_elem **el, *dce;

    for (el = set->dcs_live; el < DCE_END(set); ++el)
    {
        dce = *el;
        if (dce && (dce->de_flags & required_flags) == required_flags
                                        && LSQUIC_CIDS_EQ(&dce->de_cid, cid))
            return el;
    }
    return NULL;
}


int
lsquic_dcid_set_is_retired (const struct dcid_set *set, unsigned seqno)
{
    struct dcid_elem *const *el;

    if (!is_seen(set, seqno))
        return 0;

    for (el = set->dcs_live; el < DCE_END(set); ++el)
        if (*el && (*el)->de_seqno == seqno)
            return 0;
    return 1;
}


static void
queue_retirement (struct dcid_set *set, struct dcid_elem *dce)
{
    TAILQ_INSERT_TAIL(&set->dcs_pending, dce, de_next_to_ret);
    LSQ_DEBUG("Queued retirement of DCID seqno %u", dce->de_seqno);
}


void
lsquic_dcid_set_retire (struct dcid_set *set, struct dcid_elem **slot)
{
    struct dcid_elem *const dce = *slot;

    if (dce->de_hash_el.qhe_flags & QHE_HASHED)
        lsquic_hash_erase(set->dcs_conn_pub->enpub->enp_srst_hash,
                                                            &dce->de_hash_el);
    *slot = NULL;
    queue_retirement(set, dce);
}


int
lsquic_dcid_set_maybe_queue_retirement (struct dcid_set *set, unsigned seqno)
{
    struct dcid_elem *dce;

    if (seqno >= set->dcs_retire_prior_to)
        return 0;

    assert(!is_seen(set, seqno));
    dce = alloc_dce(set, seqno, NULL, NULL);
    if (dce)
    {
        queue_retirement(set, dce);
        return 1;
    }
    else
        return -1;
}


unsigned
lsquic_dcid_set_n_pending (const struct dcid_set *set)
{
    const struct dcid_elem *dce;
    unsigned count = 0;

    TAILQ_FOREACH(dce, &set->dcs_pending, de_next_to_ret)
        ++count;
    return count;
}


unsigned
lsquic_dcid_set_peek_retirement (const struct dcid_set *set)
{
    assert(!TAILQ_EMPTY(&set->dcs_pending));
    return TAILQ_FIRST(&set->dcs_pending)->de_seqno;
}


void
lsquic_dcid_set_consume_retirement (struct dcid_set *set)
{
    struct dcid_elem *const dce = TAILQ_FIRST(&set->dcs_pending);

    assert(dce);
    TAILQ_REMOVE(&set->dcs_pending, dce, de_next_to_ret);
    lsquic_malo_put(dce);
}


void
lsquic_dcid_set_cleanup (struct dcid_set *set)
{
    struct lsquic_hash *const hash = set->dcs_conn_pub->enpub->enp_srst_hash;
    struct dcid_elem **el, *dce;

    for (el = set->dcs_live; el < DCE_END(set); ++el)
        if ((dce = *el))
        {
            if (dce->de_hash_el.qhe_flags & QHE_HASHED)
                lsquic_hash_erase(hash, &dce->de_hash_el);
            lsquic_malo_put(dce);
            *el = NULL;
        }
    while (!TAILQ_EMPTY(&set->dcs_pending))
        lsquic_dcid_set_consume_retirement(set);
    lsquic_set32_cleanup(&set->dcs_seen);
}
