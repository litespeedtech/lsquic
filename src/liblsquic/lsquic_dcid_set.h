/* Copyright (c) 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#ifndef LSQUIC_DCID_SET_H
#define LSQUIC_DCID_SET_H 1

struct lsquic_conn_public;


struct dcid_elem
{
    /* This is never both in the hash and on the retirement list */
    union {
        struct lsquic_hash_elem     hash_el;
        TAILQ_ENTRY(dcid_elem)      next_to_ret;
    }                           de_u;
#define de_hash_el de_u.hash_el
#define de_next_to_ret de_u.next_to_ret
    struct lsquic_cid           de_cid;
    unsigned                    de_seqno;
    enum {
        DE_SRST     = 1 << 0, /* de_srst is set */
        DE_ASSIGNED = 1 << 1, /* de_cid has been assigned to a path */
    }                           de_flags;
    unsigned char               de_srst[IQUIC_SRESET_TOKEN_SZ];
};


struct dcid_set
{
    const struct lsquic_conn_public *dcs_conn_pub;
    struct dcid_elem           *dcs_live[MAX_IETF_CONN_DCIDS];
    TAILQ_HEAD(, dcid_elem)     dcs_pending;
    unsigned                    dcs_retire_prior_to;
    /* All sequence numbers below the base have been seen.  The set
     * stores offsets from the base.  A seen sequence that is no longer
     * live has been retired.
     */
    unsigned                    dcs_seen_base;
    struct lsquic_set32         dcs_seen;
};

#define DCE_END(set_) ((set_)->dcs_live + (sizeof((set_)->dcs_live) \
                                            / sizeof((set_)->dcs_live[0])))


enum dcid_status
{
    DCID_NEW,
    DCID_DUPLICATE,
    DCID_SEQ_CONFLICT,
    DCID_TOKEN_CHANGED,
    DCID_CID_REUSED,
    DCID_TOKEN_REUSED,
    DCID_LIMIT,
    DCID_NOMEM,
};


void
lsquic_dcid_set_init (struct dcid_set *, const struct lsquic_conn_public *);

void
lsquic_dcid_set_cleanup (struct dcid_set *);

/* Seed the handshake or preferred-address CID from transport parameters. */
struct dcid_elem *
lsquic_dcid_set_add_from_tp (struct dcid_set *, unsigned seqno,
                        const struct lsquic_cid *, const unsigned char *token);

/* Return the matching live record for a duplicate or conflict.  A duplicate
 * can supply the initial CID's first reset token.
 */
enum dcid_status
lsquic_dcid_set_admit (struct dcid_set *, unsigned seqno,
                        const struct lsquic_cid *, const unsigned char *token,
                        struct dcid_elem **result);

struct dcid_elem *
lsquic_dcid_set_find_unused (const struct dcid_set *);

/* Register the token before publishing the assignment to the path. */
int
lsquic_dcid_set_assign (struct dcid_set *, struct dcid_elem *,
                                                        struct lsquic_cid *out);

/* On a watermark advance, call on_retire (if supplied) before retiring
 * each affected live CID.  The callback may inspect the CID during the
 * call and must leave the set intact.  Return the number queued.
 */
unsigned
lsquic_dcid_set_maybe_retire_prior_to (struct dcid_set *,
                        unsigned retire_prior_to,
                        void (*on_retire)(void *, const struct lsquic_cid *),
                        void *ctx);

struct dcid_elem **
lsquic_dcid_set_find (struct dcid_set *, const struct lsquic_cid *,
                                                    unsigned required_flags);

void
lsquic_dcid_set_retire (struct dcid_set *, struct dcid_elem **slot);

/* Return true if this endpoint has retired, or queued retirement of, the
 * sequence number.  A repeated NEW_CONNECTION_ID frame for such a sequence
 * number must neither revive it nor retire it again.
 */
int
lsquic_dcid_set_is_retired (const struct dcid_set *, unsigned seqno);

/* Queue retirement of a received sequence number below Retire Prior To.
 * Return 1 when queued, 0 at or above the watermark, or -1 on failure.
 */
int
lsquic_dcid_set_maybe_queue_retirement (struct dcid_set *, unsigned seqno);

#define lsquic_dcid_set_has_pending(set_) (!TAILQ_EMPTY(&(set_)->dcs_pending))

unsigned
lsquic_dcid_set_n_pending (const struct dcid_set *);

/* The frame writer consumes the head only after committing it to a packet. */
unsigned
lsquic_dcid_set_peek_retirement (const struct dcid_set *);

void
lsquic_dcid_set_consume_retirement (struct dcid_set *);

#endif
