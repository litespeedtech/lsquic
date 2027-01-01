/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
/*
 * End-to-end test of peer-issued destination connection ID (DCID)
 * management.
 *
 * A server engine and a client engine run in one process and exchange
 * datagrams through an in-memory network.  The network can rebind the
 * client's address (NAT rebinding), hold, reorder, and replay datagrams.
 * A test hook lets the client send NEW_CONNECTION_ID frames with nonzero
 * Retire Prior To, which no LSQUIC peer does on its own.
 *
 * The oracles are black-box, so that the test also runs against older
 * library versions:
 *
 *  - The server does not crash (in Debug builds, an internal assertion
 *    aborts the process).
 *  - Streams keep working after each DCID event.
 *  - Once the client has dropped a CID, the server never sends a new
 *    datagram that uses it.
 *  - The server ignores stateless resets that carry the token of a retired
 *    or never-used CID and honors the token of the DCID it is using.
 *
 * If the library exports lsquic_ietf_full_conn_test_check_dcids(), the
 * server's DCID invariants are also checked after every event.
 *
 * The checks do not use assert(), so the test is meaningful in Release
 * builds.  Set DCID_E2E_LOG=<level> to get library logs on stderr.  Pass
 * scenario names as arguments to run a subset.
 */

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "lsquic.h"
#include "lsquic_types.h"
#include "lsquic_int_types.h"
#include "lsquic_attq.h"
#include "lsquic_hash.h"
#include "lsquic_mm.h"
#include "lsquic_conn.h"
#include "lsquic_engine_public.h"
#include "lsquic_sizes.h"
#include "lsquic_tokgen.h"


/* Test hooks in lsquic_full_conn_ietf.c (LSQUIC_TEST_DCID_HOOKS) */
void
lsquic_ietf_full_conn_test_cap_scids (struct lsquic_conn *, unsigned cap);
int
lsquic_ietf_full_conn_test_issue_scid (struct lsquic_conn *,
                                                    unsigned retire_prior_to);
/* Optional: not present in all library versions */
const char *
lsquic_ietf_full_conn_test_check_dcids (struct lsquic_conn *)
                                                    __attribute__((weak));

#define ALPN "dcid-e2e"
#define RPT_NEW_SEQNO UINT_MAX
#define MAX_DGRAM 1500
#define MAX_TRACKED_CIDS 64
#define MAX_FAILURES 16


struct dgram
{
    TAILQ_ENTRY(dgram)      dg_next;
    struct sockaddr_in      dg_dest;
    struct sockaddr_in      dg_src;
    size_t                  dg_sz;
    unsigned char           dg_buf[MAX_DGRAM];
};

TAILQ_HEAD(dgram_queue, dgram);


/* A CID that the client has issued to the server */
struct tracked_cid
{
    lsquic_cid_t            tc_cid;
    unsigned                tc_seqno;
    enum {
        TC_LIVE     = 1 << 0,   /* The client still has it */
        TC_RETIRED  = 1 << 1,   /* The client has dropped it */
        TC_ON_WIRE  = 1 << 2,   /* The server has used it */
    }                       tc_flags;
};


struct echo_stream
{
    struct harness         *es_harness;
    size_t                  es_off;
    size_t                  es_sz;
    unsigned char           es_buf[4096];
};


struct scenario
{
    const char             *sc_name;
    int                   (*sc_run)(struct harness *);
    unsigned                sc_scid_len;
    unsigned                sc_cap;         /* Client SCID cap */
    enum lsquic_version     sc_version;     /* Only version on the server */
};


struct endpoint
{
    struct harness         *ep_harness;
    int                     ep_is_server;
};


struct harness
{
    const struct scenario  *h_scenario;
    struct endpoint         h_server_ep;
    struct endpoint         h_client_ep;
    lsquic_engine_t        *h_server;
    lsquic_engine_t        *h_client;
    lsquic_conn_t          *h_server_conn;
    lsquic_conn_t          *h_client_conn;
    unsigned                h_server_closed;
    unsigned                h_client_closed;
    int                     h_hsk_ok;

    struct sockaddr_in      h_server_addr;
    struct sockaddr_in      h_client_local;     /* As seen by the client */
    struct sockaddr_in      h_client_nat;       /* As seen by the server */

    struct dgram_queue      h_to_server;
    struct dgram_queue      h_to_client;
    int                     h_hold_to_client;

    struct tracked_cid      h_cids[MAX_TRACKED_CIDS];
    unsigned                h_n_cids;
    /* Last short-header DCID the server used, by destination port */
    lsquic_cid_t            h_last_dcid;
    unsigned short          h_last_dcid_port;

    unsigned                h_echo_started;
    unsigned                h_echo_done;
    unsigned                h_echo_bad;

    unsigned                h_n_failures;
    char                    h_failures[MAX_FAILURES][256];
};


static SSL_CTX *s_server_ssl_ctx;
static struct echo_stream s_server_echo_dummy;


static void
record_failure (struct harness *h, const char *fmt, ...)
{
    va_list ap;

    if (h->h_n_failures < MAX_FAILURES)
    {
        va_start(ap, fmt);
        vsnprintf(h->h_failures[h->h_n_failures],
                            sizeof(h->h_failures[0]), fmt, ap);
        va_end(ap);
        fprintf(stderr, "  FAILURE: %s\n", h->h_failures[h->h_n_failures]);
    }
    ++h->h_n_failures;
}


#define REQUIRE(h, cond, ...) do {                                          \
    if (!(cond))                                                            \
    {                                                                       \
        record_failure(h, __VA_ARGS__);                                     \
        return -1;                                                          \
    }                                                                       \
} while (0)


static const char *
cid2str (const lsquic_cid_t *cid, char *buf)
{
    unsigned i;

    for (i = 0; i < cid->len; ++i)
        sprintf(buf + i * 2, "%02X", cid->idbuf[i]);
    buf[i * 2] = '\0';
    return buf;
}


static uint64_t
now_usec (void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}


/* Certificate and TLS setup */

static int
select_alpn (SSL *UNUSED_ssl, const unsigned char **out, unsigned char *outlen,
                    const unsigned char *in, unsigned int inlen, void *UNUSED_arg)
{
    static const unsigned char alpn[] = "\x08" ALPN;

    if (OPENSSL_NPN_NEGOTIATED == SSL_select_next_proto((unsigned char **) out,
                            outlen, alpn, sizeof(alpn) - 1, in, inlen))
        return SSL_TLSEXT_ERR_OK;
    else
        return SSL_TLSEXT_ERR_ALERT_FATAL;
}


static SSL_CTX *
create_server_ssl_ctx (void)
{
    SSL_CTX *ssl_ctx = NULL;
    EVP_PKEY *pkey = NULL;
    EC_KEY *ec_key = NULL;
    X509 *x509 = NULL;
    X509_NAME *name;

    ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!ec_key || !EC_KEY_generate_key(ec_key))
        goto err;
    pkey = EVP_PKEY_new();
    if (!pkey || !EVP_PKEY_assign_EC_KEY(pkey, ec_key))
        goto err;
    ec_key = NULL;

    x509 = X509_new();
    if (!x509 || !X509_set_version(x509, 2)
            || !ASN1_INTEGER_set(X509_get_serialNumber(x509), 1)
            || !X509_gmtime_adj(X509_getm_notBefore(x509), -3600)
            || !X509_gmtime_adj(X509_getm_notAfter(x509), 86400)
            || !X509_set_pubkey(x509, pkey))
        goto err;
    name = X509_get_subject_name(x509);
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                            (const unsigned char *) "localhost", -1, -1, 0)
            || !X509_set_issuer_name(x509, name)
            || !X509_sign(x509, pkey, EVP_sha256()))
        goto err;

    ssl_ctx = SSL_CTX_new(TLS_method());
    if (!ssl_ctx)
        goto err;
    SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_alpn_select_cb(ssl_ctx, select_alpn, NULL);
    if (!SSL_CTX_use_certificate(ssl_ctx, x509)
            || !SSL_CTX_use_PrivateKey(ssl_ctx, pkey))
        goto err;

    X509_free(x509);
    EVP_PKEY_free(pkey);
    return ssl_ctx;

  err:
    if (ssl_ctx)
        SSL_CTX_free(ssl_ctx);
    if (x509)
        X509_free(x509);
    if (pkey)
        EVP_PKEY_free(pkey);
    if (ec_key)
        EC_KEY_free(ec_key);
    return NULL;
}


static SSL_CTX *
get_ssl_ctx (void *UNUSED_peer_ctx, const struct sockaddr *UNUSED_local)
{
    return s_server_ssl_ctx;
}


/* CID tracking */

static struct tracked_cid *
find_tracked_cid (struct harness *h, const lsquic_cid_t *cid)
{
    struct tracked_cid *tc;

    for (tc = h->h_cids; tc < h->h_cids + h->h_n_cids; ++tc)
        if (LSQUIC_CIDS_EQ(&tc->tc_cid, cid))
            return tc;
    return NULL;
}


/* Compare the client's current SCIDs with what we have seen before.  A CID
 * that has disappeared has been retired by the client.
 */
static void
observe_client_cids (struct harness *h)
{
    const struct lsquic_conn *const lconn = h->h_client_conn;
    const struct conn_cid_elem *cce;
    struct tracked_cid *tc;
    char cidbuf[MAX_CID_LEN * 2 + 1];
    unsigned idx, live_mask;

    if (!lconn)
        return;

    live_mask = 0;
    for (cce = lconn->cn_cces; cce < END_OF_CCES(lconn); ++cce)
    {
        idx = cce - lconn->cn_cces;
        if (!(lconn->cn_cces_mask & (1u << idx))
                                        || (cce->cce_flags & CCE_PORT))
            continue;
        tc = find_tracked_cid(h, &cce->cce_cid);
        if (!tc)
        {
            if (h->h_n_cids >= MAX_TRACKED_CIDS)
            {
                record_failure(h, "too many client CIDs");
                continue;
            }
            tc = &h->h_cids[h->h_n_cids++];
            tc->tc_cid = cce->cce_cid;
            tc->tc_seqno = (cce->cce_flags & CCE_SEQNO) ? cce->cce_seqno : 0;
            tc->tc_flags = TC_LIVE;
            if (getenv("DCID_E2E_VERBOSE"))
                fprintf(stderr, "  client issued CID %s seqno %u\n",
                                cid2str(&tc->tc_cid, cidbuf), tc->tc_seqno);
        }
        else if (tc->tc_flags & TC_RETIRED)
            record_failure(h, "client CID seqno %u came back to life",
                                                            tc->tc_seqno);
        live_mask |= 1u << (tc - h->h_cids);
    }

    for (tc = h->h_cids; tc < h->h_cids + h->h_n_cids; ++tc)
        if ((tc->tc_flags & TC_LIVE) && !(live_mask & (1u << (tc - h->h_cids))))
        {
            tc->tc_flags &= ~TC_LIVE;
            tc->tc_flags |= TC_RETIRED;
            if (getenv("DCID_E2E_VERBOSE"))
                fprintf(stderr, "  client retired CID seqno %u\n",
                                                            tc->tc_seqno);
        }
}


static unsigned
count_live_cids (const struct harness *h)
{
    const struct tracked_cid *tc;
    unsigned count;

    count = 0;
    for (tc = h->h_cids; tc < h->h_cids + h->h_n_cids; ++tc)
        count += !!(tc->tc_flags & TC_LIVE);
    return count;
}


static void
check_server_invariants (struct harness *h, const char *where)
{
    const char *err;

    if (lsquic_ietf_full_conn_test_check_dcids && h->h_server_conn
            && (err = lsquic_ietf_full_conn_test_check_dcids(h->h_server_conn)))
        record_failure(h, "server DCID invariant violated %s: %s", where, err);
}


/* Network */

/* Inspect a datagram the server sends to the client */
static void
observe_server_dgram (struct harness *h, const struct dgram *dg)
{
    struct tracked_cid *tc;
    lsquic_cid_t dcid;
    char cidbuf[MAX_CID_LEN * 2 + 1];

    /* Only short-header packets are of interest.  A short-header packet
     * is never followed by another packet in the same datagram.
     */
    if ((dg->dg_buf[0] & 0xC0) != 0x40
                        || dg->dg_sz < 1 + h->h_scenario->sc_scid_len)
        return;

    dcid.len = h->h_scenario->sc_scid_len;
    memcpy(dcid.idbuf, dg->dg_buf + 1, dcid.len);
    h->h_last_dcid = dcid;
    h->h_last_dcid_port = ntohs(dg->dg_dest.sin_port);

    tc = find_tracked_cid(h, &dcid);
    if (!tc)
        record_failure(h, "server used DCID %s, which the client never "
                                            "issued", cid2str(&dcid, cidbuf));
    else
    {
        if (tc->tc_flags & TC_RETIRED)
            record_failure(h, "server used DCID seqno %u after the client "
                                            "retired it", tc->tc_seqno);
        tc->tc_flags |= TC_ON_WIRE;
    }
}


static int
packets_out (void *ctx, const struct lsquic_out_spec *specs, unsigned count)
{
    const struct endpoint *const ep = ctx;
    struct harness *const h = ep->ep_harness;
    const int from_server = ep->ep_is_server;
    const struct lsquic_out_spec *spec;
    struct dgram *dg;
    size_t i;

    for (spec = specs; spec < specs + count; ++spec)
    {
        dg = calloc(1, sizeof(*dg));
        if (!dg)
            return spec - specs;
        for (i = 0; i < spec->iovlen; ++i)
        {
            if (dg->dg_sz + spec->iov[i].iov_len > sizeof(dg->dg_buf))
            {
                free(dg);
                errno = EMSGSIZE;
                return -1;
            }
            memcpy(dg->dg_buf + dg->dg_sz, spec->iov[i].iov_base,
                                                    spec->iov[i].iov_len);
            dg->dg_sz += spec->iov[i].iov_len;
        }
        memcpy(&dg->dg_dest, spec->dest_sa, sizeof(dg->dg_dest));
        if (from_server)
        {
            dg->dg_src = h->h_server_addr;
            observe_server_dgram(h, dg);
            TAILQ_INSERT_TAIL(&h->h_to_client, dg, dg_next);
        }
        else
        {
            dg->dg_src = h->h_client_local;
            TAILQ_INSERT_TAIL(&h->h_to_server, dg, dg_next);
        }
    }

    return count;
}


/* The NAT translates the client's source address at delivery time */
static void
deliver_to_server (struct harness *h, const struct dgram *dg,
                                            const struct sockaddr_in *src)
{
    (void) lsquic_engine_packet_in(h->h_server, dg->dg_buf, dg->dg_sz,
            (struct sockaddr *) &h->h_server_addr, (struct sockaddr *) src,
            h, 0);
    check_server_invariants(h, "after client datagram");
}


static void
deliver_to_client (struct harness *h, const struct dgram *dg)
{
    (void) lsquic_engine_packet_in(h->h_client, dg->dg_buf, dg->dg_sz,
            (struct sockaddr *) &h->h_client_local,
            (struct sockaddr *) &h->h_server_addr, h, 0);
}


static void
process_engines (struct harness *h)
{
    lsquic_engine_process_conns(h->h_server);
    check_server_invariants(h, "after server tick");
    lsquic_engine_process_conns(h->h_client);
    observe_client_cids(h);
}


/* Return number of datagrams delivered */
static unsigned
deliver_queued (struct harness *h)
{
    struct dgram *dg;
    unsigned n = 0;

    while ((dg = TAILQ_FIRST(&h->h_to_server)))
    {
        TAILQ_REMOVE(&h->h_to_server, dg, dg_next);
        deliver_to_server(h, dg, &h->h_client_nat);
        free(dg);
        ++n;
    }
    while (!h->h_hold_to_client && (dg = TAILQ_FIRST(&h->h_to_client)))
    {
        TAILQ_REMOVE(&h->h_to_client, dg, dg_next);
        deliver_to_client(h, dg);
        free(dg);
        ++n;
    }
    return n;
}


/* Run both engines until `done' returns true or the timeout expires.  Use
 * a NULL `done' to run until the timeout expires.
 */
static int
pump (struct harness *h, int (*done)(struct harness *), unsigned timeout_ms)
{
    const uint64_t deadline = now_usec() + (uint64_t) timeout_ms * 1000;

    do
    {
        process_engines(h);
        if (0 == deliver_queued(h))
        {
            if (done && done(h))
                return 1;
            usleep(200);
        }
    }
    while (now_usec() < deadline);

    return done == NULL;
}


static void
free_queue (struct dgram_queue *queue)
{
    struct dgram *dg;

    while ((dg = TAILQ_FIRST(queue)))
    {
        TAILQ_REMOVE(queue, dg, dg_next);
        free(dg);
    }
}


/* Echo protocol: the client writes a message on a new stream and closes
 * its write side.  The server echoes it back.
 */

static lsquic_conn_ctx_t *
server_on_new_conn (void *ctx, lsquic_conn_t *conn)
{
    struct harness *const h = ctx;
    STACK_OF(X509) *chain = lsquic_conn_get_full_peer_cert_chain(conn);

    if (chain)
    {
        if (sk_X509_num(chain))
            record_failure(h, "unexpected client certificate");
        sk_X509_pop_free(chain, X509_free);
    }
    h->h_server_conn = conn;
    return (lsquic_conn_ctx_t *) h;
}


static void
server_on_conn_closed (lsquic_conn_t *conn)
{
    struct harness *const h = (struct harness *) lsquic_conn_get_ctx(conn);

    if (h && h->h_server_conn == conn)
    {
        h->h_server_conn = NULL;
        ++h->h_server_closed;
    }
    lsquic_conn_set_ctx(conn, NULL);
}


static lsquic_stream_ctx_t *
server_on_new_stream (void *ctx, lsquic_stream_t *stream)
{
    struct echo_stream *es;

    es = calloc(1, sizeof(*es));
    if (!es)
        return (lsquic_stream_ctx_t *) &s_server_echo_dummy;
    es->es_harness = ctx;
    lsquic_stream_wantread(stream, 1);
    return (lsquic_stream_ctx_t *) es;
}


static void
server_on_read (lsquic_stream_t *stream, lsquic_stream_ctx_t *ctx)
{
    struct echo_stream *const es = (struct echo_stream *) ctx;
    ssize_t nr;

    nr = lsquic_stream_read(stream, es->es_buf + es->es_sz,
                                            sizeof(es->es_buf) - es->es_sz);
    if (nr > 0)
        es->es_sz += nr;
    else if (nr == 0)
    {
        lsquic_stream_wantread(stream, 0);
        lsquic_stream_wantwrite(stream, 1);
    }
    else
        lsquic_stream_close(stream);
}


static void
server_on_write (lsquic_stream_t *stream, lsquic_stream_ctx_t *ctx)
{
    struct echo_stream *const es = (struct echo_stream *) ctx;
    ssize_t nw;

    nw = lsquic_stream_write(stream, es->es_buf + es->es_off,
                                                    es->es_sz - es->es_off);
    if (nw > 0)
        es->es_off += nw;
    if (nw < 0 || es->es_off == es->es_sz)
        lsquic_stream_close(stream);
}


static void
stream_on_close (lsquic_stream_t *UNUSED_stream, lsquic_stream_ctx_t *ctx)
{
    if (ctx && (struct echo_stream *) ctx != &s_server_echo_dummy)
        free(ctx);
}


static lsquic_conn_ctx_t *
client_on_new_conn (void *ctx, lsquic_conn_t *conn)
{
    struct harness *const h = ctx;

    h->h_client_conn = conn;
    return (lsquic_conn_ctx_t *) h;
}


static void
client_on_conn_closed (lsquic_conn_t *conn)
{
    struct harness *const h = (struct harness *) lsquic_conn_get_ctx(conn);

    if (h && h->h_client_conn == conn)
    {
        h->h_client_conn = NULL;
        ++h->h_client_closed;
    }
    lsquic_conn_set_ctx(conn, NULL);
}


static void
client_on_hsk_done (lsquic_conn_t *conn, enum lsquic_hsk_status status)
{
    struct harness *const h = (struct harness *) lsquic_conn_get_ctx(conn);
    STACK_OF(X509) *chain;

    if (h)
    {
        h->h_hsk_ok = status == LSQ_HSK_OK || status == LSQ_HSK_RESUMED_OK;
        if (status == LSQ_HSK_OK)
        {
            chain = lsquic_conn_get_full_peer_cert_chain(conn);
            if (!chain || sk_X509_num(chain) != 1)
                record_failure(h, "missing self-signed server certificate");
            sk_X509_pop_free(chain, X509_free);
        }
    }
}


static void
fill_message (unsigned char *buf, size_t sz, unsigned seed)
{
    size_t i;

    for (i = 0; i < sz; ++i)
        buf[i] = (unsigned char) (seed * 131 + i * 7);
}


static lsquic_stream_ctx_t *
client_on_new_stream (void *ctx, lsquic_stream_t *stream)
{
    struct harness *const h = ctx;
    struct echo_stream *es;

    if (!stream)    /* Connection failed to create stream */
        return NULL;
    es = calloc(1, sizeof(*es));
    if (!es)
        return NULL;
    es->es_harness = h;
    es->es_sz = 1000 + h->h_echo_started * 10;
    fill_message(es->es_buf, es->es_sz, h->h_echo_started);
    ++h->h_echo_started;
    lsquic_stream_wantwrite(stream, 1);
    return (lsquic_stream_ctx_t *) es;
}


static void
client_on_write (lsquic_stream_t *stream, lsquic_stream_ctx_t *ctx)
{
    struct echo_stream *const es = (struct echo_stream *) ctx;
    ssize_t nw;

    nw = lsquic_stream_write(stream, es->es_buf + es->es_off,
                                                    es->es_sz - es->es_off);
    if (nw > 0)
        es->es_off += nw;
    if (es->es_off == es->es_sz)
    {
        lsquic_stream_shutdown(stream, 1);
        lsquic_stream_wantwrite(stream, 0);
        lsquic_stream_wantread(stream, 1);
        es->es_off = 0;
    }
    else if (nw < 0)
    {
        ++es->es_harness->h_echo_bad;
        lsquic_stream_close(stream);
    }
}


static void
client_on_read (lsquic_stream_t *stream, lsquic_stream_ctx_t *ctx)
{
    struct echo_stream *const es = (struct echo_stream *) ctx;
    unsigned char buf[sizeof(es->es_buf)];
    ssize_t nr;

    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    if (nr > 0)
    {
        if (es->es_off + nr > es->es_sz
                    || 0 != memcmp(buf, es->es_buf + es->es_off, nr))
            ++es->es_harness->h_echo_bad;
        es->es_off += nr;
    }
    else
    {
        if (nr == 0 && es->es_off == es->es_sz)
            ++es->es_harness->h_echo_done;
        else
            ++es->es_harness->h_echo_bad;
        lsquic_stream_close(stream);
    }
}


static const struct lsquic_stream_if s_server_if = {
    .on_new_conn    = server_on_new_conn,
    .on_conn_closed = server_on_conn_closed,
    .on_new_stream  = server_on_new_stream,
    .on_read        = server_on_read,
    .on_write       = server_on_write,
    .on_close       = stream_on_close,
};


static const struct lsquic_stream_if s_client_if = {
    .on_new_conn    = client_on_new_conn,
    .on_conn_closed = client_on_conn_closed,
    .on_hsk_done    = client_on_hsk_done,
    .on_new_stream  = client_on_new_stream,
    .on_read        = client_on_read,
    .on_write       = client_on_write,
    .on_close       = stream_on_close,
};


static int
echo_done (struct harness *h)
{
    return h->h_echo_done + h->h_echo_bad >= h->h_echo_started;
}


static int
handshake_settled (struct harness *h)
{
    return h->h_hsk_ok && h->h_server_conn && echo_done(h)
        && count_live_cids(h) >= h->h_scenario->sc_cap
        && TAILQ_EMPTY(&h->h_to_server) && TAILQ_EMPTY(&h->h_to_client);
}


static int
queues_empty (struct harness *h)
{
    return TAILQ_EMPTY(&h->h_to_server)
        && (h->h_hold_to_client || TAILQ_EMPTY(&h->h_to_client));
}


/* Start an echo exchange and wait for it to complete */
static int
echo (struct harness *h, const char *when)
{
    const unsigned done_before = h->h_echo_done;

    REQUIRE(h, h->h_client_conn && h->h_server_conn,
                            "connection is gone before echo %s", when);
    lsquic_conn_make_stream(h->h_client_conn);
    REQUIRE(h, pump(h, echo_done, 3000) && h->h_echo_done == done_before + 1
            && h->h_echo_bad == 0, "echo %s failed (started %u, done %u, "
            "bad %u)", when, h->h_echo_started, h->h_echo_done, h->h_echo_bad);
    return 0;
}


/* Setup and teardown */

static void
init_addr (struct sockaddr_in *sin, const char *addr, unsigned short port)
{
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    inet_pton(AF_INET, addr, &sin->sin_addr);
}


static int
setup (struct harness *h, const struct scenario *sc)
{
    struct lsquic_engine_settings settings;
    struct lsquic_engine_api api;
    enum lsquic_version version;
    char errbuf[200];

    memset(h, 0, sizeof(*h));
    h->h_scenario = sc;
    h->h_server_ep.ep_harness = h;
    h->h_server_ep.ep_is_server = 1;
    h->h_client_ep.ep_harness = h;
    TAILQ_INIT(&h->h_to_server);
    TAILQ_INIT(&h->h_to_client);
    init_addr(&h->h_server_addr, "192.0.2.1", 443);
    init_addr(&h->h_client_local, "10.0.0.2", 50000);
    init_addr(&h->h_client_nat, "198.51.100.7", 40000);

    lsquic_engine_init_settings(&settings, LSENG_SERVER);
    settings.es_versions = 1 << sc->sc_version;
    settings.es_honor_prst = 1;
    settings.es_idle_timeout = 60;
    if (0 != lsquic_engine_check_settings(&settings, LSENG_SERVER, errbuf,
                                                            sizeof(errbuf)))
    {
        record_failure(h, "invalid server settings: %s", errbuf);
        return -1;
    }
    memset(&api, 0, sizeof(api));
    api.ea_settings = &settings;
    api.ea_stream_if = &s_server_if;
    api.ea_stream_if_ctx = h;
    api.ea_packets_out = packets_out;
    api.ea_packets_out_ctx = &h->h_server_ep;
    api.ea_get_ssl_ctx = get_ssl_ctx;
    h->h_server = lsquic_engine_new(LSENG_SERVER, &api);
    REQUIRE(h, h->h_server, "cannot create server engine");

    lsquic_engine_init_settings(&settings, 0);
    if (sc->sc_version == LSQVER_ID29)
    {
        version = LSQVER_RESVED;
        settings.es_versions = 1 << LSQVER_ID29;
    }
    else
    {
        version = N_LSQVER;
        settings.es_versions = (1 << LSQVER_I001) | (1 << sc->sc_version);
    }
    settings.es_scid_len = sc->sc_scid_len;
    settings.es_scid_iss_rate = 0;
    settings.es_idle_timeout = 60;
    if (0 != lsquic_engine_check_settings(&settings, 0, errbuf,
                                                            sizeof(errbuf)))
    {
        record_failure(h, "invalid client settings: %s", errbuf);
        return -1;
    }
    memset(&api, 0, sizeof(api));
    api.ea_settings = &settings;
    api.ea_stream_if = &s_client_if;
    api.ea_stream_if_ctx = h;
    api.ea_packets_out = packets_out;
    api.ea_packets_out_ctx = &h->h_client_ep;
    api.ea_alpn = ALPN;
    h->h_client = lsquic_engine_new(0, &api);
    REQUIRE(h, h->h_client, "cannot create client engine");

    REQUIRE(h, lsquic_engine_connect(h->h_client, version,
            (struct sockaddr *) &h->h_client_local,
            (struct sockaddr *) &h->h_server_addr, h, NULL, "localhost", 0,
            NULL, 0, NULL, 0), "cannot create client connection");
    REQUIRE(h, h->h_client_conn, "client connection has no context");
    lsquic_ietf_full_conn_test_cap_scids(h->h_client_conn, sc->sc_cap);

    /* Run the handshake, then an echo to confirm that the connection
     * works.  The client issues its CIDs at the end of the handshake;
     * wait for the server to receive them.
     */
    lsquic_conn_make_stream(h->h_client_conn);
    REQUIRE(h, pump(h, handshake_settled, 5000), "handshake did not settle "
        "(hsk ok: %d; server conn: %p; echo done: %u; live CIDs: %u)",
        h->h_hsk_ok, (void *) h->h_server_conn, h->h_echo_done,
        count_live_cids(h));
    REQUIRE(h, h->h_echo_bad == 0, "initial echo is corrupt");
    REQUIRE(h, lsquic_conn_quic_version(h->h_client_conn) == sc->sc_version,
                                            "unexpected negotiated version");
    /* Let ACKs settle */
    (void) pump(h, NULL, 50);
    return 0;
}


static void
teardown (struct harness *h)
{
    if (h->h_client_conn)
        lsquic_conn_close(h->h_client_conn);
    h->h_hold_to_client = 0;
    if (h->h_client && h->h_server)
        (void) pump(h, NULL, 20);
    if (h->h_client)
        lsquic_engine_destroy(h->h_client);
    if (h->h_server)
        lsquic_engine_destroy(h->h_server);
    h->h_client = NULL;
    h->h_server = NULL;
    free_queue(&h->h_to_server);
    free_queue(&h->h_to_client);
}


/* Building blocks for scenarios */

static void
rebind_client (struct harness *h)
{
    h->h_client_nat.sin_port = htons(ntohs(h->h_client_nat.sin_port) + 1);
}


/* Send a datagram from the client so that the server notices the new
 * address.  The server's response, which includes PATH_CHALLENGE, is
 * held back.  Return the DCID the server uses on the new path.
 */
static const struct tracked_cid *
migrate_and_hold_challenge (struct harness *h)
{
    const struct tracked_cid *candidate;

    rebind_client(h);
    h->h_hold_to_client = 1;
    lsquic_conn_make_stream(h->h_client_conn);
    (void) pump(h, queues_empty, 1000);
    (void) pump(h, NULL, 10);
    if (h->h_last_dcid_port != ntohs(h->h_client_nat.sin_port))
    {
        record_failure(h, "server did not send anything to the client's "
                                                            "new address");
        return NULL;
    }
    candidate = find_tracked_cid(h, &h->h_last_dcid);
    if (!candidate)
        record_failure(h, "server uses an unknown DCID on the new path");
    return candidate;
}


static int
release_held (struct harness *h, const char *when)
{
    h->h_hold_to_client = 0;
    REQUIRE(h, pump(h, echo_done, 3000) && h->h_echo_bad == 0,
            "echo pending %s did not complete (started %u, done %u, "
            "bad %u)", when, h->h_echo_started, h->h_echo_done,
            h->h_echo_bad);
    return 0;
}


/* Make the client issue a CID with the given Retire Prior To and deliver
 * the resulting datagrams to the server.  If `captured' is not NULL, the
 * datagrams are moved there instead.
 */
static int
issue_scid (struct harness *h, unsigned rpt, struct dgram_queue *captured)
{
    struct dgram *dg;
    int seqno;

    REQUIRE(h, h->h_client_conn, "client connection is gone");
    seqno = lsquic_ietf_full_conn_test_issue_scid(h->h_client_conn, rpt);
    REQUIRE(h, seqno >= 0, "client cannot issue a new CID");
    lsquic_engine_process_conns(h->h_client);
    observe_client_cids(h);
    REQUIRE(h, !TAILQ_EMPTY(&h->h_to_server),
                            "client did not send NEW_CONNECTION_ID");
    if (captured)
        while ((dg = TAILQ_FIRST(&h->h_to_server)))
        {
            TAILQ_REMOVE(&h->h_to_server, dg, dg_next);
            TAILQ_INSERT_TAIL(captured, dg, dg_next);
        }
    else
        (void) pump(h, queues_empty, 1000);
    return seqno;
}


static void
deliver_captured (struct harness *h, struct dgram_queue *captured)
{
    struct dgram *dg;

    while ((dg = TAILQ_FIRST(captured)))
    {
        TAILQ_REMOVE(captured, dg, dg_next);
        deliver_to_server(h, dg, &h->h_client_nat);
        free(dg);
    }
    lsquic_engine_process_conns(h->h_server);
    check_server_invariants(h, "after captured datagrams");
}


static int
server_closed_or_gone (struct harness *h)
{
    return h->h_server_conn == NULL;
}


static void
send_reset (struct harness *h, const lsquic_cid_t *cid)
{
    struct dgram dg;

    dg.dg_sz = IQUIC_MIN_SRST_SIZE + 20;
    RAND_bytes(dg.dg_buf, dg.dg_sz - IQUIC_SRESET_TOKEN_SZ);
    dg.dg_buf[0] = 0x40 | (dg.dg_buf[0] & 0x3F);
    lsquic_tg_generate_sreset(
                ((struct lsquic_engine_public *) h->h_client)->enp_tokgen,
                cid, dg.dg_buf + dg.dg_sz - IQUIC_SRESET_TOKEN_SZ);
    deliver_to_server(h, &dg, &h->h_client_nat);
}


/* Stateless reset probes.  Tokens of retired CIDs and of CIDs the server
 * has never used must be ignored.  The token of the current DCID must
 * close the connection.  This has to be the last step of a scenario.
 */
static int
probe_stateless_resets (struct harness *h)
{
    const struct tracked_cid *tc, *current;
    unsigned n_probed;

    /* Make sure that the client has processed every RETIRE_CONNECTION_ID
     * frame, so that the tracked state is current.
     */
    REQUIRE(h, 0 == echo(h, "before reset probes"), "echo failed");
    (void) pump(h, NULL, 30);

    n_probed = 0;
    for (tc = h->h_cids; tc < h->h_cids + h->h_n_cids; ++tc)
    {
        if (tc->tc_seqno == 0)  /* No reset token */
            continue;
        if ((tc->tc_flags & TC_RETIRED)
                || (tc->tc_flags & (TC_LIVE|TC_ON_WIRE)) == TC_LIVE)
        {
            send_reset(h, &tc->tc_cid);
            ++n_probed;
            (void) pump(h, NULL, 5);
            REQUIRE(h, h->h_server_conn, "server honored stateless reset "
                "with token of %s CID seqno %u",
                (tc->tc_flags & TC_RETIRED) ? "retired" : "unused",
                tc->tc_seqno);
        }
    }
    if (n_probed)
        REQUIRE(h, 0 == echo(h, "after ignored resets"), "echo failed");

    current = find_tracked_cid(h, &h->h_last_dcid);
    REQUIRE(h, current && (current->tc_flags & TC_LIVE),
                                "server's current DCID is not live");
    if (current->tc_seqno > 0)
    {
        send_reset(h, &current->tc_cid);
        REQUIRE(h, pump(h, server_closed_or_gone, 1000),
            "server ignored stateless reset with token of its current DCID "
            "seqno %u", current->tc_seqno);
    }
    return 0;
}


/* Scenarios */

/* GL #100: Retire Prior To retires both the current and the candidate
 * path's DCIDs before the candidate path is validated.
 */
static int
scenario_rpt_before_path_response (struct harness *h)
{
    const struct tracked_cid *candidate;

    candidate = migrate_and_hold_challenge(h);
    REQUIRE(h, candidate, "migration did not start");
    REQUIRE(h, issue_scid(h, RPT_NEW_SEQNO, NULL) >= 0, "issue failed");
    REQUIRE(h, 0 == release_held(h, "after RPT"), "release failed");
    REQUIRE(h, 0 == echo(h, "after RPT"), "echo failed");
    return probe_stateless_resets(h);
}


/* Retire Prior To arrives after the candidate path has been validated */
static int
scenario_rpt_after_switch (struct harness *h)
{
    REQUIRE(h, migrate_and_hold_challenge(h), "migration did not start");
    REQUIRE(h, 0 == release_held(h, "after migration"), "release failed");
    REQUIRE(h, 0 == echo(h, "after migration"), "echo failed");
    REQUIRE(h, issue_scid(h, RPT_NEW_SEQNO, NULL) >= 0, "issue failed");
    REQUIRE(h, 0 == echo(h, "after RPT"), "echo failed");
    return probe_stateless_resets(h);
}


/* Retire Prior To covers only the DCID of the old path */
static int
scenario_rpt_old_path_only (struct harness *h)
{
    const struct tracked_cid *candidate;

    candidate = migrate_and_hold_challenge(h);
    REQUIRE(h, candidate, "migration did not start");
    REQUIRE(h, candidate->tc_seqno > 0, "candidate path uses seqno 0");
    REQUIRE(h, issue_scid(h, candidate->tc_seqno, NULL) >= 0, "issue failed");
    REQUIRE(h, 0 == release_held(h, "after RPT"), "release failed");
    REQUIRE(h, 0 == echo(h, "after RPT"), "echo failed");
    return probe_stateless_resets(h);
}


/* Two NEW_CONNECTION_ID frames arrive in reverse order: the one with the
 * higher Retire Prior To comes first.  The client datagrams are also
 * replayed.
 */
static int
scenario_rpt_reordered (struct harness *h)
{
    struct dgram_queue first, second, replay;
    const struct tracked_cid *candidate;
    struct dgram *dg, *copy;
    int rc = -1;

    TAILQ_INIT(&first);
    TAILQ_INIT(&second);
    TAILQ_INIT(&replay);
    candidate = migrate_and_hold_challenge(h);
    if (!candidate)
        goto end;
    if (issue_scid(h, candidate->tc_seqno, &first) < 0)
        goto end;
    if (issue_scid(h, RPT_NEW_SEQNO, &second) < 0)
        goto end;
    TAILQ_FOREACH(dg, &first, dg_next)
        if ((copy = malloc(sizeof(*copy))))
        {
            *copy = *dg;
            TAILQ_INSERT_TAIL(&replay, copy, dg_next);
        }
    deliver_captured(h, &second);
    deliver_captured(h, &first);
    deliver_captured(h, &replay);
    if (0 != release_held(h, "after reordered RPT"))
        goto end;
    if (0 != echo(h, "after reordered RPT"))
        goto end;
    rc = probe_stateless_resets(h);

  end:
    free_queue(&first);
    free_queue(&second);
    free_queue(&replay);
    if (rc != 0 && h->h_n_failures == 0)
        record_failure(h, "scenario did not complete");
    return rc;
}


/* After Retire Prior To has retired the old path's DCID, datagrams from the
 * old address arrive again: first a replayed one, then new ones (the NAT
 * mapping flips back).  The server must not revive the retired DCID.
 */
static int
scenario_old_address_returns (struct harness *h)
{
    struct sockaddr_in old_addr;
    struct dgram *dg, saved;
    int have_saved = 0;

    /* Capture a datagram the client sends from its original address */
    lsquic_conn_make_stream(h->h_client_conn);
    lsquic_engine_process_conns(h->h_client);
    if ((dg = TAILQ_FIRST(&h->h_to_server)))
    {
        saved = *dg;
        have_saved = 1;
    }
    REQUIRE(h, pump(h, echo_done, 3000), "echo before migration failed");
    old_addr = h->h_client_nat;

    REQUIRE(h, migrate_and_hold_challenge(h), "migration did not start");
    REQUIRE(h, issue_scid(h, RPT_NEW_SEQNO, NULL) >= 0, "issue failed");
    REQUIRE(h, 0 == release_held(h, "after RPT"), "release failed");
    REQUIRE(h, 0 == echo(h, "after RPT"), "echo failed");

    if (have_saved)
    {
        deliver_to_server(h, &saved, &old_addr);
        (void) pump(h, NULL, 20);
    }
    REQUIRE(h, 0 == echo(h, "after replay"), "echo failed");

    h->h_client_nat = old_addr;
    REQUIRE(h, 0 == echo(h, "after return to old address"), "echo failed");
    (void) pump(h, NULL, 50);
    REQUIRE(h, 0 == echo(h, "on old address"), "echo failed");
    return probe_stateless_resets(h);
}


/* The server voluntarily retires its current DCID while path validation
 * is pending, and then the client's Retire Prior To arrives.
 */
static int
scenario_voluntary_retire_and_rpt (struct harness *h)
{
    REQUIRE(h, migrate_and_hold_challenge(h), "migration did not start");
    REQUIRE(h, h->h_server_conn, "server connection is gone");
    lsquic_conn_retire_cid(h->h_server_conn);
    check_server_invariants(h, "after voluntary retirement");
    REQUIRE(h, issue_scid(h, RPT_NEW_SEQNO, NULL) >= 0, "issue failed");
    REQUIRE(h, 0 == release_held(h, "after RPT"), "release failed");
    REQUIRE(h, 0 == echo(h, "after RPT"), "echo failed");
    REQUIRE(h, h->h_server_conn, "server connection is gone");
    lsquic_conn_retire_cid(h->h_server_conn);
    check_server_invariants(h, "after second voluntary retirement");
    REQUIRE(h, 0 == echo(h, "after second voluntary retirement"),
                                                            "echo failed");
    return probe_stateless_resets(h);
}


/* Retire Prior To while no migration is going on */
static int
scenario_rpt_no_migration (struct harness *h)
{
    REQUIRE(h, issue_scid(h, RPT_NEW_SEQNO, NULL) >= 0, "issue failed");
    REQUIRE(h, 0 == echo(h, "after RPT"), "echo failed");
    REQUIRE(h, issue_scid(h, RPT_NEW_SEQNO, NULL) >= 0, "issue failed");
    REQUIRE(h, 0 == echo(h, "after second RPT"), "echo failed");
    return probe_stateless_resets(h);
}


static const struct scenario s_scenarios[] =
{
    { "gl100",          scenario_rpt_before_path_response,  8, 2, LSQVER_I001 },
    { "gl100-cid4",     scenario_rpt_before_path_response,  4, 2, LSQVER_I001 },
    { "gl100-cid20",    scenario_rpt_before_path_response, 20, 2, LSQVER_I001 },
    { "gl100-spare",    scenario_rpt_before_path_response,  8, 3, LSQVER_I001 },
    { "rpt-after-switch",
                        scenario_rpt_after_switch,          8, 2, LSQVER_I001 },
    { "rpt-old-path-only",
                        scenario_rpt_old_path_only,         8, 3, LSQVER_I001 },
    { "rpt-old-path-only-cid20",
                        scenario_rpt_old_path_only,        20, 3, LSQVER_I001 },
    { "rpt-reordered",  scenario_rpt_reordered,             8, 3, LSQVER_I001 },
    { "old-address-returns",
                        scenario_old_address_returns,       8, 3, LSQVER_I001 },
    { "voluntary-retire",
                        scenario_voluntary_retire_and_rpt,  8, 3, LSQVER_I001 },
    { "rpt-no-migration",
                        scenario_rpt_no_migration,          8, 2, LSQVER_I001 },
    { "vn-v1-to-v2",    NULL,                               8, 2, LSQVER_I002 },
    { "vn-reserved-to-29",
                        NULL,                               8, 2, LSQVER_ID29 },
};


static int
log_buf (void *UNUSED_ctx, const char *buf, size_t len)
{
    return (int) fwrite(buf, 1, len, stderr);
}


static int
wanted (const struct scenario *sc, int argc, char **argv)
{
    int i;

    if (argc < 2)
        return 1;
    for (i = 1; i < argc; ++i)
        if (0 == strcmp(argv[i], sc->sc_name))
            return 1;
    return 0;
}


int
main (int argc, char **argv)
{
    static const struct lsquic_logger_if logger_if = { .log_buf = log_buf, };
    const struct scenario *sc;
    struct harness h;
    const char *level;
    unsigned n_run, n_failed;
    int rc;

    if (0 != lsquic_global_init(LSQUIC_GLOBAL_CLIENT|LSQUIC_GLOBAL_SERVER))
    {
        fprintf(stderr, "global init failed\n");
        return 1;
    }
    if ((level = getenv("DCID_E2E_LOG")))
    {
        lsquic_logger_init(&logger_if, NULL, LLTS_HHMMSSUS);
        lsquic_set_log_level(level);
    }
    s_server_ssl_ctx = create_server_ssl_ctx();
    if (!s_server_ssl_ctx)
    {
        fprintf(stderr, "cannot create server SSL context\n");
        return 1;
    }

    printf("DCID invariant checker: %s\n",
        lsquic_ietf_full_conn_test_check_dcids ? "available" : "absent");
    n_run = 0;
    n_failed = 0;
    for (sc = s_scenarios; sc < s_scenarios
                        + sizeof(s_scenarios) / sizeof(s_scenarios[0]); ++sc)
    {
        if (!wanted(sc, argc, argv))
            continue;
        printf("%-28s ", sc->sc_name);
        fflush(stdout);
        rc = setup(&h, sc);
        if (rc == 0 && sc->sc_run)
            rc = sc->sc_run(&h);
        teardown(&h);
        ++n_run;
        if (rc != 0 || h.h_n_failures)
        {
            ++n_failed;
            printf("FAIL (%u failure%s; first: %s)\n", h.h_n_failures,
                h.h_n_failures == 1 ? "" : "s",
                h.h_n_failures ? h.h_failures[0] : "unknown");
        }
        else
            printf("ok\n");
        fflush(stdout);
    }

    SSL_CTX_free(s_server_ssl_ctx);
    lsquic_global_cleanup();
    printf("%u of %u scenarios failed\n", n_failed, n_run);
    if (n_run == 0)
        return 1;
    else if (n_failed)
        return 1;
    else
        return 0;
}
