/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <string.h>
#include <sys/queue.h>
#ifdef WIN32
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_hash.h"
#include "lsquic_conn.h"
#include "lsquic_enc_sess.h"


static lsquic_conn_ctx_t *
on_new_conn (void *UNUSED_ctx, lsquic_conn_t *UNUSED_conn)
{
    return NULL;
}


static void
on_conn_closed (lsquic_conn_t *UNUSED_conn)
{
}


static int
packets_out (void *UNUSED_ctx, const struct lsquic_out_spec *UNUSED_specs,
                                                            unsigned count)
{
    return count;
}


static void
test_fallback (enum lsquic_version version, const char *ticket, size_t size)
{
    static const struct lsquic_stream_if stream_if = {
        .on_new_conn = on_new_conn,
        .on_conn_closed = on_conn_closed,
    };
    struct lsquic_engine_api api = {
        .ea_stream_if = &stream_if,
        .ea_packets_out = packets_out,
        .ea_alpn = "resume-test",
    };
    struct sockaddr_in local = { 0 }, peer;
    struct lsquic_engine *engine;
    struct lsquic_conn *conn;

    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = htons(12345);
    peer = local;
    peer.sin_port = htons(443);
    engine = lsquic_engine_new(0, &api);
    assert(engine);
    conn = lsquic_engine_connect(engine, version,
            (const struct sockaddr *) &local, (const struct sockaddr *) &peer,
            NULL, NULL, "localhost", 0, (const unsigned char *) ticket, size,
            NULL, 0);
    assert(conn && conn->cn_version == version);
    assert(!conn->cn_esf_c->esf_is_sess_resume_enabled(conn->cn_enc_session));
    assert(NULL == lsquic_conn_get_full_peer_cert_chain(conn));
    lsquic_engine_destroy(engine);
}


int
main (void)
{
    enum lsquic_version version;

    assert(0 == lsquic_global_init(LSQUIC_GLOBAL_CLIENT));
    for (version = 0; version < LSQVER_RESVED; ++version)
    {
        test_fallback(version, "Q043", 4);
        test_fallback(version, "Q046", 4);
        test_fallback(version, "Q050", 4);
        test_fallback(version, "abc", 3);
    }
    lsquic_global_cleanup();
    return 0;
}
