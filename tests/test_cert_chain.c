/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_hash.h"
#include "lsquic_conn.h"


int
main (void)
{
    struct lsquic_conn conn = LSCONN_INITIALIZER_CIDLEN(conn, 8);
    enum lsquic_version version;

    for (version = 0; version < LSQVER_RESVED; ++version)
    {
        conn.cn_version = version;
        conn.cn_flags = 0;
        assert(NULL == lsquic_conn_get_full_peer_cert_chain(&conn));
        assert(NULL == lsquic_conn_get_server_cert_chain(&conn));
        assert(LSQ_CRY_TLSv13 == lsquic_conn_crypto_ver(&conn));
        conn.cn_flags = LSCONN_SERVER;
        assert(NULL == lsquic_conn_get_full_peer_cert_chain(&conn));
        assert(LSQ_CRY_TLSv13 == lsquic_conn_crypto_ver(&conn));
    }
    return 0;
}
