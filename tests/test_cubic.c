/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#ifndef WIN32
#include <unistd.h>
#else
#include <getopt.h>
#endif

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_cong_ctl.h"
#include "lsquic_cubic.h"
#include "lsquic_logger.h"
#include "lsquic_hash.h"
#include "lsquic_conn.h"
#include "lsquic_sfcw.h"
#include "lsquic_conn_flow.h"
#include "lsquic_varint.h"
#include "lsquic_hq.h"
#include "lsquic_stream.h"
#include "lsquic_rtt.h"
#include "lsquic_conn_public.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_out.h"

//static const struct cong_ctl_if *const cci = &lsquic_cong_cubic_if; // will not work on MSVC
#define cci ((const struct cong_ctl_if *const)&lsquic_cong_cubic_if)

static void
test_post_quiescence_explosion (void)
{
    struct lsquic_cubic cubic;
    lsquic_time_t const rtt = 10000;
    lsquic_time_t t = 12345600;
    struct lsquic_conn lconn = LSCONN_INITIALIZER_CIDLEN(lconn, 8);
    struct lsquic_conn_public conn_pub = { .lconn = &lconn, };
    int i;
    struct lsquic_packet_out packet_out; memset(&packet_out, 0, sizeof(packet_out));

    cci->cci_init(&cubic, &conn_pub);
    cubic.cu_ssthresh = cubic.cu_cwnd = 32 * 1370;

    for (i = 0; i < 10; ++i)
    {
        packet_out.po_sent = t - rtt;
        cci->cci_ack(&cubic, &packet_out, 1370, t, 0);
    }

    assert(cci->cci_get_cwnd(&cubic) == 45615);

    t += 25 * 1000 * 1000;
    cci->cci_was_quiet(&cubic, t, 0 /* bytes in flight (unused) */);
    packet_out.po_sent = t - rtt;
    cci->cci_ack(&cubic, &packet_out, 1370, t, 0);
    assert(cci->cci_get_cwnd(&cubic) == 45650);

    t += 2 * 1000 * 1000;
    packet_out.po_sent = t - rtt;
    cci->cci_ack(&cubic, &packet_out, 1370, t, 0);
}


static void
test_post_quiescence_explosion2 (void)
{
    struct lsquic_cubic cubic;
    lsquic_time_t const rtt = 10000;
    lsquic_time_t t = 12345600;
    struct lsquic_conn lconn = LSCONN_INITIALIZER_CIDLEN(lconn, 8);
    struct lsquic_conn_public conn_pub = { .lconn = &lconn, };
    int i;
    struct lsquic_packet_out packet_out; memset(&packet_out, 0, sizeof(packet_out));

    cci->cci_init(&cubic, &conn_pub);
    cubic.cu_ssthresh = cubic.cu_cwnd = 32 * 1370;

    for (i = 0; i < 10; ++i)
    {
        packet_out.po_sent = t - rtt;
        cci->cci_ack(&cubic, &packet_out, 1370, t, 1);
    }

    assert(cci->cci_get_cwnd(&cubic) == 45300);

    t += 25 * 1000 * 1000;
    cci->cci_was_quiet(&cubic, t, 0 /* bytes in flight (unused) */);
    packet_out.po_sent = t - rtt;
    cci->cci_ack(&cubic, &packet_out, 1370, t, 0);
    assert(cci->cci_get_cwnd(&cubic) == 45335);

    t += 2 * 1000 * 1000;
    packet_out.po_sent = t - rtt;
    cci->cci_ack(&cubic, &packet_out, 1370, t, 1);
}


static void
test_timeout_epoch (unsigned n_timeouts)
{
    struct lsquic_conn conn = LSCONN_INITIALIZER_CIDLEN(conn, 8);
    struct lsquic_conn_public conn_pub = { .lconn = &conn, };
    struct lsquic_packet_out packet = { 0 };
    struct lsquic_cubic cubic;
    unsigned long before;
    unsigned i;
    lsquic_time_t now = 1000000;

    cci->cci_init(&cubic, &conn_pub);
    for (i = 0; i < n_timeouts; ++i)
        cci->cci_timeout(&cubic);
    assert(cubic.cu_cwnd == 2 * TCP_MSS);
    while (cubic.cu_cwnd <= cubic.cu_ssthresh)
    {
        before = cubic.cu_cwnd;
        packet.po_sent = now - 40000;
        cci->cci_ack(&cubic, &packet, TCP_MSS, now, 0);
        assert(cubic.cu_cwnd == before + TCP_MSS);
        now += 40000;
    }
    before = cubic.cu_cwnd;
    packet.po_sent = now - 40000;
    cci->cci_ack(&cubic, &packet, TCP_MSS, now, 0);
    assert(cubic.cu_K == 0 && cubic.cu_origin_point == before);
    assert(cubic.cu_last_max_cwnd == before);
    assert(cubic.cu_cwnd > before && cubic.cu_cwnd <= before + TCP_MSS / 2);
}


static void
test_concave_idle_restart (void)
{
    struct lsquic_conn conn = LSCONN_INITIALIZER_CIDLEN(conn, 8);
    struct lsquic_conn_public conn_pub = { .lconn = &conn, };
    struct lsquic_packet_out packet = { 0 };
    struct lsquic_cubic cubic;
    lsquic_time_t now = 1000000;
    unsigned long before;
    double k;
    unsigned i;

    cci->cci_init(&cubic, &conn_pub);
    cci->cci_loss(&cubic);
    for (i = 0; i < 27; ++i)
    {
        packet.po_sent = now - 40000;
        cci->cci_ack(&cubic, &packet, TCP_MSS, now, 0);
        now += 40000;
    }
    before = cubic.cu_cwnd;
    assert(before > cubic.cu_ssthresh && before < cubic.cu_last_max_cwnd);

    now += 25000000;
    cci->cci_was_quiet(&cubic, now, 0);
    packet.po_sent = now - 40000;
    cci->cci_ack(&cubic, &packet, TCP_MSS, now, 0);
    k = cubic.cu_K;
    assert(fabs(cubic.cu_origin_point - 0.4 * TCP_MSS * k * k * k - before)
                                                                        < 1);
    assert(cubic.cu_cwnd >= before && cubic.cu_cwnd <= before + TCP_MSS / 2);
}


static void
test_cubic_ack_credit (void)
{
    struct lsquic_conn conn = LSCONN_INITIALIZER_CIDLEN(conn, 8);
    struct lsquic_conn_public conn_pub = { .lconn = &conn, };
    struct lsquic_packet_out packet = { 0 };
    struct lsquic_cubic cubic;
    lsquic_time_t now = 2000000;
    unsigned long before;
    unsigned i;

    cci->cci_init(&cubic, &conn_pub);
    lsquic_cubic_set_flags(&cubic, 0);
    cci->cci_timeout(&cubic);
    cci->cci_timeout(&cubic);
    before = cubic.cu_cwnd;
    conn_pub.rtt_stats.srtt = 1000000;
    packet.po_sent = now - 40000;

    /* Each acknowledged byte earns 0.2 bytes at the start of this epoch. */
    for (i = 0; i < 6; ++i)
        cci->cci_ack(&cubic, &packet, 1, now, 0);
    assert(cubic.cu_cwnd == before + 1);

    /* Far beyond the origin, growth is capped at half the bytes ACKed. */
    before = cubic.cu_cwnd;
    now += 20000000;
    packet.po_sent = now - 40000;
    cci->cci_ack(&cubic, &packet, TCP_MSS, now, 0);
    assert(cubic.cu_cwnd == before + TCP_MSS / 2);
}


int
main (int argc, char **argv)
{
    int opt;

    lsquic_log_to_fstream(stderr, LLTS_NONE);

    while (-1 != (opt = getopt(argc, argv, "l:")))
    {
        switch (opt)
        {
        case 'l':
            lsquic_logger_lopt(optarg);
            break;
        default:
            exit(EXIT_FAILURE);
            break;
        }
    }

    test_timeout_epoch(1);
    test_timeout_epoch(2);
    test_concave_idle_restart();
    test_cubic_ack_credit();
    test_post_quiescence_explosion();
    test_post_quiescence_explosion2();

    exit(EXIT_SUCCESS);
}
