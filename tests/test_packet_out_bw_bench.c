/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */

/* Measure the effect of packet layout on bandwidth sampling, in ns/packet. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_hash.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_out.h"
#include "lsquic_bw_sampler.h"
#include "lsquic_conn.h"
#include "lsquic_malo.h"
#include "lsquic_util.h"


enum { N_PACKETS = 1000000, PACKET_SIZE = 1280 };


enum workload { SAMPLER_OFF, SEND_ONLY, SEND_LOSS, SEND_ACK };


static double
bench_sampler (enum workload workload)
{
    struct lsquic_conn conn = LSCONN_INITIALIZER_CIDLEN(conn, 8);
    struct bw_sampler sampler = { 0 };
    struct lsquic_packet_out *packets;
    struct bw_sample *sample;
    lsquic_time_t begin, elapsed;
    unsigned i, count = 0;
    const uint64_t bytes = N_PACKETS * PACKET_SIZE;

    packets = calloc(N_PACKETS, sizeof(*packets));
    if (!packets)
        abort();
    for (i = 0; i < N_PACKETS; ++i)
    {
        packets[i].po_packno = i + 1;
        packets[i].po_sent = 1000 + 2 * i;
        packets[i].po_sent_sz = PACKET_SIZE;
        packets[i].po_flags = PO_SENT_SZ|PO_HELLO;
        packets[i].po_frame_types = QUIC_FTBIT_STREAM;
    }

    if (0 != lsquic_bw_sampler_init(&sampler, &conn, QUIC_FTBIT_STREAM))
        abort();

    begin = lsquic_time_now();
    switch (workload)
    {
    case SAMPLER_OFF:
        for (i = 0; i < N_PACKETS; ++i)
            count += !!(packets[i].po_frame_types & QUIC_FTBIT_STREAM);
        break;
    case SEND_ONLY:
        for (i = 0; i < N_PACKETS; ++i)
            lsquic_bw_sampler_packet_sent(&sampler, &packets[i],
                                                    i ? PACKET_SIZE : 0, 0);
        break;
    case SEND_LOSS:
        for (i = 0; i < N_PACKETS; ++i)
        {
            lsquic_bw_sampler_packet_sent(&sampler, &packets[i],
                                                    i ? PACKET_SIZE : 0, 0);
            lsquic_bw_sampler_packet_lost(&sampler, &packets[i], 1);
        }
        break;
    case SEND_ACK:
        for (i = 0; i < N_PACKETS; ++i)
        {
            lsquic_bw_sampler_packet_sent(&sampler, &packets[i],
                                                    i ? PACKET_SIZE : 0, 0);
            sample = lsquic_bw_sampler_packet_acked(&sampler, &packets[i],
                                                        packets[i].po_sent + 1);
            if (sample)
                lsquic_malo_put(sample);
        }
        break;
    }
    elapsed = lsquic_time_now() - begin;

    /* Check that the timed work ran even when assertions are disabled. */
    if ((workload == SAMPLER_OFF && count != N_PACKETS)
        || (workload != SAMPLER_OFF && sampler.bws_total_sent != bytes)
        || (workload == SEND_LOSS && sampler.bws_total_lost != bytes)
        || (workload == SEND_ACK && sampler.bws_total_acked != bytes))
        abort();

    lsquic_bw_sampler_cleanup(&sampler);
    free(packets);
    return elapsed * 1000.0 / N_PACKETS;
}


int
main (void)
{
    lsquic_init_timers();
    printf("sampler_off %.2f\n", bench_sampler(SAMPLER_OFF));
    printf("send_only %.2f\n", bench_sampler(SEND_ONLY));
    printf("send_loss %.2f\n", bench_sampler(SEND_LOSS));
    printf("send_ack %.2f\n", bench_sampler(SEND_ACK));
    return 0;
}
