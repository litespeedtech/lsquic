/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */

/* Measure packet field access in ns/packet. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_out.h"
#include "lsquic_util.h"


enum { N_PACKETS = 32768, N_ROUNDS = 256, N_OPS = N_PACKETS * N_ROUNDS };


static volatile uint64_t bench_sink;


static void
prep_packet (struct lsquic_packet_out *packet_out, unsigned i)
{
    packet_out->po_flags = PO_SENT_SZ|PO_HELLO;
    packet_out->po_header_type = HETY_SHORT;
    packet_out->po_dcid_len = 8;
    packet_out->po_sent_sz = 1200;
    packet_out->po_packno = i + 1;

    lsquic_packet_out_set_packno_bits(packet_out, (enum packno_bits) (i & 3));
    lsquic_packet_out_set_pns(packet_out, (enum packnum_space) (i % N_PNS));
    lsquic_packet_out_set_ecn(packet_out, i & 3);
    lsquic_packet_out_set_enc_level(packet_out, i & 3);
    lsquic_packet_out_set_kp(packet_out, i & 1);
    lsquic_packet_out_set_spin_bit(packet_out, (i >> 1) & 1);
    lsquic_packet_out_set_ipv6(packet_out, (i >> 2) & 1);
}


static struct lsquic_packet_out *
make_packets (void)
{
    struct lsquic_packet_out *packets;
    unsigned i;

    packets = calloc(N_PACKETS, sizeof(*packets));
    if (!packets)
        abort();

    for (i = 0; i < N_PACKETS; ++i)
        prep_packet(&packets[i], i);

    return packets;
}


static unsigned *
make_order (void)
{
    unsigned *order;
    unsigned i, j, tmp;
    uint32_t x;

    order = malloc(N_PACKETS * sizeof(*order));
    if (!order)
        abort();

    for (i = 0; i < N_PACKETS; ++i)
        order[i] = i;

    /* Use the same shuffled order for each run. */
    x = 0x9E3779B9u;
    for (i = N_PACKETS - 1; i > 0; --i)
    {
        x = x * 1664525u + 1013904223u;
        j = ((uint64_t) x * (i + 1)) >> 32;
        tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }

    return order;
}


static uint64_t
checksum_packets (const struct lsquic_packet_out *packets)
{
    uint64_t sum;
    unsigned i;

    sum = 0;
    for (i = 0; i < N_PACKETS; ++i)
    {
        sum += lsquic_packet_out_packno_bits(&packets[i]);
        sum += lsquic_packet_out_pns(&packets[i]) << 2;
        sum += lsquic_packet_out_ecn(&packets[i]) << 4;
        sum += lsquic_packet_out_enc_level(&packets[i]) << 6;
        sum += lsquic_packet_out_kp(&packets[i]) << 8;
        sum += lsquic_packet_out_spin_bit(&packets[i]) << 9;
        sum += lsquic_packet_out_ipv6(&packets[i]) << 10;
    }

    return sum;
}


static double
bench_read_hot_fields (const struct lsquic_packet_out *packets,
                                                        const unsigned *order)
{
    lsquic_time_t begin, elapsed;
    uint64_t sum;
    unsigned round, i;
    const struct lsquic_packet_out *packet_out;

    sum = 0;
    begin = lsquic_time_now();
    for (round = 0; round < N_ROUNDS; ++round)
        for (i = 0; i < N_PACKETS; ++i)
        {
            packet_out = &packets[order[i]];
            sum += lsquic_packet_out_packno_bits(packet_out);
            sum += lsquic_packet_out_pns(packet_out);
            sum += lsquic_packet_out_ecn(packet_out);
            sum += lsquic_packet_out_enc_level(packet_out);
            sum += lsquic_packet_out_kp(packet_out);
            sum += lsquic_packet_out_spin_bit(packet_out);
            sum += lsquic_packet_out_ipv6(packet_out);
        }
    elapsed = lsquic_time_now() - begin;
    bench_sink = sum;

    return elapsed * 1000.0 / N_OPS;
}


static double
bench_rewrite_hot_fields (struct lsquic_packet_out *packets,
                                                        const unsigned *order)
{
    lsquic_time_t begin, elapsed;
    unsigned round, i, idx, v;

    begin = lsquic_time_now();
    for (round = 0; round < N_ROUNDS; ++round)
        for (i = 0; i < N_PACKETS; ++i)
        {
            idx = order[i];
            v = idx + round;
            lsquic_packet_out_set_packno_bits(&packets[idx],
                                                    (enum packno_bits) (v & 3));
            lsquic_packet_out_set_pns(&packets[idx],
                                            (enum packnum_space) (v % N_PNS));
            lsquic_packet_out_set_ecn(&packets[idx], v & 3);
            lsquic_packet_out_set_enc_level(&packets[idx], (v >> 1) & 3);
            lsquic_packet_out_set_kp(&packets[idx], (v >> 2) & 1);
            lsquic_packet_out_set_spin_bit(&packets[idx], (v >> 3) & 1);
            lsquic_packet_out_set_ipv6(&packets[idx], (v >> 4) & 1);
        }
    elapsed = lsquic_time_now() - begin;
    bench_sink = checksum_packets(packets);

    return elapsed * 1000.0 / N_OPS;
}


static double
bench_short_header_update (struct lsquic_packet_out *packets,
                                                        const unsigned *order)
{
    lsquic_time_t begin, elapsed;
    unsigned round, i, idx, v;

    begin = lsquic_time_now();
    for (round = 0; round < N_ROUNDS; ++round)
        for (i = 0; i < N_PACKETS; ++i)
        {
            idx = order[i];
            v = idx + round;
            lsquic_packet_out_set_ecn(&packets[idx], v & 3);
            lsquic_packet_out_set_kp(&packets[idx], (v >> 1) & 1);
            lsquic_packet_out_set_spin_bit(&packets[idx], (v >> 2) & 1);
        }
    elapsed = lsquic_time_now() - begin;
    bench_sink = checksum_packets(packets);

    return elapsed * 1000.0 / N_OPS;
}


static double
bench_direct_flag_control (const struct lsquic_packet_out *packets)
{
    lsquic_time_t begin, elapsed;
    uint64_t sum;
    unsigned round, i;

    sum = 0;
    begin = lsquic_time_now();
    for (round = 0; round < N_ROUNDS; ++round)
        for (i = 0; i < N_PACKETS; ++i)
            sum += packets[i].po_flags + packets[i].po_lflags;
    elapsed = lsquic_time_now() - begin;
    bench_sink = sum;

    return elapsed * 1000.0 / N_OPS;
}


int
main (void)
{
    struct lsquic_packet_out *packets;
    unsigned *order;

    lsquic_init_timers();
    packets = make_packets();
    order = make_order();

    printf("direct_flag_control %.2f\n", bench_direct_flag_control(packets));
    printf("read_hot_fields %.2f\n", bench_read_hot_fields(packets, order));
    printf("rewrite_hot_fields %.2f\n",
                                    bench_rewrite_hot_fields(packets, order));
    printf("short_header_update %.2f\n",
                                    bench_short_header_update(packets, order));

    free(order);
    free(packets);
    return 0;
}
