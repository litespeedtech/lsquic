/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
/*
 * lsquic_hspack_valid.c -- Handshake packet validator.
 *
 * We want to eliminate invalid packets as soon as we read them in and not
 * feed them to lsquic engine if we can avoid it.  The handshake packet
 * possesses several characteristics which make it possible to detect
 * garbage packets.
 */


#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_ietf.h"
#include "lsquic_packet_in.h"
#include "lsquic_parse_common.h"


int
lsquic_is_valid_hs_packet (struct lsquic_engine *UNUSED_engine,
                                    const unsigned char *buf, size_t bufsz)
{
    struct lsquic_packet_in packet_in = { 0 };
    struct packin_parse_state state;

    packet_in.pi_data = (unsigned char *) buf;
    return bufsz >= IQUIC_MIN_INIT_PACKET_SZ && (buf[0] & 0x80)
        && 0 == lsquic_ietf_v1_parse_packet_in_long_begin(&packet_in, bufsz,
                                                                1, 0, &state)
        && packet_in.pi_header_type == HETY_INITIAL;
}
