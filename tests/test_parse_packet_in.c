/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <string.h>
#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_in.h"
#include "lsquic_parse_common.h"
#include "lsquic_version.h"


static int
parse (struct lsquic_packet_in *packet, unsigned char *buf, size_t len,
                                                            unsigned cid_len)
{
    struct packin_parse_state state;

    memset(packet, 0, sizeof(*packet));
    packet->pi_data = buf;
    return lsquic_parse_packet_in_begin(packet, len, 1, cid_len, &state);
}


static void
test_initial (enum lsquic_version version)
{
    unsigned char buf[1200] = {
        0xC0, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 4,
    };
    struct lsquic_packet_in packet;
    lsquic_cid_t cid;
    uint8_t len;
    unsigned i;
    uint32_t tag = lsquic_ver2tag(version);

    memcpy(buf + 1, &tag, 4);
    if (version == LSQVER_I002)
        buf[0] = 0xD0;
    for (i = 0; i < 21; ++i)
        assert(parse(&packet, buf, i, 8) < 0);
    assert(!lsquic_is_valid_hs_packet(NULL, buf, sizeof(buf) - 1));
    assert(lsquic_is_valid_hs_packet(NULL, buf, sizeof(buf)));
    assert(0 == parse(&packet, buf, sizeof(buf), 8));
    assert(packet.pi_version == version);
    assert(packet.pi_header_type == HETY_INITIAL);
    assert(packet.pi_data_sz == 21 && packet.pi_header_sz == 17);
    assert(packet.pi_scid_len == 0 && packet.pi_dcid.len == 8);
    assert(0 == lsquic_cid_from_packet(buf, sizeof(buf), &cid));
    assert(LSQUIC_CIDS_EQ(&cid, &packet.pi_dcid));
    assert(6 == lsquic_dcid_from_packet(buf, sizeof(buf), 0, &len));
    assert(len == 8);
    assert(lsquic_dcid_from_packet(buf, 14, 8, &len) < 0);
    buf[16] = 5;
    assert(parse(&packet, buf, 21, 8) < 0);
    buf[15] = 0xFF;
    assert(!lsquic_is_valid_hs_packet(NULL, buf, sizeof(buf)));
    buf[14] = MAX_CID_LEN + 1;
    assert(parse(&packet, buf, sizeof(buf), 8) < 0);
    buf[5] = MAX_CID_LEN + 1;
    assert(lsquic_dcid_from_packet(buf, sizeof(buf), 0, &len) < 0);
    assert(parse(&packet, buf, sizeof(buf), 8) < 0);
}


int
main (void)
{
    unsigned char buf[1 + MAX_CID_LEN] = { 0x40 };
    struct lsquic_packet_in packet;
    enum lsquic_version version;
    unsigned i;
    uint8_t len;

    for (version = 0; version < LSQVER_RESVED; ++version)
        test_initial(version);
    for (i = 0; i <= MAX_CID_LEN; ++i)
    {
        assert(parse(&packet, buf, i, i) < 0);
        assert(0 == parse(&packet, buf, i + 1, i));
        assert(packet.pi_dcid.len == i && packet.pi_header_sz == i + 1);
        assert(packet.pi_version == N_LSQVER);
        assert(1 == lsquic_dcid_from_packet(buf, i + 1, i, &len));
        assert(len == i);
        assert(lsquic_dcid_from_packet(buf, i, i, &len) < 0);
    }
    buf[0] = 0x09;
    assert(parse(&packet, buf, sizeof(buf), 8) < 0);
    assert(lsquic_dcid_from_packet(buf, sizeof(buf), 8, &len) < 0);
    return 0;
}
