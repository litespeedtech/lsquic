/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef WIN32
#include <sys/time.h>
#endif
#include <sys/queue.h>

#include "lsquic_types.h"
#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_out.h"
#include "lsquic_hash.h"
#include "lsquic_conn.h"
#include "lsquic_parse.h"
#include "lsquic_enc_sess.h"


static void
test_packet_size (enum lsquic_version version, int server)
{
    struct lsquic_conn conn = LSCONN_INITIALIZER_CIDLEN(conn, 8);
    struct network_path path = { .np_dcid.len = 8 };
    struct lsquic_packet_out packet = {
        .po_flags = PO_CONN_ID,
        .po_path = &path,
        .po_header_type = HETY_SHORT,
        .po_data_sz = 100,
        .po_packno = 0x12345678,
    };
    enum packno_bits bits;
    unsigned char buf[128];
    unsigned i, off, len;
    int header_sz;

    conn.cn_version = version;
    conn.cn_pf = select_pf_by_ver(version);
    conn.cn_esf_c = select_esf_common_by_ver(version);
    conn.cn_flags = LSCONN_HANDSHAKE_DONE;
    if (server)
        conn.cn_flags |= LSCONN_SERVER;

    for (i = 0; i < 2; ++i)
    {
        if (i)
        {
            packet.po_header_type = HETY_INITIAL;
            packet.po_flags |= PO_LONGHEAD;
        }

        for (bits = PACKNO_BITS_0; bits <= PACKNO_BITS_3; ++bits)
        {
            lsquic_packet_out_set_packno_bits(&packet, bits);
            header_sz = conn.cn_pf->pf_gen_reg_pkt_header(&conn, &packet,
                                                buf, sizeof(buf), &off, &len);
            assert(header_sz > 0 && (unsigned) header_sz == off + len);
            assert(len == 1u + bits);
            assert(buf[header_sz - 1] == 0x78);
            if (i)
            {
                assert(off == 26);
                if (version == LSQVER_I002)
                    assert(buf[0] == (0xD0 | bits));
                else
                    assert(buf[0] == (0xC0 | bits));
            }
            else
            {
                assert(off == 9);
                assert(buf[0] == (0x40 | bits));
            }
            assert(conn.cn_pf->pf_gen_reg_pkt_header(&conn, &packet, buf,
                                            header_sz - 1, &off, &len) < 0);
            assert(conn.cn_pf->pf_packout_size(&conn, &packet)
                == header_sz + packet.po_data_sz + conn.cn_esf_c->esf_tag_len);
        }
    }
}


int
main (void)
{
    enum lsquic_version version;

    for (version = 0; version < LSQVER_RESVED; ++version)
    {
        test_packet_size(version, 0);
        test_packet_size(version, 1);
    }
    return 0;
}
