/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
/* Test the SETTINGS frame that the HTTP/3 control stream writer generates */

#include <assert.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_types.h"
#include "lsquic_int_types.h"
#include "lsquic_varint.h"
#include "lsquic_hq.h"
#include "lsquic_frab_list.h"
#include "lsquic_hcso_writer.h"

#define IS_RESERVED(id) ((id) >= 0x21 && ((id) - 0x21) % 0x1F == 0)

static uint64_t
read_vint (const unsigned char **p, const unsigned char *end)
{
    uint64_t val;
    int r;

    r = vint_read(*p, end, &val);
    assert(r > 0);
    *p += r;
    return val;
}


/* [RFC 9114], Section 7.2.4.1: one reserved setting is included */
static void
test_settings_grease (unsigned char grease)
{
    struct hcso_writer writer;
    unsigned char buf[0x100];
    const unsigned char *p, *end;
    uint64_t id, val, frame_sz;
    unsigned n_reserved, n_known;
    size_t sz;
    int s;

    memset(&writer, 0, sizeof(writer));
    lsquic_frab_list_init(&writer.how_fral, 0x100, NULL, NULL, NULL);
    /* The stream type is always written first.  The list is not empty and
     * the writer does not use the stream.
     */
    s = lsquic_frab_list_write(&writer.how_fral,
                                (unsigned char []) { HQUST_CONTROL }, 1);
    assert(0 == s);

    s = lsquic_hcso_write_settings(&writer, 0x1000, 0x2000, 100, grease, 1
#if LSQUIC_WEBTRANSPORT_SERVER_SUPPORT
                                                                    , 0, 0
#endif
                                                                    );
    assert(0 == s);

    sz = lsquic_frab_list_read(&writer.how_fral, buf, sizeof(buf));
    assert(sz > 3 && sz < sizeof(buf));
    p = buf;
    end = buf + sz;
    assert(HQUST_CONTROL == *p++);
    assert(HQFT_SETTINGS == *p++);
    frame_sz = read_vint(&p, end);
    assert(frame_sz == (uint64_t) (end - p));

    n_reserved = 0;
    n_known = 0;
    while (p < end)
    {
        id = read_vint(&p, end);
        val = read_vint(&p, end);
        if (IS_RESERVED(id))
        {
            ++n_reserved;
            assert(id == 0x1F * (uint64_t) (grease & 0xF) + 0x21);
            assert(val == (uint64_t) (grease >> 4));
        }
        else
        {
            ++n_known;
            switch (id)
            {
            case HQSID_MAX_HEADER_LIST_SIZE:
                assert(0x1000 == val);
                break;
            case HQSID_QPACK_MAX_TABLE_CAPACITY:
                assert(0x2000 == val);
                break;
            case HQSID_QPACK_BLOCKED_STREAMS:
                assert(100 == val);
                break;
            default:
                assert(0);
                break;
            }
        }
    }
    assert(1 == n_reserved);
    assert(3 == n_known);

    lsquic_frab_list_cleanup(&writer.how_fral);
}


int
main (void)
{
    unsigned grease;

    for (grease = 0; grease <= 0xFF; ++grease)
        test_settings_grease(grease);

    return 0;
}
