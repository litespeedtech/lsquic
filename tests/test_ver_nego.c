/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <string.h>
#include <sys/queue.h>
#ifdef WIN32
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/uio.h>
#endif

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_in.h"
#include "lsquic_parse_common.h"
#include "lsquic_version.h"


static void
test_removed_draft (void)
{
    static const unsigned char tag[] = { 0xFF, 0, 0, 27 };
    const char *const *alpn;
    uint32_t ver_tag;

    memcpy(&ver_tag, tag, sizeof(ver_tag));
    assert(lsquic_tag2ver(ver_tag) == (enum lsquic_version) -1);
    assert(lsquic_tag2ver_fast(tag) == N_LSQVER);
    assert(lsquic_str2ver("FF00001B", 8) == (enum lsquic_version) -1);
    assert(lsquic_str2ver("h3-27", 5) == (enum lsquic_version) -1);
    assert(lsquic_alpn2ver("h3-27", 5) == (enum lsquic_version) -1);
    for (alpn = lsquic_get_h3_alpns(LSQUIC_SUPPORTED_VERSIONS); *alpn; ++alpn)
        assert(strcmp(*alpn, "h3-27") != 0);
    assert(lsquic_alpn2ver("h3-29", 5) == LSQVER_ID29);
}


static void
test_negotiation (void)
{
    lsquic_cid_t dcid = { .len = 0 }, scid = { .len = MAX_CID_LEN };
    unsigned char buf[7 + MAX_CID_LEN + 12];
    struct lsquic_packet_in packet = { 0 };
    struct packin_parse_state state;
    struct ver_iter iter;
    lsquic_ver_tag_t tag;
    enum lsquic_version ver;
    int ok;

    assert(lsquic_ietf_v1_gen_ver_nego_pkt(buf, sizeof(buf) - 1,
                            &scid, &dcid, LSQUIC_DF_VERSIONS, 0) < 0);
    assert(lsquic_ietf_v1_gen_ver_nego_pkt(buf, sizeof(buf),
                            &scid, &dcid, 1 << N_LSQVER, 0) < 0);
    assert(sizeof(buf) == lsquic_ietf_v1_gen_ver_nego_pkt(buf, sizeof(buf),
                                &scid, &dcid, LSQUIC_DF_VERSIONS, 0));
    packet.pi_data = buf;
    assert(lsquic_parse_packet_in_begin(&packet, sizeof(buf) - 1,
                                                        0, 0, &state) < 0);
    assert(0 == lsquic_parse_packet_in_begin(&packet, sizeof(buf),
                                                        0, 0, &state));
    assert(lsquic_packet_in_is_verneg(&packet));
    assert(!packet.pi_dcid.len && packet.pi_scid_len == MAX_CID_LEN);
    ver = 0;
    for (ok = lsquic_packet_in_ver_first(&packet, &iter, &tag); ok;
                                ok = lsquic_packet_in_ver_next(&iter, &tag))
    {
        assert(lsquic_tag2ver(tag) == ver);
        ++ver;
    }
    assert(ver == LSQVER_RESVED);
}


static int
packets_out (void *ctx, const struct lsquic_out_spec *specs, unsigned count)
{
    unsigned *responses = ctx;
    struct lsquic_packet_in packet = { 0 };
    struct packin_parse_state state;

    assert(count == 1 && specs->iovlen == 1);
    packet.pi_data = specs->iov->iov_base;
    assert(0 == lsquic_parse_packet_in_begin(&packet, specs->iov->iov_len,
                                                            0, 0, &state));
    assert(lsquic_packet_in_is_verneg(&packet));
    assert(!packet.pi_dcid.len && packet.pi_scid_len == 8);
    ++*responses;
    return count;
}


static void
test_unknown_version (void)
{
    unsigned char buf[1200] = {
        0xC0, 0x12, 0x34, 0x56, 0x78, 8, 1, 2, 3, 4, 5, 6, 7, 8,
        0, 0, 0x44, 0x9E,
    };
    static const struct lsquic_stream_if stream_if = { 0 };
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = 1 };
    struct sockaddr_in peer = { .sin_family = AF_INET, .sin_port = 2 };
    unsigned responses = 0;
    struct lsquic_engine_api api = {
        .ea_stream_if = &stream_if,
        .ea_packets_out = packets_out,
        .ea_packets_out_ctx = &responses,
    };
    lsquic_engine_t *engine;

    assert(0 == lsquic_global_init(LSQUIC_GLOBAL_SERVER));
    engine = lsquic_engine_new(LSENG_SERVER, &api);
    assert(engine);
    lsquic_engine_packet_in(engine, buf, sizeof(buf),
                    (struct sockaddr *) &local, (struct sockaddr *) &peer,
                    NULL, 0);
    lsquic_engine_process_conns(engine);
    assert(responses == 1);
    lsquic_engine_destroy(engine);
    lsquic_global_cleanup();
}


int
main (void)
{
    static const char *const retired[] = { "Q043", "Q046", "Q050" };
    unsigned i;
    uint32_t tag;
    char alpn[] = "h3-Q000";

    test_removed_draft();
    for (i = 0; i < sizeof(retired) / sizeof(retired[0]); ++i)
    {
        memcpy(&tag, retired[i], 4);
        assert(lsquic_tag2ver(tag) == (enum lsquic_version) -1);
        assert(lsquic_tag2ver_fast((const unsigned char *) retired[i])
                                                                == N_LSQVER);
        assert(lsquic_str2ver(retired[i], 4) == (enum lsquic_version) -1);
        memcpy(alpn + 3, retired[i], 4);
        assert(lsquic_alpn2ver(alpn, 7) == (enum lsquic_version) -1);
    }
    test_negotiation();
    test_unknown_version();
    return 0;
}
