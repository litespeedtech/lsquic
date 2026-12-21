/* Copyright (c) 2026 LiteSpeed Technologies Inc.  See LICENSE. */
/* Mini connection Retry and failed-send handling */

#undef LSQUIC_TEST

#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/queue.h>
#include <stdio.h>
#include <stdlib.h>

#include "lsquic.h"
#include "lsquic_int_types.h"
#include "lsquic_types.h"
#include "lsquic_mm.h"
#include "lsquic_malo.h"
#include "lsquic_hash.h"
#include "lsquic_engine_public.h"
#include "lsquic_trechist.h"
#include "lsquic_conn.h"
#include "lsquic_enc_sess.h"
#include "lsquic_packet_common.h"
#include "lsquic_rtt.h"
#include "lsquic_mini_conn_ietf.h"
#include "lsquic_crand.h"
#include "lsquic_ev_log.h"
#include "lsquic_packet_in.h"
#include "lsquic_packet_out.h"
#include "lsquic_version.h"


extern const struct crypto_stream_if lsquic_mini_crypto_stream_if;


#define RECEIVED 1234567890


struct test_ctx
{
    struct lsquic_engine_public  tc_enpub;
    struct crand                 tc_crand;
    unsigned char                tc_data[1200];
};


static void
generate_scid (void *UNUSED_ctx, struct lsquic_conn *UNUSED_conn,
                                            uint8_t *scid, unsigned len)
{
    memset(scid, 0xCC, len);
}


/* A server mini connection created by a tokenless Initial packet: its
 * peer's address is not validated.
 */
static struct ietf_mini_conn *
new_mini_conn (struct test_ctx *ctx)
{
    lsquic_cid_t dcid = { .len = 8, .idbuf = { 1, 2, 3, 4, 5, 6, 7, 8, }, };
    struct lsquic_packet_in *packet_in;
    struct lsquic_conn *conn;
    struct ietf_mini_conn *mini_conn;

    memset(ctx, 0, sizeof(*ctx));
    lsquic_mm_init(&ctx->tc_enpub.enp_mm);
    lsquic_engine_init_settings(&ctx->tc_enpub.enp_settings, LSENG_SERVER);
    ctx->tc_enpub.enp_settings.es_ecn = 0;
    ctx->tc_enpub.enp_generate_scid = generate_scid;
    ctx->tc_enpub.enp_crand = &ctx->tc_crand;

    packet_in = lsquic_mm_get_packet_in(&ctx->tc_enpub.enp_mm);
    packet_in->pi_data = ctx->tc_data;
    packet_in->pi_data_sz = sizeof(ctx->tc_data);
    packet_in->pi_header_type = HETY_INITIAL;
    packet_in->pi_dcid = dcid;
    packet_in->pi_received = RECEIVED;

    conn = lsquic_mini_conn_ietf_new(&ctx->tc_enpub, packet_in, LSQVER_I001,
                                    1, NULL, sizeof(ctx->tc_data));
    assert(conn);
    lsquic_mm_put_packet_in(&ctx->tc_enpub.enp_mm, packet_in);
    mini_conn = (struct ietf_mini_conn *) conn;
    assert(!(mini_conn->imc_flags & IMC_ADDR_VALIDATED));

    /* Model the pending ACK for the first received Initial packet. */
    if (mini_conn->imc_flags & IMC_TRECHIST)
        assert(0 == lsquic_trechist_insert(
                    &mini_conn->imc_recvd_packnos.trechist.hist_masks[PNS_INIT],
                    mini_conn->imc_recvd_packnos.trechist.hist_elems, 0));
    else
        mini_conn->imc_recvd_packnos.bitmasks[PNS_INIT] = 1;
    mini_conn->imc_flags |= IMC_QUEUED_ACK_INIT;
    mini_conn->imc_largest_recvd[PNS_INIT] = RECEIVED;
    mini_conn->imc_bytes_in = sizeof(ctx->tc_data);
    return mini_conn;
}


static enum tick_st
tick (struct ietf_mini_conn *conn)
{
    return conn->imc_conn.cn_if->ci_tick(&conn->imc_conn, RECEIVED + 1000);
}


static void
destroy (struct test_ctx *ctx, struct ietf_mini_conn *conn)
{
    conn->imc_conn.cn_if->ci_destroy(&conn->imc_conn);
    lsquic_mm_cleanup(&ctx->tc_enpub.enp_mm);
}


/* No ClientHello has arrived: Retry, as before */
static void
test_no_chlo (void)
{
    struct test_ctx ctx;
    struct ietf_mini_conn *conn;

    conn = new_mini_conn(&ctx);
    assert(tick(conn) & TICK_RETRY);
    destroy(&ctx, conn);
}


/* The first of the ClientHello's packets has been read, and we know from
 * its length that more is due: wait for it, and send nothing meanwhile.
 */
static void
test_chlo_partly_read (int srej)
{
    static const unsigned read_offsets[] = { 1100, 1700, 1701, 1702, 1703, };
    struct test_ctx ctx;
    struct ietf_mini_conn *conn;
    enum tick_st tick_st;
    unsigned i;

    conn = new_mini_conn(&ctx);
    ctx.tc_enpub.enp_settings.es_support_srej = srej;
    conn->imc_ch_len = 1700;
    for (i = 0; i < sizeof(read_offsets) / sizeof(read_offsets[0]); ++i)
    {
        conn->imc_streams[ENC_LEV_INIT].mcs_read_off = read_offsets[i];
        tick_st = tick(conn);
        assert(!(tick_st & (TICK_RETRY|TICK_CLOSE|TICK_SEND)));
        assert(conn->imc_flags & IMC_QUEUED_ACK_INIT);
        assert(TAILQ_EMPTY(&conn->imc_packets_out));
    }

    /* The remaining bytes and transport parameters arrive on a later tick. */
    conn->imc_streams[ENC_LEV_INIT].mcs_read_off = 1704;
    conn->imc_flags |= IMC_HAVE_TP;
    tick_st = tick(conn);
    assert(tick_st & TICK_SEND);
    assert(!(tick_st & (TICK_RETRY|TICK_CLOSE)));
    assert(!(conn->imc_flags & IMC_QUEUED_ACK_INIT));
    destroy(&ctx, conn);
}


/* A later piece of the ClientHello arrived first and is stashed: wait */
static void
test_chlo_stashed (int srej)
{
    struct test_ctx ctx;
    struct ietf_mini_conn *conn;
    struct stream_frame frame;
    enum tick_st tick_st;

    conn = new_mini_conn(&ctx);
    ctx.tc_enpub.enp_settings.es_support_srej = srej;
    memset(&frame, 0, sizeof(frame));
    TAILQ_INSERT_TAIL(&conn->imc_crypto_frames, &frame, next_frame);
    tick_st = tick(conn);
    assert(!(tick_st & (TICK_RETRY|TICK_CLOSE|TICK_SEND)));
    assert(conn->imc_flags & IMC_QUEUED_ACK_INIT);
    assert(TAILQ_EMPTY(&conn->imc_packets_out));
    TAILQ_REMOVE(&conn->imc_crypto_frames, &frame, next_frame);

    conn->imc_ch_len = 1700;
    conn->imc_streams[ENC_LEV_INIT].mcs_read_off = 1704;
    conn->imc_flags |= IMC_HAVE_TP;
    tick_st = tick(conn);
    assert(tick_st & TICK_SEND);
    assert(!(tick_st & (TICK_RETRY|TICK_CLOSE)));
    destroy(&ctx, conn);
}


struct read_ctx
{
    unsigned char   rc_buf[16];
    size_t          rc_len;
    size_t          rc_limit;
};


static size_t
collect_bytes (void *ctx, const unsigned char *buf, size_t len, int fin)
{
    struct read_ctx *reader = ctx;

    assert(!fin);
    if (len > reader->rc_limit - reader->rc_len)
        len = reader->rc_limit - reader->rc_len;
    memcpy(reader->rc_buf + reader->rc_len, buf, len);
    reader->rc_len += len;
    return len;
}


static void
stash_frame (struct ietf_mini_conn *conn, struct lsquic_packet_in *packet,
        enum enc_level level, const unsigned char *data, unsigned off,
        unsigned size)
{
    struct stream_frame *frame;

    frame = lsquic_malo_get(conn->imc_enpub->enp_mm.malo.stream_frame);
    assert(frame);
    memset(frame, 0, sizeof(*frame));
    frame->stream_id = level;
    frame->packet_in = lsquic_packet_in_get(packet);
    frame->data_frame.df_data = data;
    frame->data_frame.df_offset = off;
    frame->data_frame.df_size = size;
    TAILQ_INSERT_TAIL(&conn->imc_crypto_frames, frame, next_frame);
    ++conn->imc_n_crypto_frames;
    conn->imc_crypto_frames_sz += size;
}


static void
test_overlapping_reads (void)
{
    static const unsigned char chlo[] = {
        1, 0, 0, 8, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h',
    };
    static const unsigned char hsk[] = { 'x', 'y' };
    struct lsquic_packet_in packet = { .pi_refcnt = 1 };
    struct stream_frame incoming = { .data_frame = {
        .df_data = chlo, .df_size = 2,
    } };
    struct read_ctx reader = { .rc_limit = sizeof(reader.rc_buf) };
    struct ietf_mini_conn *conn;
    struct mini_crypto_stream *init;
    struct test_ctx ctx;
    enum tick_st tick_st;

    conn = new_mini_conn(&ctx);
    init = &conn->imc_streams[ENC_LEV_INIT];
    conn->imc_last_in.enc_level = ENC_LEV_INIT;
    conn->imc_last_in.frame = &incoming;
    assert(2 == lsquic_mini_crypto_stream_if.csi_readf(init, collect_bytes,
                                                                    &reader));

    stash_frame(conn, &packet, ENC_LEV_INIT, chlo + 3, 3, 2);
    stash_frame(conn, &packet, ENC_LEV_INIT, chlo + 7, 7, 5);
    stash_frame(conn, &packet, ENC_LEV_HSK, hsk, 0, 2);

    /* A short read of the incoming overlap finishes the ClientHello header
     * and covers the first stashed Initial.  The Handshake stash survives.
     */
    incoming.data_frame = (struct data_frame) {
        .df_offset = 1, .df_data = chlo + 1, .df_size = 8,
    };
    conn->imc_last_in.frame = &incoming;
    reader.rc_limit = 5;
    assert(3 == lsquic_mini_crypto_stream_if.csi_readf(init, collect_bytes,
                                                                    &reader));
    assert(init->mcs_read_off == 5 && DF_ROFF(&incoming) == 5);
    assert(conn->imc_ch_len == 8 && !(conn->imc_flags & IMC_ERROR));
    assert(conn->imc_n_crypto_frames == 2 && conn->imc_crypto_frames_sz == 7);
    assert(packet.pi_refcnt == 3);
    tick_st = tick(conn);
    assert(!(tick_st & (TICK_RETRY|TICK_CLOSE|TICK_SEND)));
    assert(conn->imc_flags & IMC_QUEUED_ACK_INIT);

    /* Resume the short read, then take the tail of the stashed overlap. */
    reader.rc_limit = sizeof(reader.rc_buf);
    assert(7 == lsquic_mini_crypto_stream_if.csi_readf(init, collect_bytes,
                                                                    &reader));
    assert(init->mcs_read_off == sizeof(chlo) && reader.rc_len == sizeof(chlo));
    assert(0 == memcmp(reader.rc_buf, chlo, sizeof(chlo)));
    assert(conn->imc_n_crypto_frames == 1 && conn->imc_crypto_frames_sz == 2);
    assert(packet.pi_refcnt == 2);

    /* Leave a gap on Initial and read from the independent Handshake level. */
    stash_frame(conn, &packet, ENC_LEV_INIT, chlo, sizeof(chlo) + 1, 1);
    assert(-1 == lsquic_mini_crypto_stream_if.csi_readf(init, collect_bytes,
                                                                    &reader));
    assert(errno == EWOULDBLOCK && init->mcs_read_off == sizeof(chlo));
    reader.rc_len = 0;
    assert(2 == lsquic_mini_crypto_stream_if.csi_readf(
            &conn->imc_streams[ENC_LEV_HSK], collect_bytes, &reader));
    assert(0 == memcmp(reader.rc_buf, hsk, sizeof(hsk)));
    assert(conn->imc_n_crypto_frames == 1 && conn->imc_crypto_frames_sz == 1);
    conn->imc_flags |= IMC_HAVE_TP;
    assert(tick(conn) & TICK_SEND);
    destroy(&ctx, conn);
    assert(packet.pi_refcnt == 1);
}


/* With stateless retries off, there is no Retry in any case */
static void
test_srej_off (void)
{
    struct test_ctx ctx;
    struct ietf_mini_conn *conn;
    struct lsquic_packet_out *ack;
    enum tick_st tick_st;

    conn = new_mini_conn(&ctx);
    ctx.tc_enpub.enp_settings.es_support_srej = 0;
    ctx.tc_enpub.enp_settings.es_ecn = 1;
    tick_st = tick(conn);
    assert(tick_st & TICK_SEND);
    assert(!(tick_st & (TICK_RETRY|TICK_CLOSE)));
    ack = TAILQ_FIRST(&conn->imc_packets_out);
    assert(ack && lsquic_packet_out_pns(ack) == PNS_INIT);
    assert(lsquic_packet_out_ecn(ack) == ECN_ECT0);
    destroy(&ctx, conn);
}


static void *
allocate_ciphertext (void *UNUSED_ctx, void *UNUSED_peer,
                lsquic_conn_ctx_t *UNUSED_conn_ctx, unsigned short size,
                char UNUSED_ipv6)
{
    return malloc(size);
}


static void
free_ciphertext (void *UNUSED_ctx, void *UNUSED_peer, void *buf,
                                                            char UNUSED_ipv6)
{
    free(buf);
}


static void
test_unsent_initial (void)
{
    static const struct lsquic_packout_mem_if pmi = {
        .pmi_allocate = allocate_ciphertext,
        .pmi_release = free_ciphertext,
        .pmi_return = free_ciphertext,
    };
    struct test_ctx ctx;
    struct ietf_mini_conn *mini;
    struct lsquic_conn *conn;
    struct lsquic_packet_out *ack, *close;
    unsigned char saved[128];
    unsigned size;

    mini = new_mini_conn(&ctx);
    conn = &mini->imc_conn;
    ctx.tc_enpub.enp_settings.es_support_srej = 0;
    ctx.tc_enpub.enp_pmi = &pmi;
    assert(tick(mini) & TICK_SEND);
    ack = conn->cn_if->ci_next_packet_to_send(conn, NULL);
    assert(ack && ack->po_frame_types == QUIC_FTBIT_ACK);
    assert(ENCPA_OK == conn->cn_esf_c->esf_encrypt_packet(conn->cn_enc_session,
                                                    &ctx.tc_enpub, conn, ack));
    size = ack->po_enc_data_sz;
    assert(size <= sizeof(saved));
    memcpy(saved, ack->po_enc_data, size);
    conn->cn_if->ci_packet_not_sent(conn, ack);
    assert(!(ack->po_flags & PO_SENT));
    assert(mini->imc_bytes_out == 0);

    conn->cn_if->ci_abort_error(conn, 0, 1, "closing");
    assert(tick(mini) & TICK_CLOSE);
    assert(ack == conn->cn_if->ci_next_packet_to_send(conn, NULL));
    assert(ack->po_flags & PO_ENCRYPTED);
    assert(ack->po_frame_types == QUIC_FTBIT_ACK);
    assert(ack->po_data_sz == ack->po_regen_sz);
    assert(ack->po_enc_data_sz == size);
    assert(0 == memcmp(ack->po_enc_data, saved, size));
    close = conn->cn_if->ci_next_packet_to_send(conn, NULL);
    assert(close && close != ack);
    assert(close->po_frame_types == QUIC_FTBIT_CONNECTION_CLOSE);
    assert(close->po_header_type == ack->po_header_type);
    destroy(&ctx, mini);
}


int
main (void)
{
    int srej;

    test_no_chlo();
    for (srej = 0; srej <= 1; ++srej)
    {
        test_chlo_partly_read(srej);
        test_chlo_stashed(srej);
    }
    test_overlapping_reads();
    test_srej_off();
    test_unsent_initial();
    return 0;
}
