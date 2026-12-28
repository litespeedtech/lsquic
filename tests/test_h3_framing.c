/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
/*
 * test_h3_framing.c -- test generation of H3 frames
 */

#include <assert.h>
#include <stdarg.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/types.h>
#include <fcntl.h>
#include <limits.h>
#ifndef WIN32
#include <unistd.h>
#else
#include <getopt.h>
#endif

#include "lsquic.h"

#include "lsquic_packet_common.h"
#include "lsquic_packet_ietf.h"
#include "lsquic_alarmset.h"
#include "lsquic_packet_in.h"
#include "lsquic_conn_flow.h"
#include "lsquic_rtt.h"
#include "lsquic_sfcw.h"
#include "lsquic_varint.h"
#include "lsquic_hq.h"
#include "lsquic_headers.h"
#include "lsquic_hash.h"
#include "lsquic_stream.h"
#include "lsquic_types.h"
#include "lsquic_malo.h"
#include "lsquic_mm.h"
#include "lsquic_conn_public.h"
#include "lsquic_logger.h"
#include "lsquic_parse.h"
#include "lsquic_conn.h"
#include "lsquic_engine_public.h"
#include "lsquic_cubic.h"
#include "lsquic_pacer.h"
#include "lsquic_senhist.h"
#include "lsquic_bw_sampler.h"
#include "lsquic_minmax.h"
#include "lsquic_bbr.h"
#include "lsquic_bbr3.h"
#include "lsquic_send_ctl.h"
#include "lsquic_ver_neg.h"
#include "lsquic_packet_out.h"
#include "lsquic_enc_sess.h"
#include "lsqpack.h"
#include "lsxpack_header.h"
#include "lsquic_frab_list.h"
#include "lsquic_qenc_hdl.h"
#include "lsquic_http1x_if.h"
#include "lsquic_qdec_hdl.h"
#include "lsquic_varint.h"
#include "lsquic_hq.h"
#include "lsquic_data_in_if.h"

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

static const struct parse_funcs *g_pf = select_pf_by_ver(LSQVER_I001);

struct test_ctl_settings
{
    int     tcs_schedule_stream_packets_immediately;
    int     tcs_have_delayed_packets;
    unsigned    tcs_can_send;
    enum buf_packet_type
            tcs_bp_type;
    enum packno_bits
            tcs_guess_packno_bits,
            tcs_calc_packno_bits;
};


static struct test_ctl_settings g_ctl_settings;


static void
init_buf (void *buf, size_t sz);


/* Set values to default */
static void
init_test_ctl_settings (struct test_ctl_settings *settings)
{
    settings->tcs_schedule_stream_packets_immediately   = 1;
    settings->tcs_have_delayed_packets                  = 0;
    settings->tcs_can_send                              = UINT_MAX;
    settings->tcs_bp_type                               = BPT_HIGHEST_PRIO;
    settings->tcs_guess_packno_bits                     = PACKNO_BITS_1;
    settings->tcs_calc_packno_bits                      = PACKNO_BITS_1;
}


enum packno_bits
lsquic_send_ctl_calc_packno_bits (struct lsquic_send_ctl *ctl)
{
    return g_ctl_settings.tcs_calc_packno_bits;
}


int
lsquic_send_ctl_schedule_stream_packets_immediately (struct lsquic_send_ctl *ctl)
{
    return g_ctl_settings.tcs_schedule_stream_packets_immediately;
}


int
lsquic_send_ctl_have_delayed_packets (const struct lsquic_send_ctl *ctl)
{
    return g_ctl_settings.tcs_have_delayed_packets;
}


int
lsquic_send_ctl_can_send (struct lsquic_send_ctl *ctl)
{
    return ctl->sc_n_scheduled < g_ctl_settings.tcs_can_send;
}


enum packno_bits
lsquic_send_ctl_guess_packno_bits (struct lsquic_send_ctl *ctl)
{
    return g_ctl_settings.tcs_guess_packno_bits;
}


enum buf_packet_type
lsquic_send_ctl_determine_bpt (struct lsquic_send_ctl *ctl,
                                        const struct lsquic_stream *stream)
{
    return g_ctl_settings.tcs_bp_type;
}


/* This function is only here to avoid crash in the test: */
void
lsquic_engine_add_conn_to_tickable (struct lsquic_engine_public *enpub,
                                    lsquic_conn_t *conn)
{
}


static unsigned n_closed;
static enum stream_ctor_flags stream_ctor_flags =
                                        SCF_CALL_ON_NEW|SCF_DI_AUTOSWITCH;

struct test_ctx {
    lsquic_stream_t     *stream;
};


static lsquic_stream_ctx_t *
on_new_stream (void *stream_if_ctx, lsquic_stream_t *stream)
{
    struct test_ctx *test_ctx = stream_if_ctx;
    test_ctx->stream = stream;
    return NULL;
}


static void
on_close (lsquic_stream_t *stream, lsquic_stream_ctx_t *st_h)
{
    ++n_closed;
}


const struct lsquic_stream_if stream_if = {
    .on_new_stream          = on_new_stream,
    .on_close               = on_close,
};


static size_t
read_from_scheduled_packets (lsquic_send_ctl_t *send_ctl, lsquic_stream_id_t stream_id,
    unsigned char *const begin, size_t bufsz, uint64_t first_offset, int *p_fin,
    int fullcheck)
{
    const struct parse_funcs *const pf_local = send_ctl->sc_conn_pub->lconn->cn_pf;
    unsigned char *p = begin;
    unsigned char *const end = p + bufsz;
    const struct frame_rec *frec;
    struct packet_out_frec_iter pofi;
    struct lsquic_packet_out *packet_out;
    struct stream_frame frame;
    enum quic_frame_type expected_type;
    int len, fin = 0;

    expected_type = QUIC_FRAME_STREAM;

    TAILQ_FOREACH(packet_out, &send_ctl->sc_scheduled_packets, po_next)
        for (frec = lsquic_pofi_first(&pofi, packet_out); frec;
                                                    frec = lsquic_pofi_next(&pofi))
        {
            if (fullcheck)
            {
                assert(frec->fe_frame_type == expected_type);
                if (0 && packet_out->po_packno != 1)
                {
                    /* First packet may contain two stream frames, do not
                     * check it.
                     */
                    assert(!lsquic_pofi_next(&pofi));
                    if (TAILQ_NEXT(packet_out, po_next))
                    {
                        assert(packet_out->po_data_sz == packet_out->po_n_alloc);
                        assert(frec->fe_len == packet_out->po_data_sz);
                    }
                }
            }
            if (frec->fe_frame_type == expected_type &&
                                            frec->fe_stream->id == stream_id)
            {
                assert(!fin);
                if (QUIC_FRAME_STREAM == expected_type)
                    len = pf_local->pf_parse_stream_frame(packet_out->po_data + frec->fe_off,
                        packet_out->po_data_sz - frec->fe_off, &frame);
                else
                    len = pf_local->pf_parse_crypto_frame(packet_out->po_data + frec->fe_off,
                        packet_out->po_data_sz - frec->fe_off, &frame);
                assert(len > 0);
                if (QUIC_FRAME_STREAM == expected_type)
                    assert(frame.stream_id == frec->fe_stream->id);
                else
                    assert(frame.stream_id == ~0ULL);
                /* Otherwise not enough to copy to: */
                assert(end - p >= frame.data_frame.df_size);
                /* Checks offset ordering: */
                assert(frame.data_frame.df_offset ==
                                        first_offset + (uintptr_t) (p - begin));
                if (frame.data_frame.df_fin)
                {
                    assert(!fin);
                    fin = 1;
                }
                memcpy(p, packet_out->po_data + frec->fe_off + len -
                    frame.data_frame.df_size, frame.data_frame.df_size);
                p += frame.data_frame.df_size;
            }
        }

    if (p_fin)
        *p_fin = fin;
    return p + bufsz - end;
}


static struct test_ctx test_ctx;


struct test_objs {
    struct lsquic_engine_public eng_pub;
    struct lsquic_conn        lconn;
    struct lsquic_conn_public conn_pub;
    struct lsquic_send_ctl    send_ctl;
    struct lsquic_alarmset    alset;
    void                     *stream_if_ctx;
    struct ver_neg            ver_neg;
    const struct lsquic_stream_if *
                              stream_if;
    unsigned                  initial_stream_window;
    enum stream_ctor_flags    ctor_flags;
    struct qpack_enc_hdl      qeh;
    struct qpack_dec_hdl      qdh;
    struct lsquic_hset_if     hsi_if;
};

struct test_dec_hset
{
    struct lsxpack_header xhdr;
    char                 *buf;
    size_t                nalloc;
    unsigned              count;
    unsigned              finalized;
};

static int s_test_hset_header_error;
static int s_test_hset_finalize_error;

static int s_ack_written;

static void
write_ack (struct lsquic_conn *conn, struct lsquic_packet_out *packet_out)
{
    /* We don't need to generate full-blown ACK, as logic in
     * lsquic_send_ctl_rollback() only looks at po_frame_types.
     */
    packet_out->po_frame_types |= QUIC_FRAME_ACK;
    s_ack_written = 1;
}

static int s_can_write_ack;

static int
can_write_ack (struct lsquic_conn *lconn)
{
    return s_can_write_ack;
}


static struct network_path network_path;

static struct network_path *
get_network_path (struct lsquic_conn *lconn, const struct sockaddr *sa)
{
    return &network_path;
}

static enum {
    SNAPSHOT_STATE_NONE         = 0,
    SNAPSHOT_STATE_TAKEN        = 1 << 0,
    SNAPSHOT_STATE_ROLLED_BACK  = 1 << 1,
} s_snapshot_state;

static void
ack_snapshot (struct lsquic_conn *lconn, struct ack_state *ack_state)
{
    s_snapshot_state |= SNAPSHOT_STATE_TAKEN;
}

static void
ack_rollback (struct lsquic_conn *lconn, struct ack_state *ack_state)
{
    s_snapshot_state |= SNAPSHOT_STATE_ROLLED_BACK;
}

static void
user_stream_progress (struct lsquic_conn *lconn)
{
}

static struct {
    int         count;
    int         is_app;
    unsigned    error_code;
} s_abort_error;

static void
abort_error (struct lsquic_conn *lconn, int is_app, unsigned error_code,
                                                    const char *format, ...)
{
    va_list ap;

    ++s_abort_error.count;
    s_abort_error.is_app = is_app;
    s_abort_error.error_code = error_code;
    va_start(ap, format);
    va_end(ap);
}

static const struct conn_iface our_conn_if =
{
    .ci_can_write_ack = can_write_ack,
    .ci_write_ack     = write_ack,
    .ci_get_path      = get_network_path,
    .ci_ack_snapshot  = ack_snapshot,
    .ci_ack_rollback  = ack_rollback,
    .ci_abort_error   = abort_error,
    .ci_user_stream_progress = user_stream_progress,
};


#if LSQUIC_CONN_STATS
static struct conn_stats s_conn_stats;
#endif

static void
init_test_objs (struct test_objs *tobjs, unsigned initial_conn_window,
                unsigned initial_stream_window, unsigned short packet_sz)
{
    int s;
    memset(tobjs, 0, sizeof(*tobjs));
    LSCONN_INITIALIZE(&tobjs->lconn);
    tobjs->lconn.cn_pf = g_pf;
    tobjs->lconn.cn_version = LSQVER_I001;
    tobjs->lconn.cn_esf_c = &lsquic_enc_session_common_ietf_v1;
    network_path.np_pack_size = packet_sz;
    tobjs->lconn.cn_if = &our_conn_if;
    lsquic_mm_init(&tobjs->eng_pub.enp_mm);
    TAILQ_INIT(&tobjs->conn_pub.sending_streams);
    TAILQ_INIT(&tobjs->conn_pub.read_streams);
    TAILQ_INIT(&tobjs->conn_pub.write_streams);
    TAILQ_INIT(&tobjs->conn_pub.service_streams);
    lsquic_cfcw_init(&tobjs->conn_pub.cfcw, &tobjs->conn_pub,
                                                    initial_conn_window);
    lsquic_conn_cap_init(&tobjs->conn_pub.conn_cap, initial_conn_window);
    lsquic_alarmset_init(&tobjs->alset, 0);
    tobjs->conn_pub.mm = &tobjs->eng_pub.enp_mm;
    tobjs->conn_pub.lconn = &tobjs->lconn;
    tobjs->conn_pub.enpub = &tobjs->eng_pub;
    tobjs->conn_pub.send_ctl = &tobjs->send_ctl;
    tobjs->conn_pub.packet_out_malo =
                        lsquic_malo_create(sizeof(struct lsquic_packet_out));
    tobjs->conn_pub.path = &network_path;
#if LSQUIC_CONN_STATS
    tobjs->conn_pub.conn_stats = &s_conn_stats;
#endif
    tobjs->initial_stream_window = initial_stream_window;
    tobjs->eng_pub.enp_settings.es_cc_algo = LSQUIC_CC_CUBIC;
    tobjs->eng_pub.enp_settings.es_max_header_sets =
                                         LSQUIC_DF_MAX_HEADER_SETS_CLIENT;
    tobjs->eng_pub.enp_hsi_if = &tobjs->hsi_if;
    lsquic_send_ctl_init(&tobjs->send_ctl, &tobjs->alset, &tobjs->eng_pub,
        &tobjs->ver_neg, &tobjs->conn_pub, 0);
    tobjs->send_ctl.sc_cc.cubic.cu_cwnd = ~0UL;
    tobjs->send_ctl.sc_cong_ctl = &tobjs->send_ctl.sc_cc.cubic;
    tobjs->stream_if = &stream_if;
    tobjs->stream_if_ctx = &test_ctx;
    tobjs->ctor_flags = stream_ctor_flags;
    s_abort_error.count = 0;
    s_abort_error.is_app = 0;
    s_abort_error.error_code = 0;
    //if ((1 << tobjs->lconn.cn_version) & LSQUIC_IETF_VERSIONS)
    {
        lsquic_qeh_init(&tobjs->qeh, &tobjs->lconn);
        s = lsquic_qeh_settings(&tobjs->qeh, 0, 0, 0, 0);
        assert(0 == s);
        tobjs->conn_pub.u.ietf.qeh = &tobjs->qeh;
        lsquic_qdh_init(&tobjs->qdh, &tobjs->lconn, 0, &tobjs->eng_pub, 0, 0);
        tobjs->conn_pub.u.ietf.qdh = &tobjs->qdh;
    }
}


static void
deinit_test_objs (struct test_objs *tobjs)
{
    assert(!lsquic_malo_first(tobjs->eng_pub.enp_mm.malo.stream_frame));
    lsquic_qdh_cleanup(&tobjs->qdh);
    lsquic_send_ctl_cleanup(&tobjs->send_ctl);
    lsquic_malo_destroy(tobjs->conn_pub.packet_out_malo);
    lsquic_mm_cleanup(&tobjs->eng_pub.enp_mm);
    //if ((1 << tobjs->lconn.cn_version) & LSQUIC_IETF_VERSIONS)
        lsquic_qeh_cleanup(&tobjs->qeh);
}


static void *
test_create_hset (void *ctx, lsquic_stream_t *stream, int is_push_promise)
{
    struct test_dec_hset *hset;

    hset = calloc(1, sizeof(*hset));
    assert(hset);
    return hset;
}


static struct lsxpack_header *
test_prepare_hset_decode (void *hset_p, struct lsxpack_header *xhdr,
                                                            size_t req_space)
{
    struct test_dec_hset *const hset = hset_p;
    char *buf;

    if (req_space < 0x100)
        req_space = 0x100;

    if (!xhdr)
    {
        if (req_space > hset->nalloc)
        {
            buf = realloc(hset->buf, req_space);
            assert(buf);
            hset->buf = buf;
            hset->nalloc = req_space;
        }
        lsxpack_header_prepare_decode(&hset->xhdr, hset->buf, 0, req_space);
    }
    else
    {
        if (req_space > hset->nalloc)
        {
            buf = realloc(hset->buf, req_space);
            assert(buf);
            hset->buf = buf;
            hset->nalloc = req_space;
            hset->xhdr.buf = buf;
        }
        hset->xhdr.val_len = req_space;
    }

    return &hset->xhdr;
}


static int
test_process_hset_header (void *hset_p, struct lsxpack_header *xhdr)
{
    struct test_dec_hset *const hset = hset_p;

    if (xhdr)
    {
        if (s_test_hset_header_error)
            return 1;
        ++hset->count;
    }
    else
    {
        if (s_test_hset_finalize_error)
            return 1;
        hset->finalized = 1;
    }

    return 0;
}


static void
test_discard_hset (void *hset_p)
{
    struct test_dec_hset *const hset = hset_p;

    free(hset->buf);
    free(hset);
}


static const struct lsquic_hset_if test_hset_if =
{
    .hsi_create_header_set  = test_create_hset,
    .hsi_prepare_decode     = test_prepare_hset_decode,
    .hsi_process_header     = test_process_hset_header,
    .hsi_discard_header_set = test_discard_hset,
};


static void
use_test_hset_if_with_qpack (struct test_objs *tobjs,
                            unsigned dyn_table_size,
                            unsigned max_risked_streams)
{
    lsquic_qdh_cleanup(&tobjs->qdh);
    tobjs->eng_pub.enp_hsi_if = &test_hset_if;
    tobjs->eng_pub.enp_hsi_ctx = NULL;
    lsquic_qdh_init(&tobjs->qdh, &tobjs->lconn, 0, &tobjs->eng_pub,
                                dyn_table_size, max_risked_streams);
    tobjs->conn_pub.u.ietf.qdh = &tobjs->qdh;
}


static void
use_test_hset_if (struct test_objs *tobjs)
{
    use_test_hset_if_with_qpack(tobjs, 0, 0);
}


static unsigned
scheduled_acct_sum (const struct lsquic_send_ctl *send_ctl)
{
    const struct lsquic_packet_out *packet_out;
    unsigned count, bytes;

    count = 0;
    bytes = 0;
    TAILQ_FOREACH(packet_out, &send_ctl->sc_scheduled_packets, po_next)
    {
        assert(packet_out->po_flags & PO_SCHED);
        bytes += packet_out->po_acct_sz;
        ++count;
    }
    assert(count == send_ctl->sc_n_scheduled);
    return bytes;
}


static void
assert_scheduled_accounting (const struct lsquic_send_ctl *send_ctl)
{
    assert(scheduled_acct_sum(send_ctl) == send_ctl->sc_bytes_scheduled);
}


static struct lsquic_stream *
new_stream (struct test_objs *tobjs, unsigned stream_id, uint64_t send_off)
{
    return lsquic_stream_new(stream_id, &tobjs->conn_pub, tobjs->stream_if,
        tobjs->stream_if_ctx, tobjs->initial_stream_window, send_off,
        tobjs->ctor_flags);
}


struct packetization_test_stream_ctx
{
    const unsigned char    *buf;
    unsigned                len, off, write_size;
    int                     flush_after_each_write;
};


static lsquic_stream_ctx_t *
packetization_on_new_stream (void *stream_if_ctx, lsquic_stream_t *stream)
{
    lsquic_stream_wantwrite(stream, 1);
    return stream_if_ctx;
}


static void
packetization_on_close (lsquic_stream_t *stream, lsquic_stream_ctx_t *st_h)
{
}


#define RANDOM_WRITE_SIZE ~0U

static unsigned
calc_n_to_write (unsigned write_size)
{
    if (write_size == RANDOM_WRITE_SIZE)
        return rand() % 1000 + 1;
    else
        return write_size;
}


static void
packetization_write_as_much_as_you_can (lsquic_stream_t *stream,
                                         lsquic_stream_ctx_t *ctx)
{
    struct packetization_test_stream_ctx *const pack_ctx = (void *) ctx;
    unsigned n_to_write, n_sched;
    ssize_t n_written;
    size_t avail;
    int s;

    while (pack_ctx->off < pack_ctx->len)
    {
        n_to_write = calc_n_to_write(pack_ctx->write_size);
        n_sched = lsquic_send_ctl_n_scheduled(stream->conn_pub->send_ctl);
        if (n_to_write > pack_ctx->len - pack_ctx->off)
            n_to_write = pack_ctx->len - pack_ctx->off;
        n_written = lsquic_stream_write(stream, pack_ctx->buf + pack_ctx->off,
                                        n_to_write);
        if (n_written == 0)
        {
            if (n_to_write && SSHS_BEGIN == stream->sm_send_headers_state
                    && lsquic_send_ctl_can_send(stream->conn_pub->send_ctl))
            {
                avail = lsquic_stream_write_avail(stream);
                assert(avail == 0
                    || lsquic_send_ctl_n_scheduled(
                                    stream->conn_pub->send_ctl) > n_sched);
            }
            break;
        }
        pack_ctx->off += n_written;
        if (pack_ctx->flush_after_each_write)
        {
            s = lsquic_stream_flush(stream);
            assert(s == 0);
        }
    }

    s = lsquic_stream_flush(stream);
    assert(s == 0);
    lsquic_stream_wantwrite(stream, 0);
}


static void
packetization_perform_one_write (lsquic_stream_t *stream,
                                         lsquic_stream_ctx_t *ctx)
{
    struct packetization_test_stream_ctx *const pack_ctx = (void *) ctx;
    unsigned n_to_write, n_sched;
    ssize_t n_written;
    size_t avail;
    int s;

    n_to_write = calc_n_to_write(pack_ctx->write_size);
    if (n_to_write > pack_ctx->len - pack_ctx->off)
        n_to_write = pack_ctx->len - pack_ctx->off;
    n_sched = lsquic_send_ctl_n_scheduled(stream->conn_pub->send_ctl);
    n_written = lsquic_stream_write(stream, pack_ctx->buf + pack_ctx->off,
                                    n_to_write);
    assert(n_written >= 0);
    if (n_written == 0 && SSHS_BEGIN == stream->sm_send_headers_state
            && n_to_write
            && lsquic_send_ctl_can_send(stream->conn_pub->send_ctl))
    {
        avail = lsquic_stream_write_avail(stream);
        assert(avail == 0
            || lsquic_send_ctl_n_scheduled(
                            stream->conn_pub->send_ctl) > n_sched);
    }
    pack_ctx->off += n_written;
    if (pack_ctx->flush_after_each_write)
    {
        s = lsquic_stream_flush(stream);
        assert(s == 0);
    }
    if (n_written == 0)
        lsquic_stream_wantwrite(stream, 0);
}


static const struct lsquic_stream_if packetization_inside_once_stream_if = {
    .on_new_stream          = packetization_on_new_stream,
    .on_close               = packetization_on_close,
    .on_write               = packetization_write_as_much_as_you_can,
};


static const struct lsquic_stream_if packetization_inside_many_stream_if = {
    .on_new_stream          = packetization_on_new_stream,
    .on_close               = packetization_on_close,
    .on_write               = packetization_perform_one_write,
};


#define XHDR(name_, value_) .buf = name_ value_, .name_offset = 0, .name_len = sizeof(name_) - 1, .val_offset = sizeof(name_) - 1, .val_len = sizeof(value_) - 1,

static void
test_hq_framing (int sched_immed, int dispatch_once, unsigned wsize,
                    int flush_after_each_write, size_t conn_limit,
                    unsigned n_packets, unsigned short packet_sz)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    size_t nw;
    int fin, s;
    unsigned char *buf_in, *buf_out;
    const size_t buf_in_sz = 0x40000, buf_out_sz = 0x500000;

    /* We'll write headers first after which stream will switch to using
     * data-framing writer.  This is simply so that we don't have to
     * expose more stream things only for testing.
     */
    struct lsxpack_header header = { XHDR(":method", "GET") };
    struct lsquic_http_headers headers = { 1, &header, };

    buf_in = malloc(buf_in_sz);
    buf_out = malloc(buf_out_sz);
    assert(buf_in && buf_out);

    struct packetization_test_stream_ctx packet_stream_ctx =
    {
        .buf = buf_in,
        .off = 0,
        .len = buf_in_sz,
        .write_size = wsize,
        .flush_after_each_write = flush_after_each_write,
    };

    init_buf(buf_in, buf_in_sz);

    init_test_ctl_settings(&g_ctl_settings);
    g_ctl_settings.tcs_schedule_stream_packets_immediately = sched_immed;

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, conn_limit ? conn_limit : buf_out_sz, buf_out_sz, packet_sz);
    tobjs.stream_if_ctx = &packet_stream_ctx;
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
    if (sched_immed)
    {
        g_ctl_settings.tcs_can_send = n_packets;
        if (dispatch_once)
        {
            tobjs.stream_if = &packetization_inside_once_stream_if;
            tobjs.ctor_flags |= SCF_DISP_RW_ONCE;
        }
        else
            tobjs.stream_if = &packetization_inside_many_stream_if;
    }
    else
    {
        lsquic_send_ctl_set_max_bpq_count(n_packets);
        g_ctl_settings.tcs_can_send = INT_MAX;
        /* Need this for on_new_stream() callback not to mess with
         * the context, otherwise this is not used.
         */
        tobjs.stream_if = &packetization_inside_many_stream_if;
    }

    stream = new_stream(&tobjs, 0, buf_out_sz);

    s = lsquic_stream_send_headers(stream, &headers, 0);
    assert(0 == s);

    if (sched_immed)
    {
        lsquic_stream_dispatch_write_events(stream);
        lsquic_stream_flush(stream);
    }
    else
    {
        packetization_write_as_much_as_you_can(stream,
                                                (void *) &packet_stream_ctx);
        g_ctl_settings.tcs_schedule_stream_packets_immediately = 1;
        lsquic_send_ctl_schedule_buffered(&tobjs.send_ctl, BPT_HIGHEST_PRIO);
        g_ctl_settings.tcs_schedule_stream_packets_immediately = 0;
    }
    lsquic_send_ctl_set_max_bpq_count(10);

    /* Verify written data: */
    nw = read_from_scheduled_packets(&tobjs.send_ctl, 0, buf_out, buf_out_sz,
                                     0, &fin, 1);
    if (!conn_limit)
        assert(nw > buf_in_sz);
    {   /* Remove framing and verify contents */
        const unsigned char *src;
        unsigned char *dst;
        uint64_t sz;
        unsigned frame_type;
        int s;

        src = buf_out;
        dst = buf_out;
        while (src < buf_out + nw)
        {
            frame_type = *src++;
            s = vint_read(src, buf_out + buf_out_sz, &sz);
            assert(s > 0);
            /* In some rare circumstances it is possible to produce zero-length
             * DATA frames:
             *
             * assert(sz > 0);
             */
            assert(sz < (1 << 14));
            src += s;
            if (src == buf_out + s + 1)
            {
                /* Ignore headers */
                assert(frame_type == HQFT_HEADERS);
                src += sz;
            }
            else
            {
                assert(frame_type == HQFT_DATA);
                if (src + sz > buf_out + nw)    /* Chopped DATA frame (last) */
                    sz = buf_out + nw - src;
                memmove(dst, src, sz);
                dst += sz;
                src += sz;
            }
        }
        if (!conn_limit)
            assert(buf_in_sz == (uintptr_t) dst - (uintptr_t) buf_out);
        assert(0 == memcmp(buf_in, buf_out, (uintptr_t) dst - (uintptr_t) buf_out));
    }

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    free(buf_in);
    free(buf_out);

    stream_ctor_flags &= ~SCF_IETF;
}


static void
main_test_hq_framing (void)
{
    const unsigned wsizes[] = { 1, 2, 3, 7, 10, 50, 100, 201, 211, 1000, 2003, 20000, };
    const size_t conn_limits[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
        14, 15, 16, 17, 18, 19, 20, 21, 30, 31, 32, 33, 63, 64, 128, 200, 255,
        256, 512, 1024, 2045, 2048, 2049, 3000, 4091, 4096, 4097, 5000, 8192,
        16 * 1024 - 1, 16 * 1024, 32 * 1024, 33 * 1024, };
    const unsigned n_packets[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 100, UINT_MAX, };
    const unsigned short packet_sz[] = { 1252, 1370, 0x1000, 0xFF00, };
    unsigned i, j, k, l;
    int sched_immed, dispatch_once, flush_after_each_write;

    for (sched_immed = 0; sched_immed <= 1; ++sched_immed)
        for (dispatch_once = 0; dispatch_once <= 1; ++dispatch_once)
            for (i = 0; i < sizeof(wsizes) / sizeof(wsizes[i]); ++i)
                for (j = 0; j < sizeof(conn_limits) / sizeof(conn_limits[j]); ++j)
                    for (flush_after_each_write = 0; flush_after_each_write < 2; ++flush_after_each_write)
                        for (k = 0; k < sizeof(n_packets) / sizeof(n_packets[0]); ++k)
                            for (l = 0; l < sizeof(packet_sz) / sizeof(packet_sz[0]); ++l)
                                test_hq_framing(sched_immed, dispatch_once, wsizes[i], flush_after_each_write, conn_limits[j], n_packets[k], packet_sz[l]);
}


/* Instead of the not-very-random testing done in main_test_hq_framing(),
 * the fuzz-guided testing initializes parameters based on the fuzz input
 * file.  This allows afl-fuzz explore the code paths.
 */
void
fuzz_guided_hq_framing_testing (const char *input)
{
                                /* Range */                 /* Bytes from file */
    unsigned short packet_sz;   /* [200, 0x3FFF] */         /* 2 */
    unsigned wsize;             /* [1, 20000] */            /* 2 */
    unsigned n_packets;         /* [1, 255] and UINT_MAX */ /* 1 */
    size_t conn_limit;          /* [1, 33K] */              /* 2 */
    int sched_immed;            /* 0 or 1 */                /* 1 */
    int dispatch_once;          /* 0 or 1 */                /* 0 (same as above) */
    int flush_after_each_write; /* 0 or 1 */                /* 0 (same as above) */
                                                     /* TOTAL: 8 bytes */

    FILE *f;
    size_t nread;
    uint16_t tmp;
    unsigned char buf[9];

    f = fopen(input, "rb");
    if (!f)
    {
        assert(0);
        return;
    }

    nread = fread(buf, 1, sizeof(buf), f);
    if (nread != 8)
        goto cleanup;

    memcpy(&tmp, &buf[0], 2);
    if (tmp < 200)
        tmp = 200;
    else if (tmp > IQUIC_MAX_OUT_PACKET_SZ)
        tmp = IQUIC_MAX_OUT_PACKET_SZ;
    packet_sz = tmp;

    memcpy(&tmp, &buf[2], 2);
    if (tmp < 1)
        tmp = 1;
    else if (tmp > 20000)
        tmp = 20000;
    wsize = tmp;

    if (buf[4])
        n_packets = buf[4];
    else
        n_packets = UINT_MAX;

    memcpy(&tmp, &buf[5], 2);
    if (tmp < 1)
        tmp = 1;
    else if (tmp > 33 * 1024)
        tmp = 33 * 1024;
    conn_limit = tmp;

    sched_immed             = !!(buf[7] & 1);
    dispatch_once           = !!(buf[7] & 2);
    flush_after_each_write  = !!(buf[7] & 4);

    test_hq_framing(sched_immed, dispatch_once, wsize,
        flush_after_each_write, conn_limit, n_packets, packet_sz);

  cleanup:
    (void) fclose(f);
}


struct pwritev_stream_ctx
{
    int                      limit;     /* Test limit */
    size_t                   avail;
    const unsigned char     *input;
    size_t                   input_sz;
    ssize_t                  nw;        /* Number of bytes written */
};


static ssize_t
my_preadv (void *user_data, const struct iovec *iov, int iovcnt)
{
    struct pwritev_stream_ctx *const pw_ctx = user_data;
    const unsigned char *p;
    size_t ntoread, tocopy;
    int i;

    ntoread = 0;
    for (i = 0; i < iovcnt; ++i)
        ntoread += iov[i].iov_len;

    if (pw_ctx->limit < 0)
    {
        if ((size_t) -pw_ctx->limit < ntoread)
            ntoread -= (size_t) -pw_ctx->limit;
    }
    else if ((size_t) pw_ctx->limit < ntoread)
        ntoread = (size_t) pw_ctx->limit;

    assert(ntoread <= pw_ctx->input_sz);    /* Self-check */

    p = pw_ctx->input;
    for (i = 0; i < iovcnt; ++i)
    {
        tocopy = MIN(iov[i].iov_len, ntoread - (p - pw_ctx->input));
        memcpy(iov[i].iov_base, p, tocopy);
        p += tocopy;
        if (ntoread == (size_t) (p - pw_ctx->input))
            break;
    }

    assert(ntoread == (size_t) (p - pw_ctx->input));
    return (ssize_t) (p - pw_ctx->input);
}


static void
pwritev_on_write (lsquic_stream_t *stream, lsquic_stream_ctx_t *ctx)
{
    struct pwritev_stream_ctx *const pw_ctx = (void *) ctx;
    ssize_t nw;

    nw = lsquic_stream_pwritev(stream, my_preadv, pw_ctx, pw_ctx->input_sz);
    pw_ctx->nw = nw;
    lsquic_stream_wantwrite(stream, 0);
}



static const struct lsquic_stream_if pwritev_stream_if = {
    .on_new_stream          = packetization_on_new_stream,
    .on_close               = packetization_on_close,
    .on_write               = pwritev_on_write,
};


static void
test_pwritev (enum lsquic_version version, int http, int sched_immed,
                    int limit, unsigned short packet_sz, size_t prologue_sz,
                    unsigned n_packets)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    size_t nw;
    int fin, s;
    unsigned char *buf_in, *buf_out;
    /* Some values that are large enough: */
    const size_t buf_in_sz = MAX(n_packets * packet_sz, 0x1000),
                 buf_out_sz = (float) buf_in_sz * 1.1;
    const int ietf = (1 << version) & LSQUIC_IETF_VERSIONS;
    const enum stream_ctor_flags ietf_flags = ietf ? SCF_IETF : 0;

    s_snapshot_state = 0;
    s_ack_written = 0;

    /* We'll write headers first after which stream will switch to using
     * data-framing writer.  This is simply so that we don't have to
     * expose more stream things only for testing.
     */
    struct lsxpack_header header = { XHDR(":method", "GET") };
    struct lsquic_http_headers headers = { 1, &header, };

    buf_in = malloc(buf_in_sz);
    buf_out = malloc(buf_out_sz);
    assert(buf_in && buf_out);

    struct pwritev_stream_ctx pwritev_stream_ctx =
    {
        .input = buf_in + prologue_sz,
        .input_sz = buf_in_sz - prologue_sz,
        .limit = limit,
    };

    init_buf(buf_in, buf_in_sz);

    init_test_ctl_settings(&g_ctl_settings);
    g_ctl_settings.tcs_schedule_stream_packets_immediately = sched_immed;

    stream_ctor_flags |= ietf_flags;
    init_test_objs(&tobjs, buf_out_sz, buf_out_sz, packet_sz);
    tobjs.lconn.cn_version = version;
    tobjs.lconn.cn_esf_c = select_esf_common_by_ver(version);
    tobjs.stream_if_ctx = &pwritev_stream_ctx;
    tobjs.ctor_flags |= (http ? SCF_HTTP : 0)|ietf_flags;
    if (sched_immed)
    {
        g_ctl_settings.tcs_can_send = n_packets;
        tobjs.stream_if = &pwritev_stream_if;
    }
    else
    {
        lsquic_send_ctl_set_max_bpq_count(n_packets);
        g_ctl_settings.tcs_can_send = INT_MAX;
        g_ctl_settings.tcs_bp_type = BPT_OTHER_PRIO;
        /* Need this for on_new_stream() callback not to mess with
         * the context, otherwise this is not used.
         */
        tobjs.stream_if = &pwritev_stream_if;
    }

    stream = new_stream(&tobjs, 0, buf_out_sz);

    if (http)
    {
        if (ietf)
        {
            s = lsquic_stream_send_headers(stream, &headers, 0);
            assert(0 == s);
        }
        else
            /* Here we fake it in order not to have to set up frame writer. */
            stream->stream_flags |= STREAM_HEADERS_SENT;
    }

    if (prologue_sz)
    {
        ssize_t written = lsquic_stream_write(stream, buf_in, prologue_sz);
        assert(written > 0 && (size_t) written == prologue_sz);
    }

    if (sched_immed)
    {
        lsquic_stream_dispatch_write_events(stream);
        assert(!(s_snapshot_state & SNAPSHOT_STATE_TAKEN));
        // lsquic_stream_flush(stream);
    }
    else
    {
        pwritev_on_write(stream, (void *) &pwritev_stream_ctx);
        assert(s_snapshot_state & SNAPSHOT_STATE_TAKEN);
        if (n_packets > 0
            && s_ack_written
            && tobjs.send_ctl.sc_buffered_packets[BPT_OTHER_PRIO].bpq_count == 0)
            assert(s_snapshot_state & SNAPSHOT_STATE_ROLLED_BACK);
        g_ctl_settings.tcs_schedule_stream_packets_immediately = 1;
        lsquic_send_ctl_schedule_buffered(&tobjs.send_ctl, BPT_OTHER_PRIO);
        g_ctl_settings.tcs_schedule_stream_packets_immediately = 0;
        lsquic_send_ctl_set_max_bpq_count(10);
        assert_scheduled_accounting(&tobjs.send_ctl);
    }

    assert(pwritev_stream_ctx.nw >= 0);

    /* Verify written data: */
    nw = read_from_scheduled_packets(&tobjs.send_ctl, 0, buf_out, buf_out_sz,
                                     0, &fin, 1);
    assert(nw <= buf_in_sz);

    if (ietf && http)
    {   /* Remove framing and verify contents */
        const unsigned char *src;
        unsigned char *dst;
        uint64_t sz;
        unsigned frame_type;
        int s;

        src = buf_out;
        dst = buf_out;
        while (src < buf_out + nw)
        {
            frame_type = *src++;
            s = vint_read(src, buf_out + buf_out_sz, &sz);
            assert(s > 0);
            /* In some rare circumstances it is possible to produce zero-length
             * DATA frames:
             *
             * assert(sz > 0);
             */
            assert(sz < (1 << 14));
            src += s;
            if (src == buf_out + s + 1)
            {
                /* Ignore headers */
                assert(frame_type == HQFT_HEADERS);
                src += sz;
            }
            else
            {
                assert(frame_type == HQFT_DATA);
                if (src + sz > buf_out + nw)    /* Chopped DATA frame (last) */
                    sz = buf_out + nw - src;
                memmove(dst, src, sz);
                dst += sz;
                src += sz;
            }
        }
        assert(nw <= buf_in_sz);
        if (n_packets && pwritev_stream_ctx.nw)
        {
            assert((size_t) pwritev_stream_ctx.nw + prologue_sz == (uintptr_t) dst - (uintptr_t) buf_out);
            assert(0 == memcmp(buf_in, buf_out, (uintptr_t) dst - (uintptr_t) buf_out));
        }
        else
            assert((uintptr_t) dst - (uintptr_t) buf_out == 0
                || (uintptr_t) dst - (uintptr_t) buf_out == prologue_sz);
    }
    else
    {
        assert(nw <= buf_in_sz);
        assert(nw <= buf_out_sz);
        if (n_packets && pwritev_stream_ctx.nw)
        {
            assert((size_t) pwritev_stream_ctx.nw + prologue_sz == nw);
            assert(0 == memcmp(buf_in, buf_out, (size_t) nw));
        }
        else
            assert(nw == 0 || nw == prologue_sz);
    }

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    free(buf_in);
    free(buf_out);

    stream_ctor_flags &= ~ietf_flags;
}


static const struct { unsigned iovecs, frames; } combos[] =
{
    { 32, 16, },
    { 16, 16, },
    { 16, 8, },
    { 3, 7, },
    { 7, 3, },
    { 100, 100, },
};

static void
main_test_pwritev_combo (int combo_start, int combo_end)
{
    const int limits[] = { INT_MAX, -1, -2, -3, -7, -10, -50, -100, -201, -211,
        -1000, -2003, -3000, -4000, -17803, -20000, 16 * 1024, 16 * 1024 - 1,
        16 * 1024 - 2, 8000, 273, 65, 63, 10, 5, 1, 0, };
    unsigned n_packets;
    const unsigned short packet_sz[] = { 1252, 1370, 0x1000, 0xFF00, };
    const size_t prologues[] = { 0, 17, 238, };
    unsigned i, j, k;
    enum lsquic_version version;
    int http, sched_immed;
    int combo_idx;

    s_can_write_ack = 1;

    for (combo_idx = combo_start; combo_idx < combo_end; ++combo_idx)
    {
        if (combo_idx < (int)(sizeof(combos) / sizeof(combos[0])))
        {
            lsquic_stream_set_pwritev_params(combos[combo_idx].iovecs, combos[combo_idx].frames);

            for (version = 0; version < N_LSQVER; ++version)
                if ((1 << version) & LSQUIC_SUPPORTED_VERSIONS)
                    for (http = 0; http < 2; ++http)
                        for (sched_immed = 0; sched_immed <= 1; ++sched_immed)
                            for (i = 0; i < sizeof(limits) / sizeof(limits[i]); ++i)
                                for (j = 0; j < sizeof(packet_sz) / sizeof(packet_sz[0]); ++j)
                                    for (k = 0; k < sizeof(prologues) / sizeof(prologues[0]); ++k)
                                        for (n_packets = 1; n_packets < 21; ++n_packets)
                                            test_pwritev(version, http, sched_immed,
                                                    limits[i], packet_sz[j], prologues[k], n_packets);
        }
    }

    s_can_write_ack = 0;
}

static void
main_test_pwritev (void)
{
    /* Run all combos */
    main_test_pwritev_combo(0, sizeof(combos) / sizeof(combos[0]));
}


/* Instead of the not-very-random testing done in main_test_pwritev(),
 * the fuzz-guided testing initializes parameters based on the fuzz input
 * file.  This allows afl-fuzz explore the code paths.
 */
void
fuzz_guided_pwritev_testing (const char *input)
{
                                /* Range */                 /* Bytes from file */
    unsigned short packet_sz;   /* [1200, 0xFF00] */        /* 2 */
    int limit;                  /* [INT_MIN, INT_MAX] */    /* 2 */
    unsigned n_packets;         /* [0, 255] */              /* 1 */
    unsigned n_iovecs;          /* [0, 255] */              /* 1 */
    unsigned n_frames;          /* [0, 255] */              /* 1 */
    size_t prologue_sz;         /* [0, 170] */              /* 1 */
    enum lsquic_version version;/* [0,7] */                 /* 1 */
    int sched_immed;            /* 0 or 1 */                /* 1 (same byte) */
    int http;                   /* 0 or 1 */                /* 1 (same byte) */

                                                     /* TOTAL: 9 bytes */

    FILE *f;
    size_t nread;
    union {
        uint16_t tmp;
        int16_t itmp;
    } u;
    unsigned char buf[10];

    f = fopen(input, "rb");
    if (!f)
    {
        assert(0);
        return;
    }

    nread = fread(buf, 1, sizeof(buf), f);
    if (nread != 9)
        goto cleanup;

    memcpy(&u.tmp, &buf[0], 2);
    if (u.tmp < 1200)
        u.tmp = 1200;
    else if (u.tmp > 0xFF00)
        u.tmp = 0xFF00;
    packet_sz = u.tmp;

    memcpy(&u.itmp, &buf[2], 2);
    if (u.itmp < SHRT_MIN / 2)
        limit = INT_MIN;
    else if (u.itmp < SHRT_MIN / 4)
        limit = 0;
    else if (u.itmp > SHRT_MAX / 2)
        limit = INT_MAX;
    else if (u.itmp > SHRT_MAX / 2)
        limit = 0;
    else
        limit = u.itmp;

    n_packets = buf[4];
    n_iovecs = buf[5];
    n_frames = buf[6];

    prologue_sz = buf[7];
    if (prologue_sz > 170)
        prologue_sz = 170;

    switch (buf[8] & 7)
    {
    case 0: version = LSQVER_043; break;
    case 1: version = LSQVER_046; break;
    case 2: version = LSQVER_050; break;
    case 3: version = LSQVER_I002; break;
    case 4: version = LSQVER_ID29; break;
    default:
    case 5: version = LSQVER_I001; break;
    }

    sched_immed = !!(buf[8] & 0x08);
    http = !!(buf[8] & 0x10);

    lsquic_stream_set_pwritev_params(n_iovecs, n_frames);
    test_pwritev(version, http, sched_immed, limit, packet_sz, prologue_sz,
                                                                n_packets);

  cleanup:
    (void) fclose(f);
}


static unsigned
count_hq_frames (const struct lsquic_stream *stream)
{
    const struct stream_hq_frame *shf;
    unsigned n_frames = 0;
    STAILQ_FOREACH(shf, &stream->sm_hq_frames, shf_next)
        ++n_frames;
    return n_frames;
}


static unsigned
count_dynamic_hq_frames (const struct lsquic_stream *stream)
{
    const struct stream_hq_frame *shf;
    unsigned i, n_frames = 0;
    int found;

    STAILQ_FOREACH(shf, &stream->sm_hq_frames, shf_next)
    {
        found = 0;
        for (i = 0; i < NUM_ALLOCED_HQ_FRAMES; ++i)
            if (shf == &stream->sm_hq_frame_arr[i])
            {
                found = 1;
                break;
            }
        n_frames += !found;
    }

    return n_frames;
}


static void
test_multiple_header_blocks_need_dynamic_hq_frames (void)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_hq_frame *shf;
    unsigned i;
    const enum hq_frame_type expected_frame_types[] =
        { HQFT_HEADERS, HQFT_HEADERS, HQFT_HEADERS, HQFT_DATA, };
    unsigned char buf[16];
    ssize_t nw;
    int s;

    struct lsxpack_header early_hint_a = { XHDR(":status", "103") };
    struct lsxpack_header early_hint_b = { XHDR(":status", "103") };
    struct lsxpack_header final = { XHDR(":status", "200") };
    struct lsquic_http_headers early_headers_a = { 1, &early_hint_a, };
    struct lsquic_http_headers early_headers_b = { 1, &early_hint_b, };
    struct lsquic_http_headers final_headers = { 1, &final, };

    init_buf(buf, sizeof(buf));

    init_test_ctl_settings(&g_ctl_settings);
    g_ctl_settings.tcs_schedule_stream_packets_immediately = 0;
    lsquic_send_ctl_set_max_bpq_count(10);
    g_ctl_settings.tcs_can_send = INT_MAX;

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x1000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;

    stream = new_stream(&tobjs, 0, 0x1000);

    s = lsquic_stream_send_headers(stream, &early_headers_a, 0);
    assert(0 == s);
    s = lsquic_stream_send_headers(stream, &early_headers_b, 0);
    assert(0 == s);
    s = lsquic_stream_send_headers(stream, &final_headers, 0);
    assert(0 == s);
    nw = lsquic_stream_write(stream, buf, sizeof(buf));
    assert((ssize_t) sizeof(buf) == nw);

    assert(sizeof(expected_frame_types) / sizeof(expected_frame_types[0])
                                                    == count_hq_frames(stream));
    assert(count_dynamic_hq_frames(stream) > 0);

    i = 0;
    STAILQ_FOREACH(shf, &stream->sm_hq_frames, shf_next)
        assert(expected_frame_types[i++] == shf->shf_frame_type);

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    stream_ctor_flags &= ~SCF_IETF;
}


static unsigned s_header_write_callbacks;


static void
headers_on_write (struct lsquic_stream *stream, lsquic_stream_ctx_t *UNUSED_ctx)
{
    ++s_header_write_callbacks;
    lsquic_stream_wantwrite(stream, 0);
}


static void
test_final_headers_wait_for_encoder (void)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream, *encoder;
    struct lsquic_stream_if callbacks = stream_if;
    struct lsxpack_header early = { XHDR(":status", "103") };
    struct lsxpack_header final = { XHDR(":status", "200") };
    struct lsquic_http_headers early_headers = { 1, &early, };
    struct lsquic_http_headers final_headers = { 1, &final, };

    init_test_ctl_settings(&g_ctl_settings);
    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x1000, 1252);
    tobjs.lconn.cn_flags |= LSCONN_SERVER;
    encoder = new_stream(&tobjs, 3, 0x1000);
    tobjs.ctor_flags |= SCF_HTTP;
    callbacks.on_write = headers_on_write;
    tobjs.stream_if = &callbacks;
    stream = new_stream(&tobjs, 0, 0x1000);
    assert(0 == lsquic_stream_send_headers(stream, &early_headers, 0));
    assert(SSHS_BEGIN == stream->sm_send_headers_state);

    /* Force QWH_PARTIAL for the next block by stashing an encoder byte. */
    tobjs.qeh.qeh_enc_sm_out = encoder;
    assert(0 == lsquic_frab_list_write(&tobjs.qeh.qeh_fral, "", 1));
    assert(0 == lsquic_stream_send_headers(stream, &final_headers, 0));
    assert(SSHS_ENC_SENDING == stream->sm_send_headers_state);
    assert(0 == lsquic_stream_write_avail(stream));
    assert(0 == lsquic_stream_write(stream, "body", 4));
    s_header_write_callbacks = 0;
    lsquic_stream_wantwrite(stream, 1);
    lsquic_stream_dispatch_write_events(stream);
    assert(0 == s_header_write_callbacks);
    assert(stream->sm_header_block);

    /* Once encoder output completes, the stream is writeable, but only the
     * stashed header block may be written: user DATA is still rejected.
     */
    encoder->tosend_off = stream->sm_hb_compl;
    assert(lsquic_stream_write_avail(stream) > 0);
    assert(SSHS_HBLOCK_SENDING == stream->sm_send_headers_state);
    assert(0 == lsquic_stream_write(stream, "body", 4));
    assert(stream->sm_header_block);

    /* Completing encoder output must drain HEADERS before the user callback. */
    lsquic_stream_dispatch_write_events(stream);
    assert(1 == s_header_write_callbacks);
    assert(SSHS_BEGIN == stream->sm_send_headers_state);
    assert(!stream->sm_header_block);
    assert(4 == lsquic_stream_write(stream, "body", 4));

    tobjs.qeh.qeh_enc_sm_out = NULL;
    lsquic_stream_destroy(stream);
    lsquic_stream_destroy(encoder);
    deinit_test_objs(&tobjs);
    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_frame_header_split (unsigned n_packets, unsigned extra_sz,
                                                        int add_one_more)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    size_t nw;
    int fin, s;
    unsigned char *buf_in, *buf_out;
    const unsigned wsize = 70;
    const size_t buf_in_sz = wsize, buf_out_sz = 0x500000;
    unsigned n_frames;

    struct lsxpack_header header = { XHDR(":method", "GET") };
    struct lsquic_http_headers headers = { 1, &header, };

    buf_in = malloc(buf_in_sz);
    buf_out = malloc(buf_out_sz);
    assert(buf_in && buf_out);

    struct packetization_test_stream_ctx packet_stream_ctx =
    {
        .buf = buf_in,
        .off = 0,
        .len = buf_in_sz,
        .write_size = wsize,
        .flush_after_each_write = 0,
    };

    init_buf(buf_in, buf_in_sz);

    init_test_ctl_settings(&g_ctl_settings);
    g_ctl_settings.tcs_schedule_stream_packets_immediately = 1;

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, buf_out_sz, 1252);
    tobjs.stream_if_ctx = &packet_stream_ctx;
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;

    g_ctl_settings.tcs_can_send = n_packets;
    tobjs.stream_if = &packetization_inside_once_stream_if;
    tobjs.ctor_flags |= SCF_DISP_RW_ONCE;

    struct lsquic_packet_out *const packet_out
        = lsquic_send_ctl_new_packet_out(&tobjs.send_ctl, 0, PNS_APP, &network_path);
    assert(packet_out);
    const size_t pad_size = packet_out->po_n_alloc
                          - 2   /* STREAM header */
                          - 5   /* 3-byte HEADERS frame */
                          - extra_sz;
    packet_out->po_data_sz = pad_size;
    lsquic_send_ctl_scheduled_one(&tobjs.send_ctl, packet_out);

    stream = new_stream(&tobjs, 0, buf_out_sz);

    s = lsquic_stream_send_headers(stream, &headers, 0);
    assert(0 == s);

    const ssize_t w = lsquic_stream_write(stream, buf_in, buf_in_sz);
    assert(w >= 0 && (size_t) w == buf_in_sz);
    n_frames = count_hq_frames(stream);
    assert((int) n_frames == 1 + (w > 0));

    lsquic_stream_flush(stream);
    n_frames = count_hq_frames(stream);
    assert((int) n_frames == !!stream->sm_n_buffered);

    if (add_one_more)
    {
        ++g_ctl_settings.tcs_can_send;
        lsquic_stream_flush(stream);
    }

    /* Verify written data: */
    nw = read_from_scheduled_packets(&tobjs.send_ctl, 0, buf_out, buf_out_sz,
                                     0, &fin, 1);
    {   /* Remove framing and verify contents */
        const unsigned char *src;
        unsigned char *dst;
        uint64_t sz;
        unsigned frame_type;
        int s;

        src = buf_out;
        dst = buf_out;
        while (src < buf_out + nw)
        {
            frame_type = *src++;
            s = vint_read(src, buf_out + buf_out_sz, &sz);
            assert(s > 0);
            assert(sz > 0);
            assert(sz < (1 << 14));
            src += s;
            if (src == buf_out + s + 1)
            {
                /* Ignore headers */
                assert(frame_type == HQFT_HEADERS);
                src += sz;
            }
            else
            {
                assert(frame_type == HQFT_DATA);
                if (src + sz > buf_out + nw)    /* Chopped DATA frame (last) */
                    sz = buf_out + nw - src;
                memmove(dst, src, sz);
                dst += sz;
                src += sz;
            }
        }
        assert(0 == memcmp(buf_in, buf_out, (uintptr_t) dst - (uintptr_t) buf_out));
    }

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    free(buf_in);
    free(buf_out);

    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_zero_size_frame (void)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    ssize_t w;
    size_t nw;
    int fin, s;
    unsigned char *buf_in, *buf_out;
    const unsigned wsize = 7000;
    const size_t buf_in_sz = wsize, buf_out_sz = 0x500000;

    struct lsxpack_header header = { XHDR(":method", "GET") };
    struct lsquic_http_headers headers = { 1, &header, };

    buf_in = malloc(buf_in_sz);
    buf_out = malloc(buf_out_sz);
    assert(buf_in && buf_out);

    struct packetization_test_stream_ctx packet_stream_ctx =
    {
        .buf = buf_in,
        .off = 0,
        .len = buf_in_sz,
        .write_size = wsize,
        .flush_after_each_write = 0,
    };

    init_buf(buf_in, buf_in_sz);

    init_test_ctl_settings(&g_ctl_settings);
    g_ctl_settings.tcs_schedule_stream_packets_immediately = 1;

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, buf_out_sz, 1252);
    tobjs.stream_if_ctx = &packet_stream_ctx;
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;

    g_ctl_settings.tcs_can_send = 1;
    tobjs.stream_if = &packetization_inside_once_stream_if;
    tobjs.ctor_flags |= SCF_DISP_RW_ONCE;

    struct lsquic_packet_out *const packet_out
        = lsquic_send_ctl_new_packet_out(&tobjs.send_ctl, 0, PNS_APP, &network_path);
    assert(packet_out);
    const size_t pad_size = packet_out->po_n_alloc
                          - 2   /* STREAM header */
                          - 5   /* 3-byte HEADERS frame */
                          - 3;
    packet_out->po_data_sz = pad_size;
    lsquic_send_ctl_scheduled_one(&tobjs.send_ctl, packet_out);

    stream = new_stream(&tobjs, 0, buf_out_sz);

    s = lsquic_stream_send_headers(stream, &headers, 0);
    assert(0 == s);

    w = lsquic_stream_write(stream, buf_in, buf_in_sz);
    assert(w >= 0);
    lsquic_stream_flush(stream);

    g_ctl_settings.tcs_can_send++;
    w = lsquic_stream_write(stream, buf_in, buf_in_sz);
    assert(w >= 0);
    lsquic_stream_flush(stream);

    /* Verify written data: */
    nw = read_from_scheduled_packets(&tobjs.send_ctl, 0, buf_out, buf_out_sz,
                                     0, &fin, 1);
    {   /* Remove framing and verify contents */
        const unsigned char *src;
        unsigned char *dst;
        uint64_t sz;
        unsigned frame_type;
        int s;

        src = buf_out;
        dst = buf_out;
        while (src < buf_out + nw)
        {
            frame_type = *src++;
            s = vint_read(src, buf_out + buf_out_sz, &sz);
            assert(s > 0);
            assert(sz < (1 << 14));
            src += s;
            if (src == buf_out + s + 1)
            {
                /* Ignore headers */
                assert(frame_type == HQFT_HEADERS);
                src += sz;
            }
            else
            {
                assert(frame_type == HQFT_DATA);
                if (src + sz > buf_out + nw)    /* Chopped DATA frame (last) */
                    sz = buf_out + nw - src;
                memmove(dst, src, sz);
                dst += sz;
                src += sz;
            }
        }
        assert(0 == memcmp(buf_in, buf_out, (uintptr_t) dst - (uintptr_t) buf_out));
    }

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    free(buf_in);
    free(buf_out);

    stream_ctor_flags &= ~SCF_IETF;
}


/* Create a new stream frame.  Each stream frame has a real packet_in to
 * back it up, just like in real code.  The contents of the packet do
 * not matter.
 */
static stream_frame_t *
new_frame_in_ext (struct test_objs *tobjs, size_t off, size_t sz, int fin,
                                                            const void *data)
{
    lsquic_packet_in_t *packet_in;
    stream_frame_t *frame;

    assert(sz <= 1370);

    packet_in = lsquic_mm_get_packet_in(&tobjs->eng_pub.enp_mm);
    if (data)
        packet_in->pi_data = (void *) data;
    else
    {
        packet_in->pi_data = lsquic_mm_get_packet_in_buf(&tobjs->eng_pub.enp_mm, 1370);
        packet_in->pi_flags |= PI_OWN_DATA;
        memset(packet_in->pi_data, 'A', sz);
    }
    /* This is not how stream frame looks in the packet: we have no
     * header.  In our test case it does not matter, as we only care
     * about stream frame.
     */
    packet_in->pi_data_sz = sz;
    packet_in->pi_refcnt = 1;

    frame = lsquic_malo_get(tobjs->eng_pub.enp_mm.malo.stream_frame);
    memset(frame, 0, sizeof(*frame));
    frame->packet_in = packet_in;
    frame->data_frame.df_offset = off;
    frame->data_frame.df_size = sz;
    frame->data_frame.df_data = &packet_in->pi_data[0];
    frame->data_frame.df_fin  = fin;

    return frame;
}


static unsigned
count_hsets (const struct lsquic_stream *stream)
{
    const struct uncompressed_headers *uh;
    unsigned count;

    count = 0;
    STAILQ_FOREACH(uh, &stream->uh, uh_next)
        ++count;
    return count;
}


static const unsigned char insert_status_103[] = {
    0xD8, 3, '1', '0', '3',  /* Insert with static name reference :status */
};


static const unsigned char insert_trailer[] = {
    0x49, 'x', '-', 't', 'r', 'a', 'i', 'l', 'e', 'r', 1, 'v',
};


static struct lsquic_stream *
init_qpack_test_objs (struct test_objs *tobjs)
{
    struct lsquic_stream *decoder;

    init_test_ctl_settings(&g_ctl_settings);
    init_test_objs(tobjs, 0x1000, 0x2000, 1252);
    tobjs->ctor_flags |= SCF_IETF;
    use_test_hset_if_with_qpack(tobjs, 4096, 1);
    decoder = new_stream(tobjs, 2, 0x1000);
    tobjs->qdh.qdh_dec_sm_out = decoder;
    tobjs->ctor_flags |= SCF_HTTP;
    return decoder;
}


static void
destroy_qpack_test_objs (struct test_objs *tobjs, struct lsquic_stream *stream,
                                                struct lsquic_stream *decoder)
{
    lsquic_stream_destroy(stream);
    assert(TAILQ_EMPTY(&tobjs->qdh.qdh_decoder.qpd_hbrcs));
    assert(tobjs->qdh.qdh_decoder.qpd_n_blocked == 0);
    tobjs->qdh.qdh_dec_sm_out = NULL;
    lsquic_stream_destroy(decoder);
    deinit_test_objs(tobjs);
}


static void
assert_hset_status (const struct test_dec_hset *hset, const char *status)
{
    assert(hset->count == 1);
    assert(hset->finalized);
    assert(hset->xhdr.name_len == 7);
    assert(0 == memcmp(lsxpack_header_get_name(&hset->xhdr), ":status", 7));
    assert(hset->xhdr.val_len == 3);
    assert(0 == memcmp(lsxpack_header_get_value(&hset->xhdr), status, 3));
}


static void
assert_initial_header_error (struct lsquic_stream *stream)
{
    char buf;

    assert(lsquic_stream_readable(stream));
    errno = 0;
    assert(-1 == lsquic_stream_read(stream, &buf, sizeof(buf)));
    assert(errno == EBADMSG);
}


enum hset_input
{
    HI_COALESCED,
    HI_SPLIT,
    HI_SUFFIX_FIRST,
};


static void
test_blocked_hset (enum hset_input input_mode, int cancel)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 2, 0, 0x80,  /* Pending dynamic :status: 103 */
        HQFT_HEADERS, 3, 0, 0, 0xD9,  /* Static :status: 200 */
    };
    struct test_objs tobjs;
    struct lsquic_stream *decoder, *stream;
    struct stream_frame *frame;
    struct test_dec_hset *hset;
    union hblock_ctx *hblock_ctx;
    unsigned char buf;
    ssize_t nr;
    unsigned i;
    int s;

    decoder = init_qpack_test_objs(&tobjs);
    tobjs.eng_pub.enp_settings.es_max_header_sets = 1;
    stream = new_stream(&tobjs, 0, 0x1000);
    if (input_mode == HI_SUFFIX_FIRST)
    {
        /* Keep both STREAM frames buffered when the prefix blocks. */
        frame = new_frame_in_ext(&tobjs, 3, sizeof(input) - 3, 0, input + 3);
        assert(0 == lsquic_stream_frame_in(stream, frame));
        assert(!lsquic_stream_readable(stream));
        assert(stream->read_offset == 0);
        assert(!stream->sm_hblock_ctx);
    }
    frame = new_frame_in_ext(&tobjs, 0,
                            input_mode == HI_COALESCED ? sizeof(input) : 3,
                            0, input);
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);
    if (input_mode == HI_SPLIT)
    {
        frame = new_frame_in_ext(&tobjs, 3, sizeof(input) - 3, 0, input + 3);
        assert(0 == lsquic_stream_frame_in(stream, frame));
    }

    assert(!lsquic_stream_readable(stream));
    assert(stream->read_offset == 3);
    assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED);
    assert(stream->sm_hq_filter.hqfi_state == HQFI_STATE_READING_PAYLOAD);
    assert(stream->sm_hq_filter.hqfi_left == 2);
    assert(stream->sm_qflags & SMQF_QPACK_DEC);
    assert(tobjs.qdh.qdh_decoder.qpd_n_blocked == 1);
    hblock_ctx = stream->sm_hblock_ctx;
    assert(hblock_ctx);

    for (i = 0; i < 3; ++i)
    {
        assert(!lsquic_stream_readable(stream));
        errno = 0;
        nr = lsquic_stream_read(stream, &buf, sizeof(buf));
        assert(nr == -1);
        assert(errno == EWOULDBLOCK);
        assert(stream->read_offset == 3);
        assert(stream->sm_hblock_ctx == hblock_ctx);
        assert(count_hsets(stream) == 0);
    }

    if (cancel)
    {
        destroy_qpack_test_objs(&tobjs, stream, decoder);
        return;
    }

    assert(0 == lsqpack_dec_enc_in(&tobjs.qdh.qdh_decoder,
                                insert_status_103, sizeof(insert_status_103)));
    assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED));
    assert(lsquic_stream_readable(stream));
    assert(stream->read_offset == 5);
    assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR));
    assert(s_abort_error.count == 0);
    assert(count_hsets(stream) == 1);
    hset = lsquic_stream_get_hset(stream);
    assert_hset_status(hset, "103");
    test_discard_hset(hset);

    assert(lsquic_stream_readable(stream));
    assert(stream->read_offset == sizeof(input));
    assert(count_hsets(stream) == 1);
    hset = lsquic_stream_get_hset(stream);
    assert_hset_status(hset, "200");
    test_discard_hset(hset);
    assert(!(stream->sm_qflags & (SMQF_QPACK_DEC|SMQF_ABORT_CONN)));
    assert(!stream->sm_hblock_ctx);

    destroy_qpack_test_objs(&tobjs, stream, decoder);
}


static void
test_blocked_headers_leave_next_headers_unread (void)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 2, 0, 0x80,  /* Pending dynamic :status: 103 */
        HQFT_HEADERS, 3, 0, 0, 0xD9,  /* Static :status: 200 */
    };
    struct test_objs tobjs;
    struct lsquic_stream *decoder, *stream;
    char buf;

    decoder = init_qpack_test_objs(&tobjs);
    stream = new_stream(&tobjs, 0, 0x1000);
    /* Buffer the suffix first, with Delta Base in its own STREAM frame,
     * then supply the prefix that blocks on Required Insert Count.
     */
    assert(0 == lsquic_stream_frame_in(stream,
        new_frame_in_ext(&tobjs, 4, sizeof(input) - 4, 0, input + 4)));
    assert(0 == lsquic_stream_frame_in(stream,
        new_frame_in_ext(&tobjs, 3, 1, 0, input + 3)));
    assert(0 == lsquic_stream_frame_in(stream,
        new_frame_in_ext(&tobjs, 0, 3, 0, input)));

    assert(NULL == lsquic_stream_get_hset(stream));
    errno = 0;
    assert(-1 == lsquic_stream_read(stream, &buf, sizeof(buf)));
    assert(errno == EWOULDBLOCK);
    assert(0 == lsquic_stream_readable(stream));
    assert(stream->read_offset == 3);

    destroy_qpack_test_objs(&tobjs, stream, decoder);
}


static void
test_blocked_hset_stops_before_next_frame (void)
{
    test_blocked_hset(HI_COALESCED, 0);
    test_blocked_hset(HI_SPLIT, 0);
    test_blocked_hset(HI_SUFFIX_FIRST, 0);
    test_blocked_hset(HI_COALESCED, 1);
    test_blocked_hset(HI_SPLIT, 1);
    test_blocked_hset(HI_SUFFIX_FIRST, 1);
}


enum trailer_input
{
    TI_COALESCED,
    TI_BUFFERED_SUFFIX,
    TI_DELAYED_SUFFIX,
};


static void
test_blocked_trailer (enum trailer_input input_mode)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 0, 0, 0xD9,
        HQFT_DATA, 2, 'h', 'i',
        HQFT_HEADERS, 3, 2, 0, 0x80,  /* Pending x-trailer: v */
    };
    struct test_objs tobjs;
    struct lsquic_stream *decoder, *stream;
    struct stream_frame *frame;
    struct test_dec_hset *hset;
    union hblock_ctx *hblock_ctx;
    unsigned i;
    ssize_t nr;
    char buf[8];

    decoder = init_qpack_test_objs(&tobjs);
    tobjs.eng_pub.enp_settings.es_max_header_sets = 1;
    stream = new_stream(&tobjs, 0, 0x1000);
    if (input_mode == TI_COALESCED)
        frame = new_frame_in_ext(&tobjs, 0, sizeof(input), 1, input);
    else
        frame = new_frame_in_ext(&tobjs, 0, 12, 0, input);
    assert(0 == lsquic_stream_frame_in(stream, frame));
    if (input_mode == TI_BUFFERED_SUFFIX)
    {
        frame = new_frame_in_ext(&tobjs, 12, 2, 1, input + 12);
        assert(0 == lsquic_stream_frame_in(stream, frame));
    }

    assert(lsquic_stream_readable(stream));
    hset = lsquic_stream_get_hset(stream);
    assert_hset_status(hset, "200");
    test_discard_hset(hset);

    /* Read DATA and encounter the blocked trailer through hq_filter_df(). */
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == 2);
    assert(0 == memcmp(buf, "hi", 2));
    assert(stream->read_offset == 12);
    assert(stream->sm_hq_filter.hqfi_left == 2);
    assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED);
    assert(stream->sm_qflags & SMQF_QPACK_DEC);
    hblock_ctx = stream->sm_hblock_ctx;
    assert(hblock_ctx);

    for (i = 0; i < 3; ++i)
    {
        errno = 0;
        nr = lsquic_stream_read(stream, buf, sizeof(buf));
        assert(nr == -1);
        assert(errno == EWOULDBLOCK);
        assert(stream->read_offset == 12);
        assert(stream->sm_hblock_ctx == hblock_ctx);
        assert(count_hsets(stream) == 0);
        assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR));
        assert(s_abort_error.count == 0);
        if (input_mode == TI_DELAYED_SUFFIX && i == 0)
        {
            frame = new_frame_in_ext(&tobjs, 12, 2, 1, input + 12);
            assert(0 == lsquic_stream_frame_in(stream, frame));
        }
    }

    assert(0 == lsqpack_dec_enc_in(&tobjs.qdh.qdh_decoder,
                                    insert_trailer, sizeof(insert_trailer)));
    assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED));
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == 0);
    assert(stream->read_offset == sizeof(input));
    assert(count_hsets(stream) == 1);
    hset = lsquic_stream_get_hset(stream);
    assert(hset->count == 1);
    assert(hset->finalized);
    assert(hset->xhdr.name_len == 9);
    assert(0 == memcmp(lsxpack_header_get_name(&hset->xhdr), "x-trailer", 9));
    assert(hset->xhdr.val_len == 1);
    assert(0 == memcmp(lsxpack_header_get_value(&hset->xhdr), "v", 1));
    test_discard_hset(hset);
    assert(0 == lsquic_stream_read(stream, buf, sizeof(buf)));
    assert(stream->stream_flags & STREAM_FIN_REACHED);
    assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR));
    assert(!(stream->sm_qflags & (SMQF_QPACK_DEC|SMQF_ABORT_CONN)));
    assert(!stream->sm_hblock_ctx);
    assert(s_abort_error.count == 0);

    destroy_qpack_test_objs(&tobjs, stream, decoder);
}


static void
test_blocked_trailers (void)
{
    test_blocked_trailer(TI_COALESCED);
    test_blocked_trailer(TI_BUFFERED_SUFFIX);
    test_blocked_trailer(TI_DELAYED_SUFFIX);
}


static void
test_blocked_trailer_late_fin (unsigned suffix_size, int insert,
                                            int separate_fin, int use_hash)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 0, 0, 0xD9,
        HQFT_DATA, 2, 'h', 'i',
        HQFT_HEADERS, 3, 2,  /* Blocks with two payload bytes remaining */
    };
    static const unsigned char suffix[] = { 0, 0x80, };
    struct test_objs tobjs;
    struct lsquic_stream *decoder, *stream;
    struct test_dec_hset *hset;
    union hblock_ctx *hblock_ctx;
    struct header_block_read_ctx *read_ctx;
    const struct data_in_iface *data_in_if;
    unsigned i;
    ssize_t nr;
    char buf[8];

    decoder = init_qpack_test_objs(&tobjs);
    /* Keep the chosen input implementation throughout the test. */
    tobjs.ctor_flags &= ~SCF_DI_AUTOSWITCH;
    if (use_hash)
        tobjs.ctor_flags |= SCF_USE_DI_HASH;
    stream = new_stream(&tobjs, 0, 0x1000);
    data_in_if = stream->data_in->di_if;
    assert(!!data_in_if->di_own_on_ok == !use_hash);
    assert(0 == lsquic_stream_frame_in(stream,
                new_frame_in_ext(&tobjs, 0, sizeof(input), 0, input)));
    assert(lsquic_stream_readable(stream));
    hset = lsquic_stream_get_hset(stream);
    assert_hset_status(hset, "200");
    test_discard_hset(hset);
    assert(2 == lsquic_stream_read(stream, buf, sizeof(buf)));
    assert(0 == memcmp(buf, "hi", 2));
    assert(stream->read_offset == sizeof(input));
    assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED);
    assert(stream->sm_hq_filter.hqfi_left == sizeof(suffix));
    hblock_ctx = stream->sm_hblock_ctx;
    read_ctx = TAILQ_FIRST(&tobjs.qdh.qdh_decoder.qpd_hbrcs);
    assert(hblock_ctx);
    assert(read_ctx);

    assert(0 == lsquic_stream_frame_in(stream,
        new_frame_in_ext(&tobjs, sizeof(input), suffix_size, !separate_fin,
                                                                    suffix)));
    if (separate_fin)
        assert(0 == lsquic_stream_frame_in(stream,
            new_frame_in_ext(&tobjs, sizeof(input) + suffix_size, 0, 1, suffix)));
    assert(stream->stream_flags & STREAM_FIN_RECVD);
    assert(stream->sm_fin_off == sizeof(input) + suffix_size);
    for (i = 0; i < 3; ++i)
    {
        errno = 0;
        nr = lsquic_stream_read(stream, buf, sizeof(buf));
        if (suffix_size < sizeof(suffix))
        {
            /* Existing read results depend on whether FIN was consumed. */
            assert(nr == 0 || (nr == -1 && errno == EWOULDBLOCK));
            assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR);
            assert(s_abort_error.count == 1);
            assert(s_abort_error.is_app == 1);
            assert(s_abort_error.error_code == HEC_FRAME_ERROR);
        }
        else
        {
            assert(nr == -1);
            assert(errno == EWOULDBLOCK);
            assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR));
            assert(!(stream->stream_flags & STREAM_FIN_REACHED));
            assert(s_abort_error.count == 0);
        }
        assert(stream->data_in->di_if == data_in_if);
        assert(stream->read_offset == sizeof(input));
        assert(stream->sm_qflags & SMQF_QPACK_DEC);
        assert(stream->sm_hblock_ctx == hblock_ctx);
        assert(TAILQ_FIRST(&tobjs.qdh.qdh_decoder.qpd_hbrcs) == read_ctx);
        assert(count_hsets(stream) == 0);
    }

    if (insert)
    {
        assert(0 == lsqpack_dec_enc_in(&tobjs.qdh.qdh_decoder,
                                    insert_trailer, sizeof(insert_trailer)));
        assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED));
        errno = 0;
        nr = lsquic_stream_read(stream, buf, sizeof(buf));
        assert(stream->data_in->di_if == data_in_if);
        if (suffix_size < sizeof(suffix))
        {
            assert(nr == 0 || (nr == -1 && errno == EWOULDBLOCK));
            assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR);
            assert(s_abort_error.count == 1);
            assert(s_abort_error.error_code == HEC_FRAME_ERROR);
            assert(count_hsets(stream) == 0);
            assert(stream->read_offset == sizeof(input));
            assert(stream->sm_qflags & SMQF_QPACK_DEC);
            assert(stream->sm_hblock_ctx == hblock_ctx);
            assert(TAILQ_FIRST(&tobjs.qdh.qdh_decoder.qpd_hbrcs) == read_ctx);
        }
        else
        {
            assert(nr == 0);
            assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR));
            assert(s_abort_error.count == 0);
            assert(stream->read_offset == sizeof(input) + sizeof(suffix));
            assert(count_hsets(stream) == 1);
            hset = lsquic_stream_get_hset(stream);
            assert(hset->count == 1);
            assert(hset->finalized);
            assert(hset->xhdr.name_len == 9);
            assert(0 == memcmp(lsxpack_header_get_name(&hset->xhdr),
                                                        "x-trailer", 9));
            assert(hset->xhdr.val_len == 1);
            assert(0 == memcmp(lsxpack_header_get_value(&hset->xhdr), "v", 1));
            test_discard_hset(hset);
            assert(stream->stream_flags & STREAM_FIN_REACHED);
            assert(!(stream->sm_qflags & SMQF_QPACK_DEC));
            assert(!stream->sm_hblock_ctx);
        }
    }

    destroy_qpack_test_objs(&tobjs, stream, decoder);
}


static void
test_blocked_trailers_with_late_fin (void)
{
    unsigned suffix_size;
    int insert, separate_fin, use_hash;

    for (use_hash = 0; use_hash <= 1; ++use_hash)
        for (separate_fin = 0; separate_fin <= 1; ++separate_fin)
            for (suffix_size = 0; suffix_size <= 2; ++suffix_size)
                for (insert = 0; insert <= 1; ++insert)
                    test_blocked_trailer_late_fin(suffix_size, insert,
                                                    separate_fin, use_hash);
}


enum header_completion_error
{
    HCE_FINALIZE,
    HCE_DELIVERY,
    HCE_DECODER_WRITE,
};


static void
test_header_completion_error (enum header_completion_error error, int fin)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 2, 0, 0x80,
    };
    static const unsigned char next[] = {
        HQFT_HEADERS, 3, 0, 0, 0xD9,
    };
    struct test_objs tobjs;
    struct lsquic_stream *decoder, *stream;
    struct stream_frame *frame;
    struct test_dec_hset *hset;
    char buf;

    decoder = init_qpack_test_objs(&tobjs);
    assert(0 == lsqpack_dec_enc_in(&tobjs.qdh.qdh_decoder,
                                insert_status_103, sizeof(insert_status_103)));
    stream = new_stream(&tobjs, 0, 0x1000);
    frame = new_frame_in_ext(&tobjs, 0, 3, 0, input);
    assert(0 == lsquic_stream_frame_in(stream, frame));
    assert(!lsquic_stream_readable(stream));
    assert(stream->sm_qflags & SMQF_QPACK_DEC);

    switch (error)
    {
    case HCE_FINALIZE:
        s_test_hset_finalize_error = 1;
        break;
    case HCE_DELIVERY:
        /* Force lsquic_stream_uh_in() to reject the completed set. */
        stream->sm_bflags &= ~SMBF_USE_HEADERS;
        break;
    case HCE_DECODER_WRITE:
        decoder->stream_flags |= STREAM_U_WRITE_DONE;
        break;
    }
    if (!fin)
    {
        /* Buffer the next frame before filling the gap, so the read loop
         * must stop on ERROR even at a STREAM frame boundary.
         */
        frame = new_frame_in_ext(&tobjs, sizeof(input), sizeof(next), 0, next);
        assert(0 == lsquic_stream_frame_in(stream, frame));
    }
    frame = new_frame_in_ext(&tobjs, 3, 2, fin, input + 3);
    assert(0 == lsquic_stream_frame_in(stream, frame));
    assert(lsquic_stream_readable(stream));
    if (error == HCE_FINALIZE)
    {
        assert(s_abort_error.count == 1);
        assert(s_abort_error.is_app == 1);
        assert(s_abort_error.error_code == HEC_MESSAGE_ERROR);
    }
    else
        assert(s_abort_error.count == 0);
    assert(stream->read_offset == sizeof(input));
    assert(stream->sm_hq_filter.hqfi_left == 0);
    assert(stream->sm_hq_filter.hqfi_state == HQFI_STATE_FRAME_HEADER_BEGIN);
    assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR);
    assert(stream->sm_qflags & SMQF_ABORT_CONN);
    assert(TAILQ_FIRST(&tobjs.conn_pub.service_streams) == stream);
    assert(!(stream->sm_qflags & SMQF_QPACK_DEC));
    assert(!stream->sm_hblock_ctx);
    assert(TAILQ_EMPTY(&tobjs.qdh.qdh_decoder.qpd_hbrcs));
    assert(count_hsets(stream) == (error == HCE_DECODER_WRITE));

    s_test_hset_finalize_error = 0;
    stream->sm_bflags |= SMBF_USE_HEADERS;
    decoder->stream_flags &= ~STREAM_U_WRITE_DONE;
    if (error != HCE_DECODER_WRITE)
        assert_initial_header_error(stream);
    else
    {
        /* Claim the delivered set, then exercise the filtered-read path.
         * The buffered next HEADERS must not start decoding after ERROR.
         */
        hset = lsquic_stream_get_hset(stream);
        assert_hset_status(hset, "103");
        test_discard_hset(hset);
        assert(lsquic_stream_readable(stream));
        assert(lsquic_stream_read(stream, &buf, sizeof(buf)) == (fin ? 0 : -1));
        assert(count_hsets(stream) == 0);
        assert(stream->read_offset == sizeof(input));
        assert(s_abort_error.count == 0);
    }
    destroy_qpack_test_objs(&tobjs, stream, decoder);
}


static void
test_header_completion_errors (void)
{
    int fin;

    for (fin = 0; fin <= 1; ++fin)
    {
        test_header_completion_error(HCE_FINALIZE, fin);
        test_header_completion_error(HCE_DELIVERY, fin);
        test_header_completion_error(HCE_DECODER_WRITE, fin);
    }
}


enum prefix_fin
{
    PF_NONE,
    PF_SAME_FRAME,
    PF_LATER_FRAME,
};


static void
test_exhausted_qpack_prefix (unsigned ric_tail, int split,
                                    enum prefix_fin fin_mode, int insert)
{
    /* The declared field section ends before the mandatory Delta Base. */
    const unsigned char input[] = { HQFT_HEADERS, 2, 0xFF, ric_tail, };
    static const unsigned char next[] = {
        HQFT_HEADERS, 3, 0, 0, 0xD9,
    };
    struct test_objs tobjs;
    struct lsquic_stream *decoder, *stream;
    struct stream_frame *frame;
    union hblock_ctx *hblock_ctx;
    struct header_block_read_ctx *read_ctx;
    unsigned char inserts[2 * 128];
    uint64_t offset;
    unsigned i, state;
    int pending;

    decoder = init_qpack_test_objs(&tobjs);
    for (i = 0; i < 128; ++i)
    {
        inserts[2 * i] = 0xC0;   /* Insert :authority with an empty value */
        inserts[2 * i + 1] = 0;
    }
    assert(0 == lsqpack_dec_enc_in(&tobjs.qdh.qdh_decoder,
                                            inserts, 2 * (126 + ric_tail)));
    stream = new_stream(&tobjs, 0, 0x1000);
    if (split)
    {
        frame = new_frame_in_ext(&tobjs, 0, 3, 0, input);
        assert(0 == lsquic_stream_frame_in(stream, frame));
        if (!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR))
            assert(!lsquic_stream_readable(stream));
        frame = new_frame_in_ext(&tobjs, 3, 1,
                                            fin_mode == PF_SAME_FRAME, input + 3);
    }
    else
        frame = new_frame_in_ext(&tobjs, 0, sizeof(input),
                                            fin_mode == PF_SAME_FRAME, input);
    assert(0 == lsquic_stream_frame_in(stream, frame));
    assert(lsquic_stream_readable(stream));
    assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR);
    assert(s_abort_error.count == 1);
    assert(s_abort_error.is_app == 1);
    assert(s_abort_error.error_code == HEC_QPACK_DECOMPRESSION_FAILED);
    assert_initial_header_error(stream);
    hblock_ctx = stream->sm_hblock_ctx;
    read_ctx = TAILQ_FIRST(&tobjs.qdh.qdh_decoder.qpd_hbrcs);
    offset = stream->read_offset;
    state = stream->sm_hq_filter.hqfi_state;
    pending = !!(stream->sm_qflags & SMQF_QPACK_DEC);
    /* The decoder may itself reject the incomplete prefix.  If it blocks,
     * the stream must retain that context and reject at the frame boundary.
     */
    if (pending)
    {
        assert(hblock_ctx);
        assert(read_ctx);
        assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED);
        assert(stream->sm_hq_filter.hqfi_left == 0);
        assert(state == HQFI_STATE_FRAME_HEADER_BEGIN);
        assert(offset == sizeof(input));
    }
    else
    {
        assert(!hblock_ctx);
        assert(!read_ctx);
        assert(offset <= sizeof(input));
    }

    if (fin_mode == PF_LATER_FRAME)
    {
        frame = new_frame_in_ext(&tobjs, sizeof(input), 0, 1, input);
        assert(0 == lsquic_stream_frame_in(stream, frame));
    }
    else if (fin_mode == PF_NONE)
    {
        frame = new_frame_in_ext(&tobjs, sizeof(input), sizeof(next), 0, next);
        assert(0 == lsquic_stream_frame_in(stream, frame));
    }
    if (insert)
    {
        assert(0 == lsqpack_dec_enc_in(&tobjs.qdh.qdh_decoder,
                                                    inserts, sizeof(inserts)));
        assert(!(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED));
        if (fin_mode == PF_NONE)
        {
            frame = new_frame_in_ext(&tobjs, sizeof(input) + sizeof(next),
                                                        sizeof(next), 1, next);
            assert(0 == lsquic_stream_frame_in(stream, frame));
        }
    }
    /* Each helper call attempts a read.  Repeating it must preserve the
     * terminal error and decoder ownership without issuing another abort.
     */
    for (i = 0; i < 2; ++i)
    {
        assert_initial_header_error(stream);
        assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_ERROR);
        assert(stream->sm_hq_filter.hqfi_state == state);
        assert(stream->read_offset == offset);
        assert(stream->sm_hblock_ctx == hblock_ctx);
        assert(TAILQ_FIRST(&tobjs.qdh.qdh_decoder.qpd_hbrcs) == read_ctx);
        assert(!!(stream->sm_qflags & SMQF_QPACK_DEC) == pending);
        assert(count_hsets(stream) == 0);
        assert(s_abort_error.count == 1);
        assert(s_abort_error.error_code == HEC_QPACK_DECOMPRESSION_FAILED);
    }

    destroy_qpack_test_objs(&tobjs, stream, decoder);
}


static void
test_truncated_blocked_frame (void)
{
    /* FIN arrives before the declared HEADERS payload has been received. */
    static const unsigned char input[] = { HQFT_HEADERS, 3, 2, };
    struct test_objs tobjs;
    struct lsquic_stream *decoder, *stream;
    union hblock_ctx *hblock_ctx;

    decoder = init_qpack_test_objs(&tobjs);
    stream = new_stream(&tobjs, 0, 0x1000);
    assert(0 == lsquic_stream_frame_in(stream,
                    new_frame_in_ext(&tobjs, 0, sizeof(input), 1, input)));
    assert_initial_header_error(stream);
    assert(stream->sm_hq_filter.hqfi_flags & HQFI_FLAG_BLOCKED);
    assert(stream->sm_hq_filter.hqfi_left == 2);
    assert(s_abort_error.count == 1);
    assert(s_abort_error.error_code == HEC_FRAME_ERROR);
    hblock_ctx = stream->sm_hblock_ctx;
    assert(hblock_ctx);

    assert(0 == lsqpack_dec_enc_in(&tobjs.qdh.qdh_decoder,
                                insert_status_103, sizeof(insert_status_103)));
    assert_initial_header_error(stream);
    assert(stream->sm_hblock_ctx == hblock_ctx);
    assert(stream->read_offset == sizeof(input));
    assert(count_hsets(stream) == 0);
    assert(s_abort_error.count == 1);
    assert(s_abort_error.error_code == HEC_FRAME_ERROR);
    destroy_qpack_test_objs(&tobjs, stream, decoder);
}


static void
test_qpack_error_prevents_resume (void)
{
    unsigned ric_tail;
    int split, insert;
    enum prefix_fin fin_mode;

    for (ric_tail = 0; ric_tail <= 1; ++ric_tail)
        for (split = 0; split <= 1; ++split)
            for (fin_mode = PF_NONE; fin_mode <= PF_LATER_FRAME; ++fin_mode)
                for (insert = 0; insert <= 1; ++insert)
                    test_exhausted_qpack_prefix(ric_tail, split, fin_mode, insert);
    test_truncated_blocked_frame();
}


static const char *const coalesced_statuses[] = { "103", "200", "404", };
static unsigned n_synchronously_claimed;


static void
claim_hset_synchronously (lsquic_stream_t *stream, lsquic_stream_ctx_t *h)
{
    struct test_dec_hset *hset;

    hset = lsquic_stream_get_hset(stream);
    assert(hset);
    assert(n_synchronously_claimed
                < sizeof(coalesced_statuses) / sizeof(coalesced_statuses[0]));
    assert_hset_status(hset, coalesced_statuses[n_synchronously_claimed++]);
    test_discard_hset(hset);
}


static const struct lsquic_stream_if synchronous_hset_stream_if =
{
    .on_new_stream = on_new_stream,
    .on_close      = on_close,
    .on_hset_in    = claim_hset_synchronously,
};


static void
test_coalesced_hsets_at_limit (unsigned limit)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 24,  /* :status 103 */
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 25,  /* :status 200 */
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 27,  /* :status 404 */
    };
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    struct test_dec_hset *hset;
    unsigned i;
    int s;

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
    tobjs.eng_pub.enp_settings.es_max_header_sets = limit;
    use_test_hset_if(&tobjs);

    stream = new_stream(&tobjs, 0, 0x1000);
    frame = new_frame_in_ext(&tobjs, 0, sizeof(input), 0, input);
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);

    assert(lsquic_stream_readable(stream));
    assert(count_hsets(stream) == limit);
    assert(stream->read_offset == limit * 5);

    for (i = 0; i < sizeof(coalesced_statuses)
                                / sizeof(coalesced_statuses[0]); ++i)
    {
        if (STAILQ_EMPTY(&stream->uh))
            assert(lsquic_stream_readable(stream));
        assert(count_hsets(stream) <= limit);

        hset = lsquic_stream_get_hset(stream);
        assert(hset);
        assert_hset_status(hset, coalesced_statuses[i]);
        assert(count_hsets(stream) < limit);
        test_discard_hset(hset);
    }

    assert(stream->read_offset == sizeof(input));

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_synchronous_hset_claims_continue (void)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 24,  /* :status 103 */
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 25,  /* :status 200 */
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 27,  /* :status 404 */
    };
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    int s;

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
    tobjs.eng_pub.enp_settings.es_max_header_sets = 1;
    tobjs.stream_if = &synchronous_hset_stream_if;
    use_test_hset_if(&tobjs);

    n_synchronously_claimed = 0;
    stream = new_stream(&tobjs, 0, 0x1000);
    frame = new_frame_in_ext(&tobjs, 0, sizeof(input), 0, input);
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);

    (void) lsquic_stream_readable(stream);
    assert(n_synchronously_claimed
                == sizeof(coalesced_statuses) / sizeof(coalesced_statuses[0]));
    assert(STAILQ_EMPTY(&stream->uh));
    assert(stream->read_offset == sizeof(input));

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_last_frame_hset_is_readable (void)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 25,  /* :status 200 */
    };
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    struct test_dec_hset *hset;
    int s;

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
    use_test_hset_if(&tobjs);

    stream = new_stream(&tobjs, 0, 0x1000);
    frame = new_frame_in_ext(&tobjs, 0, sizeof(input), 0, input);
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);

    assert(lsquic_stream_readable(stream));
    assert(stream->read_offset == sizeof(input));
    assert(count_hsets(stream) == 1);
    hset = lsquic_stream_get_hset(stream);
    assert_hset_status(hset, "200");
    test_discard_hset(hset);

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_coalesced_hsets_are_throttled (void)
{
    test_coalesced_hsets_at_limit(1);
    test_coalesced_hsets_at_limit(2);
    test_coalesced_hsets_at_limit(3);
    test_synchronous_hset_claims_continue();
    test_last_frame_hset_is_readable();
}


static void
test_data_waits_for_hset_claim_layout (int split_before_data)
{
    static const unsigned char input[] = {
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 24,  /* :status 103 */
        HQFT_HEADERS, 3, 0, 0, 0xC0 | 25,  /* :status 200 */
        HQFT_DATA,    1, 'x',
    };
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    struct test_dec_hset *hset;
    unsigned char buf[1] = { 0xFF, };
    ssize_t nr;
    int s;

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
    tobjs.eng_pub.enp_settings.es_max_header_sets = 1;
    use_test_hset_if(&tobjs);

    stream = new_stream(&tobjs, 0, 0x1000);
    frame = new_frame_in_ext(&tobjs, 0,
                split_before_data ? sizeof(input) - 3 : sizeof(input),
                !split_before_data, input);
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);
    if (split_before_data)
    {
        frame = new_frame_in_ext(&tobjs, sizeof(input) - 3, 3, 1,
                                                    input + sizeof(input) - 3);
        s = lsquic_stream_frame_in(stream, frame);
        assert(s == 0);
    }

    assert(lsquic_stream_readable(stream));
    assert(count_hsets(stream) == 1);
    assert(stream->read_offset == 5);
    hset = lsquic_stream_get_hset(stream);
    assert(hset);
    assert_hset_status(hset, "103");
    test_discard_hset(hset);

    /* The final response headers become available during this read.  DATA
     * following them in the same buffered frame must not be returned yet.
     */
    errno = 0;
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == -1);
    assert(errno == EWOULDBLOCK);
    assert(buf[0] == 0xFF);
    assert(count_hsets(stream) == 1);
    assert(stream->read_offset == sizeof(input) - 3);
    assert(!(stream->stream_flags & STREAM_FIN_REACHED));

    hset = lsquic_stream_get_hset(stream);
    assert(hset);
    assert_hset_status(hset, "200");
    test_discard_hset(hset);

    assert(lsquic_stream_readable(stream));

    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == 1);
    assert(buf[0] == 'x');
    assert(stream->read_offset == sizeof(input));
    assert(stream->stream_flags & STREAM_FIN_REACHED);

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);
    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_data_waits_for_hset_claim (void)
{
    test_data_waits_for_hset_claim_layout(0);
    test_data_waits_for_hset_claim_layout(1);
}


/* Receiving DATA frame with zero payload should result in lsquic_stream_read()
 * returning -1.
 */
static void
test_reading_zero_size_data_frame (void)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    ssize_t nr;
    int s;
    unsigned char buf[2];

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;

    stream = new_stream(&tobjs, 0, 0x1000);

    /* Fake out reading of HEADERS frame: */
    stream->stream_flags |= STREAM_HAVE_UH;
    stream->sm_hq_filter.hqfi_flags |= HQFI_FLAG_HEADER;

    /* One-byte DATA frame */
    frame = new_frame_in_ext(&tobjs, 0, 3, 0, (uint8_t[3]){ 0, 1, 'a', });
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);     /* Self-check */

    /* Zero-length DATA frame */
    frame = new_frame_in_ext(&tobjs, 3, 2, 0, (uint8_t[2]){ 0, 0, });
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);     /* Self-check */

    assert(stream->read_offset == 2);   /* Self-check */

    /* Read 'a' */
    nr = lsquic_stream_read(stream, buf, 1);
    assert(nr == 1);
    assert(buf[0] == 'a');

    /* Check that read returns -1 */
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == -1);

    /* DATA frame was consumed: */
    assert(stream->read_offset == 5);

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);

    stream_ctor_flags &= ~SCF_IETF;
}


/* Receiving DATA frame with zero payload should result in lsquic_stream_read()
 * returning -1.
 */
static void
test_reading_zero_size_data_frame_scenario2 (void)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    ssize_t nr;
    int s;
    unsigned char buf[2];

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;

    stream = new_stream(&tobjs, 0, 0x1000);

    /* Fake out reading of HEADERS frame: */
    stream->stream_flags |= STREAM_HAVE_UH;
    stream->sm_hq_filter.hqfi_flags |= HQFI_FLAG_HEADER;

    /* Zero-length DATA frame */
    frame = new_frame_in_ext(&tobjs, 0, 5, 0, (uint8_t[5]){ 0, 1, 'a', 0, 0, });
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);     /* Self-check */

    assert(stream->read_offset == 2);   /* Self-check */

    /* Read 'a' */
    nr = lsquic_stream_read(stream, buf, 1);
    assert(nr == 1);
    assert(buf[0] == 'a');

    /* Check that read returns -1 */
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == -1);

    /* DATA frame was consumed: */
    assert(stream->read_offset == 5);

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);

    stream_ctor_flags &= ~SCF_IETF;
}


/* Receiving DATA frame with zero payload should result in lsquic_stream_read()
 * returning -1.
 */
static void
test_reading_zero_size_data_frame_scenario3 (void)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    ssize_t nr;
    int s;
    unsigned char buf[2];

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;

    stream = new_stream(&tobjs, 0, 0x1000);

    /* Fake out reading of HEADERS frame: */
    stream->stream_flags |= STREAM_HAVE_UH;
    stream->sm_hq_filter.hqfi_flags |= HQFI_FLAG_HEADER;

    /* Zero-length DATA frame */
    frame = new_frame_in_ext(&tobjs, 0, 4, 0, (uint8_t[4]){ 0, 1, 'a', 0, });
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);     /* Self-check */

    assert(stream->read_offset == 2);   /* Self-check */

    /* Read 'a' */
    nr = lsquic_stream_read(stream, buf, 1);
    assert(nr == 1);
    assert(buf[0] == 'a');

    /* Check that read returns -1 */
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == -1);

    /* Zero-length DATA frame */
    frame = new_frame_in_ext(&tobjs, 4, 1, 0, (uint8_t[1]){ 0, });
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);     /* Self-check */

    /* Check that read returns -1 */
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == -1);

    /* DATA frame was consumed: */
    assert(stream->read_offset == 5);

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);

    stream_ctor_flags &= ~SCF_IETF;
}


static void
expect_header_block_result (struct lsxpack_header *hdrs, unsigned count,
                            int expect_abort,
                            unsigned long long content_len, int initial_errno)
{
    struct test_objs sender, receiver;
    struct lsquic_stream *send_stream, *recv_stream;
    struct stream_frame *frame;
    struct test_dec_hset *hset;
    struct lsquic_http_headers headers = {
        .count = count,
        .headers = hdrs,
    };
    size_t nw;
    int fin, s;
    unsigned char buf[0x1000];

    init_test_ctl_settings(&g_ctl_settings);
    g_ctl_settings.tcs_schedule_stream_packets_immediately = 1;

    stream_ctor_flags |= SCF_IETF;

    init_test_objs(&sender, 0x1000, 0x2000, 1252);
    sender.ctor_flags |= SCF_HTTP|SCF_IETF;
    send_stream = new_stream(&sender, 0, 0x1000);
    s = lsquic_stream_send_headers(send_stream, &headers, 0);
    assert(0 == s);
    lsquic_stream_flush(send_stream);

    nw = read_from_scheduled_packets(&sender.send_ctl, 0, buf, sizeof(buf),
                                                                    0, &fin, 0);
    assert(nw > 0);

    init_test_objs(&receiver, 0x1000, 0x2000, 1252);
    receiver.ctor_flags |= SCF_HTTP|SCF_IETF;
    receiver.lconn.cn_flags |= LSCONN_SERVER;
    use_test_hset_if(&receiver);
    recv_stream = new_stream(&receiver, 0, 0x1000);

    frame = new_frame_in_ext(&receiver, 0, nw, fin, buf);
    errno = initial_errno;
    s = lsquic_stream_frame_in(recv_stream, frame);
    assert(0 == s);

    if (expect_abort)
    {
        assert(lsquic_stream_readable(recv_stream));
        assert(s_abort_error.count == 1);
        assert(s_abort_error.is_app == 1);
        assert(s_abort_error.error_code == HEC_MESSAGE_ERROR);

        hset = lsquic_stream_get_hset(recv_stream);
        assert(hset == NULL);
    }
    else
    {
        assert(s_abort_error.count == 0);
        assert(recv_stream->sm_bflags & SMBF_VERIFY_CL);
        assert(recv_stream->sm_cont_len == content_len);

        hset = lsquic_stream_get_hset(recv_stream);
        assert(hset != NULL);
        assert(hset->count == count);
        assert(hset->finalized);
        test_discard_hset(hset);
    }

    lsquic_stream_destroy(recv_stream);
    deinit_test_objs(&receiver);
    lsquic_stream_destroy(send_stream);
    deinit_test_objs(&sender);

    stream_ctor_flags &= ~SCF_IETF;
}


static void
expect_header_block_abort (struct lsxpack_header *hdrs, unsigned count)
{
    expect_header_block_result(hdrs, count, 1, 0, 0);
}


static void
expect_header_block_accept (struct lsxpack_header *hdrs, unsigned count,
                                                unsigned long long content_len)
{
    expect_header_block_result(hdrs, count, 0, content_len, 0);
}


static void
test_invalid_content_length_is_rejected (void)
{
    struct lsxpack_header req_hdrs_arr[] = {
        { XHDR(":method", "GET") },
        { XHDR(":scheme", "https") },
        { XHDR(":path", "/") },
        { XHDR(":authority", "example.com") },
        { XHDR("content-length", "xyz") },
    };

    expect_header_block_abort(req_hdrs_arr,
                sizeof(req_hdrs_arr) / sizeof(req_hdrs_arr[0]));
}


static void
test_duplicate_content_length_is_accepted (void)
{
    struct lsxpack_header req_hdrs_arr[] = {
        { XHDR(":method", "GET") },
        { XHDR(":scheme", "https") },
        { XHDR(":path", "/") },
        { XHDR(":authority", "example.com") },
        { XHDR("content-length", "42") },
        { XHDR("content-length", "42") },
    };

    expect_header_block_accept(req_hdrs_arr,
                sizeof(req_hdrs_arr) / sizeof(req_hdrs_arr[0]), 42);
}


static void
test_conflicting_content_length_is_rejected (void)
{
    struct lsxpack_header req_hdrs_arr[] = {
        { XHDR(":method", "GET") },
        { XHDR(":scheme", "https") },
        { XHDR(":path", "/") },
        { XHDR(":authority", "example.com") },
        { XHDR("content-length", "1") },
        { XHDR("content-length", "2") },
    };

    expect_header_block_abort(req_hdrs_arr,
                sizeof(req_hdrs_arr) / sizeof(req_hdrs_arr[0]));
}


static void
test_invalid_content_length_syntax_is_rejected (void)
{
    struct lsxpack_header plus_arr[] = {
        { XHDR(":status", "200") },
        { XHDR("content-length", "+1") },
    };
    struct lsxpack_header space_arr[] = {
        { XHDR(":status", "200") },
        { XHDR("content-length", " 1") },
    };
    struct lsxpack_header empty_arr[] = {
        { XHDR(":status", "200") },
        { XHDR("content-length", "") },
    };

    expect_header_block_abort(plus_arr,
                                sizeof(plus_arr) / sizeof(plus_arr[0]));
    expect_header_block_abort(space_arr,
                                sizeof(space_arr) / sizeof(space_arr[0]));
    expect_header_block_abort(empty_arr,
                                sizeof(empty_arr) / sizeof(empty_arr[0]));
}


static size_t
read_without_fin (void *ctx, const unsigned char *buf, size_t len, int fin)
{
    assert(!fin);
    assert(len <= 4);
    memcpy(ctx, buf, len);
    return len;
}


static void
test_content_length_overrun_blocks_payload_delivery (void)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    ssize_t nr;
    int s;
    unsigned char buf[4];

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
    tobjs.lconn.cn_flags |= LSCONN_SERVER;

    stream = new_stream(&tobjs, 0, 0x1000);

    stream->stream_flags |= STREAM_HAVE_UH;
    stream->sm_hq_filter.hqfi_flags |= HQFI_FLAG_HEADER;
    assert(0 == lsquic_stream_verify_len(stream, 1));

    frame = new_frame_in_ext(&tobjs, 0, 4, 1,
                                    (unsigned char []){ 0, 2, 'a', 'b', });
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);

    /* Stream error, not connection error.  The read fails, so that the
     * request is not taken for a complete one.
     */
    errno = 0;
    nr = lsquic_stream_readf(stream, read_without_fin, buf);
    assert(nr == -1);
    assert(errno == EBADMSG);
    assert(s_abort_error.count == 0);
    assert(stream->sm_qflags & SMQF_SEND_RST);
    assert(stream->error_code == HEC_MESSAGE_ERROR);
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == -1);

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);

    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_request_content_length_without_data (void)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    ssize_t nr;
    int s;
    unsigned char buf[1];

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
    tobjs.lconn.cn_flags |= LSCONN_SERVER;

    stream = new_stream(&tobjs, 0, 0x1000);

    /* Fake out completed headers and a parsed Content-Length: 1. */
    stream->stream_flags |= STREAM_HAVE_UH;
    stream->sm_hq_filter.hqfi_flags |= HQFI_FLAG_HEADER;
    assert(0 == lsquic_stream_verify_len(stream, 1));

    frame = new_frame_in_ext(&tobjs, 0, 0, 1, (unsigned char []){ 0, });
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);

    /* Stream error, not connection error.  The read fails, so that the
     * request is not taken for a complete one.
     */
    errno = 0;
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == -1);
    assert(errno == EBADMSG);
    assert(s_abort_error.count == 0);
    assert(stream->sm_qflags & SMQF_SEND_RST);
    assert(stream->error_code == HEC_MESSAGE_ERROR);
    nr = lsquic_stream_read(stream, buf, sizeof(buf));
    assert(nr == -1);

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);

    stream_ctor_flags &= ~SCF_IETF;
}


/* The body is shorter than Content-Length.  The bytes that arrived are
 * delivered.  The read after them fails instead of returning EOF.
 */
static void
test_content_length_underrun_fails_read (int separate_fin)
{
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct stream_frame *frame;
    ssize_t nr;
    int s;
    unsigned char buf[4];

    init_test_ctl_settings(&g_ctl_settings);

    stream_ctor_flags |= SCF_IETF;
    init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
    tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
    tobjs.lconn.cn_flags |= LSCONN_SERVER;

    stream = new_stream(&tobjs, 0, 0x1000);

    stream->stream_flags |= STREAM_HAVE_UH;
    stream->sm_hq_filter.hqfi_flags |= HQFI_FLAG_HEADER;
    assert(0 == lsquic_stream_verify_len(stream, 2));

    frame = new_frame_in_ext(&tobjs, 0, 3, !separate_fin,
                                    (unsigned char []){ 0, 1, 'a', });
    s = lsquic_stream_frame_in(stream, frame);
    assert(s == 0);

    nr = lsquic_stream_readf(stream, read_without_fin, buf);
    assert(nr == 1);
    assert(buf[0] == 'a');
    if (separate_fin)
    {
        frame = new_frame_in_ext(&tobjs, 3, 0, 1, buf);
        assert(0 == lsquic_stream_frame_in(stream, frame));
    }
    errno = 0;
    nr = lsquic_stream_readf(stream, read_without_fin, buf);
    assert(nr == -1);
    assert(errno == EBADMSG);
    assert(s_abort_error.count == 0);
    assert(stream->sm_qflags & SMQF_SEND_RST);
    assert(stream->error_code == HEC_MESSAGE_ERROR);
    assert(!(stream->stream_flags & STREAM_FIN_REACHED));

    lsquic_stream_destroy(stream);
    deinit_test_objs(&tobjs);

    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_client_content_length_after_shutdown (void)
{
    enum { WRITE_BLOCKED, FIN_QUEUED, FIN_IN_FLIGHT, FIN_ACKED } state;
    struct test_objs tobjs;
    struct lsquic_stream *stream;
    struct lsquic_packet_out *packet;
    struct stream_frame *frame;
    struct ack_info ack = { .pns = PNS_APP, .n_ranges = 1 };
    struct lsxpack_header hdrs[] = {
        { XHDR(":method", "GET") },
        { XHDR(":scheme", "https") },
        { XHDR(":path", "/") },
        { XHDR(":authority", "example.com") },
    };
    struct lsquic_http_headers headers = {
        .headers = hdrs,
        .count = sizeof(hdrs) / sizeof(hdrs[0]),
    };
    unsigned char buf[4];
    unsigned underrun;
    ssize_t nr;

    stream_ctor_flags |= SCF_IETF;
    for (state = WRITE_BLOCKED; state <= FIN_ACKED; ++state)
        for (underrun = 0; underrun <= 1; ++underrun)
        {
            init_test_ctl_settings(&g_ctl_settings);
            init_test_objs(&tobjs, 0x1000, 0x2000, 1252);
            tobjs.ctor_flags |= SCF_HTTP|SCF_IETF;
            tobjs.lconn.cn_flags |= LSCONN_HANDSHAKE_DONE;
            tobjs.send_ctl.sc_flags |= SC_IETF;
            stream = new_stream(&tobjs, 0, 0x1000);
            stream->stream_flags |= STREAM_HAVE_UH;
            stream->sm_hq_filter.hqfi_flags |= HQFI_FLAG_HEADER;
            assert(HEC_NO_ERROR == lsquic_stream_ss_error_code(stream));
            assert(0 == lsquic_stream_send_headers(stream, &headers, 0));
            assert(7 == lsquic_stream_write(stream, "request", 7));
            if (state == WRITE_BLOCKED)
                g_ctl_settings.tcs_can_send = 0;
            assert(0 == lsquic_stream_shutdown(stream, 1));
            assert(stream->stream_flags & STREAM_U_WRITE_DONE);
            if (state == WRITE_BLOCKED)
            {
                assert(!(stream->stream_flags & STREAM_FIN_SENT));
                assert(stream->sm_n_buffered > 0);
            }
            else
            {
                assert(stream->stream_flags & STREAM_FIN_SENT);
                assert(stream->n_unacked > 0);
                if (state >= FIN_IN_FLIGHT)
                {
                    packet = lsquic_send_ctl_next_packet_to_send(
                                                        &tobjs.send_ctl, 0);
                    assert(packet);
                    ack.ranges[0].low = ack.ranges[0].high = packet->po_packno;
                    packet->po_sent = 1000;
                    assert(0 == lsquic_send_ctl_sent_packet(&tobjs.send_ctl,
                                                                    packet));
                    if (state == FIN_ACKED)
                    {
                        assert(0 == lsquic_send_ctl_got_ack(&tobjs.send_ctl,
                                                    &ack, 2000, 2000));
                        assert(0 == stream->n_unacked);
                    }
                }
            }

            if (underrun)
            {
                assert(0 == lsquic_stream_verify_len(stream, 2));
                frame = new_frame_in_ext(&tobjs, 0, 3, 1,
                                        (unsigned char []){ 0, 1, 'a' });
            }
            else
            {
                assert(0 == lsquic_stream_verify_len(stream, 1));
                frame = new_frame_in_ext(&tobjs, 0, 4, 0,
                                        (unsigned char []){ 0, 2, 'a', 'b' });
            }
            assert(0 == lsquic_stream_frame_in(stream, frame));
            nr = lsquic_stream_readf(stream, read_without_fin, buf);
            if (underrun)
                assert(nr == 1 && buf[0] == 'a');
            else
                assert(nr == -1 && errno == EBADMSG);
            assert(-1 == lsquic_stream_readf(stream, read_without_fin, buf));
            assert(errno == EBADMSG);
            assert(0 == s_abort_error.count);
            assert(0 == stream->sm_n_buffered);
            if (state == FIN_ACKED)
                assert(!(stream->sm_qflags & SMQF_SEND_RST));
            else
            {
                assert(stream->sm_qflags & SMQF_SEND_RST);
                assert(stream->error_code == HEC_MESSAGE_ERROR);
            }
            assert(stream->sm_qflags & SMQF_SEND_STOP_SENDING);
            assert(HEC_MESSAGE_ERROR == lsquic_stream_ss_error_code(stream));
            assert(0 == lsquic_send_ctl_n_scheduled(&tobjs.send_ctl));
            assert(TAILQ_FIRST(&tobjs.conn_pub.sending_streams) == stream);
            assert(TAILQ_NEXT(stream, next_send_stream) == NULL);
            assert(0 == lsquic_stream_close(stream));
            assert(stream->sm_qflags & SMQF_SEND_STOP_SENDING);
            assert(HEC_MESSAGE_ERROR == lsquic_stream_ss_error_code(stream));
            if (underrun)
                assert(!(stream->sm_qflags & SMQF_WAIT_FIN_OFF));
            else
                assert(stream->sm_qflags & SMQF_WAIT_FIN_OFF);

            lsquic_stream_destroy(stream);
            deinit_test_objs(&tobjs);
        }
    stream_ctor_flags &= ~SCF_IETF;
}


static void
test_content_length_max_value_ignores_stale_errno (void)
{
    struct lsxpack_header hdrs[] = {
        { XHDR(":method", "GET") },
        { XHDR(":scheme", "https") },
        { XHDR(":path", "/") },
        { XHDR(":authority", "example.com") },
        { XHDR("content-length", "18446744073709551615") },
    };

    expect_header_block_result(hdrs, sizeof(hdrs) / sizeof(hdrs[0]), 0,
                                                    ULLONG_MAX, ERANGE);
}


static void
test_content_length_overflow_is_rejected (void)
{
    struct lsxpack_header hdrs[] = {
        { XHDR(":method", "GET") },
        { XHDR(":scheme", "https") },
        { XHDR(":path", "/") },
        { XHDR(":authority", "example.com") },
        { XHDR("content-length", "18446744073709551616") },
    };

    expect_header_block_abort(hdrs, sizeof(hdrs) / sizeof(hdrs[0]));
}


static void
test_header_processing_error_stays_message_error (void)
{
    struct test_objs sender, receiver;
    struct lsquic_stream *send_stream, *recv_stream;
    struct stream_frame *frame;
    size_t nw;
    int fin, s;
    unsigned char buf[0x1000];
    struct lsxpack_header req_hdrs_arr[] = {
        { XHDR(":method", "GET") },
        { XHDR(":scheme", "https") },
        { XHDR(":path", "/") },
        { XHDR(":authority", "example.com") },
    };
    struct lsquic_http_headers req_hdrs = {
        .count = sizeof(req_hdrs_arr) / sizeof(req_hdrs_arr[0]),
        .headers = req_hdrs_arr,
    };

    init_test_ctl_settings(&g_ctl_settings);
    g_ctl_settings.tcs_schedule_stream_packets_immediately = 1;

    stream_ctor_flags |= SCF_IETF;

    init_test_objs(&sender, 0x1000, 0x2000, 1252);
    sender.ctor_flags |= SCF_HTTP|SCF_IETF;
    send_stream = new_stream(&sender, 0, 0x1000);
    s = lsquic_stream_send_headers(send_stream, &req_hdrs, 0);
    assert(0 == s);
    lsquic_stream_flush(send_stream);

    nw = read_from_scheduled_packets(&sender.send_ctl, 0, buf, sizeof(buf),
                                                                    0, &fin, 0);
    assert(nw > 0);

    init_test_objs(&receiver, 0x1000, 0x2000, 1252);
    receiver.ctor_flags |= SCF_HTTP|SCF_IETF;
    receiver.lconn.cn_flags |= LSCONN_SERVER;
    use_test_hset_if(&receiver);
    recv_stream = new_stream(&receiver, 0, 0x1000);

    s_test_hset_header_error = 1;
    frame = new_frame_in_ext(&receiver, 0, nw, fin, buf);
    s = lsquic_stream_frame_in(recv_stream, frame);
    assert(0 == s);

    assert(lsquic_stream_readable(recv_stream));
    assert(s_abort_error.count == 1);
    assert(s_abort_error.is_app == 1);
    assert(s_abort_error.error_code == HEC_MESSAGE_ERROR);
    s_test_hset_header_error = 0;

    lsquic_stream_destroy(recv_stream);
    deinit_test_objs(&receiver);
    lsquic_stream_destroy(send_stream);
    deinit_test_objs(&sender);

    stream_ctor_flags &= ~SCF_IETF;
}


int
main (int argc, char **argv)
{
    const char *fuzz_hq_framing_input = NULL;
    const char *fuzz_pwritev_input = NULL;
    int opt, add_one_more, test_subset = -1;
    unsigned n_packets, extra_sz;

    lsquic_global_init(LSQUIC_GLOBAL_SERVER);

    while (-1 != (opt = getopt(argc, argv, "f:p:l:s:")))
    {
        switch (opt)
        {
        case 'f':
            fuzz_hq_framing_input = optarg;
            break;
        case 'p':
            fuzz_pwritev_input = optarg;
            break;
        case 'l':
            lsquic_log_to_fstream(stderr, LLTS_NONE);
            lsquic_logger_lopt(optarg);
            break;
        case 's':
            test_subset = atoi(optarg);
            break;
        default:
            exit(1);
        }
    }

    init_test_ctl_settings(&g_ctl_settings);

    if (fuzz_hq_framing_input)
        fuzz_guided_hq_framing_testing(fuzz_hq_framing_input);
    else if (fuzz_pwritev_input)
        fuzz_guided_pwritev_testing(fuzz_pwritev_input);
    else if (test_subset >= 0)
    {
        /* Run a specific subset of tests for parallel execution */
        switch (test_subset)
        {
        case 0:  /* pwritev combo 0 (32 iovecs, 16 frames) */
            main_test_pwritev_combo(0, 1);
            break;
        case 1:  /* pwritev combo 1 (16 iovecs, 16 frames) */
            main_test_pwritev_combo(1, 2);
            break;
        case 2:  /* pwritev combo 2 (16 iovecs, 8 frames) */
            main_test_pwritev_combo(2, 3);
            break;
        case 3:  /* pwritev combo 3 (3 iovecs, 7 frames) */
            main_test_pwritev_combo(3, 4);
            break;
        case 4:  /* pwritev combo 4 (7 iovecs, 3 frames) */
            main_test_pwritev_combo(4, 5);
            break;
        case 5:  /* pwritev combo 5 (100 iovecs, 100 frames) */
            main_test_pwritev_combo(5, 6);
            break;
        case 10:  /* hq_framing tests */
            main_test_hq_framing();
            test_multiple_header_blocks_need_dynamic_hq_frames();
            break;
        case 11:  /* frame header split tests */
            for (n_packets = 1; n_packets <= 2; ++n_packets)
                for (extra_sz = 0; extra_sz <= 2; ++extra_sz)
                    for (add_one_more = 0; add_one_more <= 1; ++add_one_more)
                        test_frame_header_split(n_packets, extra_sz, add_one_more);
            break;
        case 12:  /* fast framing regression tests */
            test_final_headers_wait_for_encoder();
            test_zero_size_frame();
            test_reading_zero_size_data_frame();
            test_reading_zero_size_data_frame_scenario2();
            test_reading_zero_size_data_frame_scenario3();
            test_invalid_content_length_is_rejected();
            test_duplicate_content_length_is_accepted();
            test_conflicting_content_length_is_rejected();
            test_invalid_content_length_syntax_is_rejected();
            test_content_length_overrun_blocks_payload_delivery();
            test_request_content_length_without_data();
            test_content_length_underrun_fails_read(0);
            test_content_length_underrun_fails_read(1);
            test_client_content_length_after_shutdown();
            test_blocked_headers_leave_next_headers_unread();
            test_blocked_hset_stops_before_next_frame();
            test_blocked_trailers();
            test_blocked_trailers_with_late_fin();
            test_header_completion_errors();
            test_qpack_error_prevents_resume();
            test_coalesced_hsets_are_throttled();
            test_data_waits_for_hset_claim();
            test_content_length_max_value_ignores_stale_errno();
            test_content_length_overflow_is_rejected();
            test_header_processing_error_stays_message_error();
            break;
        default:
            fprintf(stderr, "Unknown test subset: %d\n", test_subset);
            exit(1);
        }
    }
    else
    {
        main_test_pwritev();
        main_test_hq_framing();
        test_multiple_header_blocks_need_dynamic_hq_frames();
        test_final_headers_wait_for_encoder();
        for (n_packets = 1; n_packets <= 2; ++n_packets)
            for (extra_sz = 0; extra_sz <= 2; ++extra_sz)
                for (add_one_more = 0; add_one_more <= 1; ++add_one_more)
                    test_frame_header_split(n_packets, extra_sz, add_one_more);
        test_coalesced_hsets_are_throttled();
        test_data_waits_for_hset_claim();
        test_zero_size_frame();
        test_reading_zero_size_data_frame();
        test_reading_zero_size_data_frame_scenario2();
        test_reading_zero_size_data_frame_scenario3();
        test_invalid_content_length_is_rejected();
        test_duplicate_content_length_is_accepted();
        test_conflicting_content_length_is_rejected();
        test_invalid_content_length_syntax_is_rejected();
        test_content_length_overrun_blocks_payload_delivery();
        test_request_content_length_without_data();
        test_content_length_underrun_fails_read(0);
        test_content_length_underrun_fails_read(1);
        test_client_content_length_after_shutdown();
        test_blocked_headers_leave_next_headers_unread();
        test_blocked_hset_stops_before_next_frame();
        test_blocked_trailers();
        test_blocked_trailers_with_late_fin();
        test_header_completion_errors();
        test_qpack_error_prevents_resume();
        test_content_length_max_value_ignores_stale_errno();
        test_content_length_overflow_is_rejected();
        test_header_processing_error_stays_message_error();
    }

    return 0;
}

static const char on_being_idle[] =
"ON BEING IDLE."
""
"Now, this is a subject on which I flatter myself I really am _au fait_."
"The gentleman who, when I was young, bathed me at wisdom's font for nine"
"guineas a term--no extras--used to say he never knew a boy who could"
"do less work in more time; and I remember my poor grandmother once"
"incidentally observing, in the course of an instruction upon the use"
"of the Prayer-book, that it was highly improbable that I should ever do"
"much that I ought not to do, but that she felt convinced beyond a doubt"
"that I should leave undone pretty well everything that I ought to do."
""
"I am afraid I have somewhat belied half the dear old lady's prophecy."
"Heaven help me! I have done a good many things that I ought not to have"
"done, in spite of my laziness. But I have fully confirmed the accuracy"
"of her judgment so far as neglecting much that I ought not to have"
"neglected is concerned. Idling always has been my strong point. I take"
"no credit to myself in the matter--it is a gift. Few possess it. There"
"are plenty of lazy people and plenty of slow-coaches, but a genuine"
"idler is a rarity. He is not a man who slouches about with his hands in"
"his pockets. On the contrary, his most startling characteristic is that"
"he is always intensely busy."
""
"It is impossible to enjoy idling thoroughly unless one has plenty of"
"work to do. There is no fun in doing nothing when you have nothing to"
"do. Wasting time is merely an occupation then, and a most exhausting"
"one. Idleness, like kisses, to be sweet must be stolen."
""
"Many years ago, when I was a young man, I was taken very ill--I never"
"could see myself that much was the matter with me, except that I had"
"a beastly cold. But I suppose it was something very serious, for the"
"doctor said that I ought to have come to him a month before, and that"
"if it (whatever it was) had gone on for another week he would not have"
"answered for the consequences. It is an extraordinary thing, but I"
"never knew a doctor called into any case yet but what it transpired"
"that another day's delay would have rendered cure hopeless. Our medical"
"guide, philosopher, and friend is like the hero in a melodrama--he"
"always comes upon the scene just, and only just, in the nick of time. It"
"is Providence, that is what it is."
""
"Well, as I was saying, I was very ill and was ordered to Buxton for a"
"month, with strict injunctions to do nothing whatever all the while"
"that I was there. \"Rest is what you require,\" said the doctor, \"perfect"
"rest.\""
""
"It seemed a delightful prospect. \"This man evidently understands my"
"complaint,\" said I, and I pictured to myself a glorious time--a four"
"weeks' _dolce far niente_ with a dash of illness in it. Not too much"
"illness, but just illness enough--just sufficient to give it the flavor"
"of suffering and make it poetical. I should get up late, sip chocolate,"
"and have my breakfast in slippers and a dressing-gown. I should lie out"
"in the garden in a hammock and read sentimental novels with a melancholy"
"ending, until the books should fall from my listless hand, and I should"
"recline there, dreamily gazing into the deep blue of the firmament,"
"watching the fleecy clouds floating like white-sailed ships across"
"its depths, and listening to the joyous song of the birds and the low"
"rustling of the trees. Or, on becoming too weak to go out of doors,"
"I should sit propped up with pillows at the open window of the"
"ground-floor front, and look wasted and interesting, so that all the"
"pretty girls would sigh as they passed by."
""
"And twice a day I should go down in a Bath chair to the Colonnade to"
"drink the waters. Oh, those waters! I knew nothing about them then,"
"and was rather taken with the idea. \"Drinking the waters\" sounded"
"fashionable and Queen Anne-fied, and I thought I should like them. But,"
"ugh! after the first three or four mornings! Sam Weller's description of"
"them as \"having a taste of warm flat-irons\" conveys only a faint idea of"
"their hideous nauseousness. If anything could make a sick man get well"
"quickly, it would be the knowledge that he must drink a glassful of them"
"every day until he was recovered. I drank them neat for six consecutive"
"days, and they nearly killed me; but after then I adopted the plan of"
"taking a stiff glass of brandy-and-water immediately on the top of them,"
"and found much relief thereby. I have been informed since, by various"
"eminent medical gentlemen, that the alcohol must have entirely"
"counteracted the effects of the chalybeate properties contained in the"
"water. I am glad I was lucky enough to hit upon the right thing."
;

static void
init_buf (void *buf, size_t sz)
{
    unsigned char *p = buf;
    unsigned char *const end = (unsigned char*)buf + sz;
    size_t n;

    while (p < end)
    {
        n = end - p;
        if (sizeof(on_being_idle) - 1 < n)
            n = sizeof(on_being_idle) - 1;
        memcpy(p, on_being_idle, n);
        p +=n;
    }

    assert(p == end);
}
