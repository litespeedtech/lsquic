/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/queue.h>

#include "lsquic.h"
#include "lsquic_wt.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_in.h"
#include "lsquic_malo.h"
#include "lsquic_conn_flow.h"
#include "lsquic_rtt.h"
#include "lsquic_hash.h"
#include "lsquic_hq.h"
#include "lsquic_varint.h"
#include "lsquic_sfcw.h"
#include "lsquic_conn.h"
#include "lsquic_stream.h"
#include "lsquic_conn_public.h"
#include "lsquic_mm.h"
#include "lsquic_engine_public.h"
#include "lsquic_cubic.h"
#include "lsquic_pacer.h"
#include "lsquic_senhist.h"
#include "lsquic_bw_sampler.h"
#include "lsquic_minmax.h"
#include "lsquic_bbr.h"
#include "lsquic_adaptive_cc.h"
#include "lsquic_send_ctl.h"

#define WT_APP_ERROR_MAX         0xFFFFFFFFULL
#define WT_APP_ERROR_MIN_H3      0x52E4A40FA8DBULL
#define WT_APP_ERROR_MAX_H3      0x52E5AC983162ULL
#define WT_CLOSE_REASON_MAX      1024
#define WT_TEST_CP_WEBTRANSPORT      (1u << 2)
#define WT_TEST_CP_H3_PEER_SETTINGS  (1u << 3)
#define WT_TEST_CP_CONNECT_PROTOCOL  (1u << 4)
#define WT_TEST_HTTP_DG_WRITE_PREQUEUE      (1u << 0)
#define WT_TEST_HTTP_DG_WRITE_WANT          (1u << 1)
#define WT_TEST_HTTP_DG_WRITE_CB_QUEUE      (1u << 2)
#define WT_TEST_HTTP_DG_WRITE_CB_FAIL       (1u << 3)
#define WT_TEST_HTTP_DG_WRITE_CB_CLOSE      (1u << 4)
#define WT_TEST_HTTP_DG_WRITE_CONSUME_FAIL  (1u << 5)
#define WT_TEST_HTTP_DG_WRITE_DATAGRAM_MODE (1u << 6)

const struct lsquic_stream_if *lsquic_wt_uni_stream_if (void);

int lsquic_wt_test_app_error_to_h3_error (uint64_t wt_error_code,
                                          uint64_t *h3_error_code);
int lsquic_wt_test_h3_error_to_app_error (uint64_t h3_error_code,
                                          uint64_t *wt_error_code);
int lsquic_wt_test_validate_incoming_session_id (
    lsquic_stream_id_t stream_id, lsquic_stream_id_t session_id,
    const char *stream_kind, unsigned *error_code);
int lsquic_wt_test_dispatch_reset (int how, int ss_received, int with_ctx,
                                   int with_if, uint64_t rst_in_code,
                                   uint64_t ss_in_code, unsigned *called,
                                   uint64_t *reset_code, uint64_t *stop_code);
int lsquic_wt_test_build_close_capsule (uint64_t code, const char *reason,
                                        size_t reason_len,
                                        unsigned char *buf, size_t *buf_len);
int lsquic_wt_test_remote_close (uint64_t code, const char *reason,
                                 size_t reason_len, unsigned *called,
                                 uint64_t *close_code,
                                 size_t *close_reason_len, int *is_closing,
                                 int *close_received, int *on_close_called);
int lsquic_wt_test_closing_rejects (unsigned *mask);
int lsquic_wt_test_local_close (uint64_t code, const char *reason,
                                size_t reason_len, int *queued_capsule,
                                unsigned *dgq_count);
int lsquic_wt_test_close_reason_utf8 (const char *reason, size_t reason_len,
                                      size_t *wire_len);
int lsquic_wt_test_finalize (uint64_t code, const char *reason,
                             size_t reason_len, unsigned *called,
                             uint64_t *close_code,
                             size_t *close_reason_len, int *removed,
                             unsigned *dropped_datagrams);
int lsquic_wt_test_control_reset_close (unsigned *called, int *is_closing,
                                        int *close_received);
int lsquic_wt_test_http_dg_read (int with_session, int is_control_stream,
                                 int is_closing, unsigned *called);
int lsquic_wt_test_accept_resolution (unsigned initial_flags,
                                      unsigned final_flags,
                                      unsigned existing_sessions,
                                      unsigned *initial_result,
                                      unsigned *final_result,
                                      unsigned *opened,
                                      unsigned *rejected,
                                      unsigned *status);
int lsquic_wt_test_accept_status_validation (unsigned status, int *accepted);
int lsquic_wt_test_reject_status_validation (unsigned status, int *accepted);
int lsquic_wt_test_pending_datagram_replay (unsigned *called_before,
                                            unsigned *called_after);
int lsquic_wt_test_pending_datagram_replay_stops_on_close (
    unsigned *called_after, int *is_closing);
int lsquic_wt_test_destroy_while_closing (int is_control_stream,
                                          unsigned *called, int *removed);
int lsquic_wt_test_stream_switch_failure_restores_state (int *restored_if,
                                                         int *restored_ctx,
                                                         int *restored_session);
int lsquic_wt_test_extra_resp_header_validation (int *null_headers_rejected,
                                                 int *zero_len_ok);
int lsquic_wt_test_send_response_rejects_missing_extra_headers (
    int *rejected);
int lsquic_wt_test_response_header_count_validation (int *negative_rejected,
                                                     int *overflow_rejected);
int lsquic_wt_test_dgq_overflow_rejected (int incoming,
                                          int *overflow_rejected);
int lsquic_wt_test_open_stream_init_failure (int bidi, int *aborted,
                                             int *freed_dynamic_onnew);
int lsquic_wt_test_datagram_write_state_rollback (int *want_flag_cleared,
                                                  int *send_disarmed);
int lsquic_wt_test_http_dg_write_path (unsigned flags,
                                       const unsigned char *buf, size_t len,
                                       size_t max_quic_payload,
                                       unsigned *consume_calls,
                                       unsigned *callback_calls,
                                       unsigned *queued_after,
                                       int *want_flag_set, int *is_closing,
                                       unsigned *disarm_calls,
                                       int *saved_errno);
int lsquic_wt_test_read_error_closes_stream (int *control_closed,
                                             int *uni_closed);
int lsquic_wt_test_write_error_closes_stream (int *control_closed,
                                              int *data_closed);
int lsquic_wt_test_control_stream_ops_rejected (unsigned *mask);
int lsquic_wt_test_uni_read_state (const unsigned char *buf, size_t len,
                                   int fin, size_t *consumed, int *done,
                                   int *malformed,
                                   lsquic_stream_id_t *session_id);
int lsquic_stream_test_truncated_capsule_type_fin_aborts (
    unsigned *error_code);
int lsquic_ietf_test_wt_support (unsigned is_server,
                                 unsigned peer_settings_received,
                                 unsigned local_webtransport,
                                 unsigned http_datagrams,
                                 unsigned quic_datagrams,
                                 unsigned connect_protocol,
                                 unsigned wt_enabled_seen,
                                 unsigned wt_enabled,
                                 unsigned wt_initial_max_data_seen,
                                 unsigned wt_initial_max_streams_uni_seen,
                                 unsigned wt_initial_max_streams_bidi_seen,
                                 unsigned peer_reset_stream_at,
                                 unsigned draft,
                                 unsigned *supports,
                                 unsigned *peer_wt_draft);
int lsquic_ietf_test_wt_uni_switch_failure (int *restored_if,
                                            int *restored_ctx,
                                            int *close_attempted);
lsquic_wt_session_t *lsquic_wt_test_dgq_session_new (unsigned max_count,
                                                     size_t max_bytes);
void lsquic_wt_test_dgq_session_destroy (lsquic_wt_session_t *sess);
int lsquic_wt_test_dgq_enqueue (lsquic_wt_session_t *sess, const void *buf,
                                size_t len,
                                enum lsquic_wt_dg_drop_policy policy);
unsigned lsquic_wt_test_dgq_count (const lsquic_wt_session_t *sess);
size_t lsquic_wt_test_dgq_bytes (const lsquic_wt_session_t *sess);
int lsquic_wt_test_dgq_front (const lsquic_wt_session_t *sess,
                              unsigned char *val);
int lsquic_wt_test_dgq_back (const lsquic_wt_session_t *sess,
                             unsigned char *val);


enum wt_test_accept_result
{
    WT_TEST_ACCEPT_OPEN,
    WT_TEST_ACCEPT_PENDING,
    WT_TEST_ACCEPT_REJECT,
};


static void
test_error_code_mapping (void)
{
    uint64_t h3_error_code, wt_error_code;

    assert(0 == lsquic_wt_test_app_error_to_h3_error(0, &h3_error_code));
    assert(h3_error_code == WT_APP_ERROR_MIN_H3);

    assert(0 == lsquic_wt_test_app_error_to_h3_error(0x1D, &h3_error_code));
    assert(h3_error_code == WT_APP_ERROR_MIN_H3 + 0x1D);

    assert(0 == lsquic_wt_test_app_error_to_h3_error(0x1E, &h3_error_code));
    assert(h3_error_code == WT_APP_ERROR_MIN_H3 + 0x1E + 1);

    assert(0 == lsquic_wt_test_app_error_to_h3_error(WT_APP_ERROR_MAX,
                                                      &h3_error_code));
    assert(h3_error_code == WT_APP_ERROR_MAX_H3);

    assert(0 == lsquic_wt_test_h3_error_to_app_error(WT_APP_ERROR_MIN_H3,
                                                      &wt_error_code));
    assert(wt_error_code == 0);

    assert(0 == lsquic_wt_test_h3_error_to_app_error(WT_APP_ERROR_MAX_H3,
                                                      &wt_error_code));
    assert(wt_error_code == WT_APP_ERROR_MAX);

    /* Reserved codepoint inside WT app error range: rejected. */
    assert(0 != lsquic_wt_test_h3_error_to_app_error(WT_APP_ERROR_MIN_H3 + 0x1E,
                                                      &wt_error_code));

    assert(0 != lsquic_wt_test_app_error_to_h3_error(WT_APP_ERROR_MAX + 1,
                                                      &h3_error_code));
    assert(0 != lsquic_wt_test_h3_error_to_app_error(WT_APP_ERROR_MIN_H3 - 1,
                                                      &wt_error_code));
    assert(0 != lsquic_wt_test_h3_error_to_app_error(WT_APP_ERROR_MAX_H3 + 1,
                                                      &wt_error_code));
}


struct peer_params
{
    uint64_t settings_received;
    uint64_t supports;
    uint64_t draft;
    uint64_t connect_protocol;
    int      has_settings_received;
    int      has_supports;
    int      has_draft;
    int      has_connect_protocol;
    int      short_len;
};

static const struct peer_params *s_peer_params;


static int
get_param (lsquic_conn_t *conn, enum lsquic_conn_param param, void *value,
                                                           size_t *value_len)
{
    const struct peer_params *params = s_peer_params;
    uint64_t out;

    (void) conn;

    if (!value || !value_len || *value_len < sizeof(uint64_t) || !params)
        return -1;

    switch (param)
    {
    case LSQCP_WT_PEER_SETTINGS_RECEIVED:
        if (!params->has_settings_received)
            return -1;
        out = params->settings_received;
        break;
    case LSQCP_WT_PEER_SUPPORTS:
        if (!params->has_supports)
            return -1;
        out = params->supports;
        break;
    case LSQCP_WT_PEER_DRAFT:
        if (!params->has_draft)
            return -1;
        out = params->draft;
        break;
    case LSQCP_WT_PEER_CONNECT_PROTOCOL:
        if (!params->has_connect_protocol)
            return -1;
        out = params->connect_protocol;
        break;
    default:
        return -1;
    }

    memcpy(value, &out, sizeof(out));
    *value_len = params->short_len ? sizeof(uint32_t) : sizeof(out);
    return 0;
}


static const struct conn_iface conn_iface = {
    .ci_get_param = get_param,
};


static void
test_peer_query_helpers (void)
{
    struct peer_params params = {
        .settings_received = 1,
        .supports = 1,
        .draft = UINT_MAX + 123ULL,
        .connect_protocol = 1,
        .has_settings_received = 1,
        .has_supports = 1,
        .has_draft = 1,
        .has_connect_protocol = 1,
    };
    struct lsquic_conn conn = LSCONN_INITIALIZER_CIDLEN(conn, 0);

    conn.cn_if = &conn_iface;
    s_peer_params = &params;

    assert(lsquic_wt_peer_settings_received(&conn));
    assert(lsquic_wt_peer_supports(&conn));
    assert(lsquic_wt_peer_connect_protocol(&conn));
    assert(lsquic_wt_peer_draft(&conn) == UINT_MAX);

    params.has_supports = 0;
    assert(!lsquic_wt_peer_supports(&conn));
    params.has_supports = 1;

    params.short_len = 1;
    assert(!lsquic_wt_peer_settings_received(&conn));
    params.short_len = 0;

    assert(!lsquic_wt_peer_supports(NULL));
    assert(!lsquic_wt_peer_settings_received(NULL));
    assert(!lsquic_wt_peer_connect_protocol(NULL));
    assert(lsquic_wt_peer_draft(NULL) == 0);
    s_peer_params = NULL;
}

static void
test_stream_helpers (void)
{
    struct lsquic_stream stream;

    memset(&stream, 0, sizeof(stream));

    stream.id = 0;   /* client-initiated bidirectional */
    assert(lsquic_wt_stream_dir(&stream) == LSQWT_BIDI);
    assert(lsquic_wt_stream_initiator(&stream) == LSQWT_CLIENT);

    stream.id = 1;   /* server-initiated bidirectional */
    assert(lsquic_wt_stream_dir(&stream) == LSQWT_BIDI);
    assert(lsquic_wt_stream_initiator(&stream) == LSQWT_SERVER);

    stream.id = 2;   /* client-initiated unidirectional */
    assert(lsquic_wt_stream_dir(&stream) == LSQWT_UNI);
    assert(lsquic_wt_stream_initiator(&stream) == LSQWT_CLIENT);

    stream.id = 3;   /* server-initiated unidirectional */
    assert(lsquic_wt_stream_dir(&stream) == LSQWT_UNI);
    assert(lsquic_wt_stream_initiator(&stream) == LSQWT_SERVER);

    assert(lsquic_wt_session_from_stream(&stream) == NULL);
    assert(lsquic_wt_session_from_stream(NULL) == NULL);

    assert(lsquic_wt_stream_dir(NULL) == LSQWT_BIDI);
    assert(lsquic_wt_stream_initiator(NULL) == LSQWT_CLIENT);
}


static void
test_incoming_session_id_validation (void)
{
    unsigned error_code;
    unsigned called;

    error_code = 0;
    assert(0 != lsquic_wt_test_validate_incoming_session_id(15, 1, "uni",
                                                            &error_code));
    assert(error_code == HEC_ID_ERROR);

    error_code = 0;
    assert(0 != lsquic_wt_test_validate_incoming_session_id(15, 2, "bidi",
                                                            &error_code));
    assert(error_code == HEC_ID_ERROR);

    error_code = 0;
    assert(0 == lsquic_wt_test_validate_incoming_session_id(15, 0, "uni",
                                                            &error_code));
    assert(0 == error_code);

    error_code = 0;
    assert(0 == lsquic_wt_test_validate_incoming_session_id(15, 4, "bidi",
                                                            &error_code));
    assert(0 == error_code);

    error_code = 0;
    assert(0 != lsquic_wt_test_validate_incoming_session_id(15, 3, "uni",
                                                            &error_code));
    assert(error_code == HEC_ID_ERROR);

    called = 1;
    assert(0 == lsquic_wt_test_http_dg_read(0, 0, 0, &called));
    assert(0 == called);

    called = 1;
    assert(0 == lsquic_wt_test_http_dg_read(1, 0, 0, &called));
    assert(0 == called);

    called = 1;
    assert(0 == lsquic_wt_test_http_dg_read(1, 1, 1, &called));
    assert(0 == called);

    called = 0;
    assert(0 == lsquic_wt_test_http_dg_read(1, 1, 0, &called));
    assert(1 == called);
}

static void
test_dgq_policies (void)
{
    lsquic_wt_session_t *sess;
    unsigned char v;
    const unsigned char b1[2] = { 1, 1, };
    const unsigned char b2[2] = { 2, 2, };
    const unsigned char b3[2] = { 3, 3, };
    const unsigned char b4[2] = { 4, 4, };
    const unsigned char b5[2] = { 5, 5, };

    sess = lsquic_wt_test_dgq_session_new(4, 8);
    assert(sess);
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b1, sizeof(b1),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b2, sizeof(b2),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b3, sizeof(b3),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b4, sizeof(b4),
                                            LSQWT_DG_FAIL_EAGAIN));
    errno = 0;
    assert(0 != lsquic_wt_test_dgq_enqueue(sess, b5, sizeof(b5),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(EAGAIN == errno);
    assert(4 == lsquic_wt_test_dgq_count(sess));
    assert(8 == lsquic_wt_test_dgq_bytes(sess));
    assert(0 == lsquic_wt_test_dgq_front(sess, &v));
    assert(1 == v);
    assert(0 == lsquic_wt_test_dgq_back(sess, &v));
    assert(4 == v);
    lsquic_wt_test_dgq_session_destroy(sess);

    sess = lsquic_wt_test_dgq_session_new(4, 8);
    assert(sess);
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b1, sizeof(b1),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b2, sizeof(b2),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b3, sizeof(b3),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b4, sizeof(b4),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b5, sizeof(b5),
                                            LSQWT_DG_DROP_OLDEST));
    assert(4 == lsquic_wt_test_dgq_count(sess));
    assert(8 == lsquic_wt_test_dgq_bytes(sess));
    assert(0 == lsquic_wt_test_dgq_front(sess, &v));
    assert(2 == v);
    assert(0 == lsquic_wt_test_dgq_back(sess, &v));
    assert(5 == v);
    lsquic_wt_test_dgq_session_destroy(sess);

    sess = lsquic_wt_test_dgq_session_new(4, 8);
    assert(sess);
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b1, sizeof(b1),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b2, sizeof(b2),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b3, sizeof(b3),
                                            LSQWT_DG_FAIL_EAGAIN));
    assert(0 == lsquic_wt_test_dgq_enqueue(sess, b4, sizeof(b4),
                                            LSQWT_DG_FAIL_EAGAIN));
    errno = 0;
    assert(0 != lsquic_wt_test_dgq_enqueue(sess, b5, sizeof(b5),
                                            LSQWT_DG_DROP_NEWEST));
    assert(EAGAIN == errno);
    assert(4 == lsquic_wt_test_dgq_count(sess));
    assert(8 == lsquic_wt_test_dgq_bytes(sess));
    assert(0 == lsquic_wt_test_dgq_front(sess, &v));
    assert(1 == v);
    assert(0 == lsquic_wt_test_dgq_back(sess, &v));
    assert(4 == v);
    lsquic_wt_test_dgq_session_destroy(sess);
}




static void
test_close_capsule_and_close_state (void)
{
    char long_reason[WT_CLOSE_REASON_MAX + 9];
    unsigned char buf[64];
    unsigned called, mask, dgq_count, dropped_datagrams;
    uint64_t capsule_type, payload_len, close_code;
    size_t buf_len, close_reason_len;
    int is_closing, close_received, on_close_called, queued_capsule, removed;
    const unsigned char *p, *end;
    int nr;

    memset(long_reason, 'x', sizeof(long_reason));
    buf_len = sizeof(buf);
    assert(0 == lsquic_wt_test_build_close_capsule(0x12345678, "ok", 2,
                                                   buf, &buf_len));
    p = buf;
    end = buf + buf_len;
    nr = lsquic_varint_read(p, end, &capsule_type);
    assert(nr > 0);
    p += nr;
    assert(capsule_type == 0x2843);
    nr = lsquic_varint_read(p, end, &payload_len);
    assert(nr > 0);
    p += nr;
    assert(payload_len == 6);
    assert((size_t) (end - p) == payload_len);
    close_code = (uint64_t) p[0] << 24 | (uint64_t) p[1] << 16
               | (uint64_t) p[2] << 8 | (uint64_t) p[3];
    assert(close_code == 0x12345678);
    assert(0 == memcmp(p + 4, "ok", 2));

    called = 0;
    close_code = 0;
    close_reason_len = 0;
    is_closing = 0;
    close_received = 0;
    on_close_called = 0;
    assert(0 == lsquic_wt_test_remote_close(0x22, "bye", 3, &called,
                &close_code, &close_reason_len, &is_closing,
                &close_received, &on_close_called));
    assert(called == 0);
    assert(close_code == 0x22);
    assert(close_reason_len == 3);
    assert(is_closing);
    assert(close_received);
    assert(!on_close_called);

    called = 0;
    close_code = 0;
    close_reason_len = 0;
    is_closing = 0;
    close_received = 0;
    on_close_called = 0;
    assert(0 == lsquic_wt_test_remote_close(WT_APP_ERROR_MAX + 1,
                long_reason, sizeof(long_reason), &called,
                &close_code, &close_reason_len, &is_closing,
                &close_received, &on_close_called));
    assert(called == 0);
    assert(close_code == WT_APP_ERROR_MAX);
    assert(close_reason_len == WT_CLOSE_REASON_MAX);
    assert(is_closing);
    assert(close_received);
    assert(!on_close_called);

    queued_capsule = 0;
    dgq_count = 1;
    assert(0 == lsquic_wt_test_local_close(0x1234, "bye", 3,
                                           &queued_capsule, &dgq_count));
    assert(queued_capsule);
    assert(0 == dgq_count);

    queued_capsule = 1;
    dgq_count = 1;
    assert(0 == lsquic_wt_test_local_close(0, NULL, 0,
                                           &queued_capsule, &dgq_count));
    assert(!queued_capsule);
    assert(0 == dgq_count);

    mask = 0;
    assert(0 == lsquic_wt_test_closing_rejects(&mask));
    assert(mask == 0xF);

    called = 0;
    close_code = 0;
    close_reason_len = 0;
    removed = 0;
    dropped_datagrams = 0;
    assert(0 == lsquic_wt_test_finalize(0x33, "done", 4, &called,
                &close_code, &close_reason_len, &removed,
                &dropped_datagrams));
    assert(called == 1);
    assert(close_code == 0x33);
    assert(close_reason_len == 4);
    assert(removed);
    assert(dropped_datagrams);

    called = 0;
    is_closing = 0;
    close_received = 1;
    assert(0 == lsquic_wt_test_control_reset_close(&called, &is_closing,
                                                   &close_received));
    assert(called == 0);
    assert(is_closing);
    assert(!close_received);
}


static void
test_close_reason_utf8 (void)
{
    char reason[WT_CLOSE_REASON_MAX + 2];
    static const char invalid[] = "\xC0\xAF";
    size_t wire_len;

    memset(reason, 'x', WT_CLOSE_REASON_MAX - 1);
    memcpy(reason + WT_CLOSE_REASON_MAX - 1, "\xC2\xA2", 2);
    assert(0 == lsquic_wt_test_close_reason_utf8(reason,
                            WT_CLOSE_REASON_MAX + 1, &wire_len));
    assert(wire_len == WT_CLOSE_REASON_MAX - 1);
    assert(0 != lsquic_wt_test_close_reason_utf8(invalid, sizeof(invalid) - 1,
                                                 &wire_len));
}


static void
test_reset_dispatch (void)
{
    uint64_t h3_rst, h3_ss;
    uint64_t reset_code, stop_code;
    unsigned called;

    assert(0 == lsquic_wt_test_app_error_to_h3_error(0x11, &h3_rst));
    assert(0 == lsquic_wt_test_app_error_to_h3_error(0x22, &h3_ss));

    called = 0;
    reset_code = 0;
    stop_code = 0;
    assert(0 == lsquic_wt_test_dispatch_reset(2, 1, 1, 1, h3_rst, h3_ss,
                            &called, &reset_code, &stop_code));
    assert(3 == called);
    assert(0x11 == reset_code);
    assert(0x22 == stop_code);

    called = 0;
    reset_code = 0;
    stop_code = 0;
    assert(0 == lsquic_wt_test_dispatch_reset(1, 0, 1, 1, h3_rst, h3_ss,
                            &called, &reset_code, &stop_code));
    assert(2 == called);
    assert(0 == reset_code);
    assert(0x22 == stop_code);

    called = 0;
    reset_code = 0;
    stop_code = 0;
    assert(0 == lsquic_wt_test_dispatch_reset(0, 1, 0, 1, h3_rst, h3_ss,
                            &called, &reset_code, &stop_code));
    assert(0 == called);
    assert(0 == reset_code);
    assert(0 == stop_code);

    called = 0;
    reset_code = 0;
    stop_code = 0;
    assert(0 == lsquic_wt_test_dispatch_reset(2, 1, 1, 0, h3_rst, h3_ss,
                            &called, &reset_code, &stop_code));
    assert(0 == called);
    assert(0 == reset_code);
    assert(0 == stop_code);
}


static void
test_deferred_accept_resolution (void)
{
    unsigned initial_result, final_result, opened, rejected, status;
    unsigned called_before, called_after;

    initial_result = final_result = opened = rejected = status = UINT_MAX;
    assert(0 == lsquic_wt_test_accept_resolution(
                    WT_TEST_CP_H3_PEER_SETTINGS | WT_TEST_CP_WEBTRANSPORT
                        | WT_TEST_CP_CONNECT_PROTOCOL,
                    WT_TEST_CP_H3_PEER_SETTINGS | WT_TEST_CP_WEBTRANSPORT
                        | WT_TEST_CP_CONNECT_PROTOCOL,
                    0, &initial_result, &final_result,
                    &opened, &rejected, &status));
    assert(initial_result == WT_TEST_ACCEPT_OPEN);
    assert(final_result == WT_TEST_ACCEPT_OPEN);
    assert(opened == 1);
    assert(rejected == 0);

    initial_result = final_result = opened = rejected = status = UINT_MAX;
    assert(0 == lsquic_wt_test_accept_resolution(
                    0,
                    WT_TEST_CP_H3_PEER_SETTINGS | WT_TEST_CP_WEBTRANSPORT
                        | WT_TEST_CP_CONNECT_PROTOCOL,
                    0, &initial_result, &final_result,
                    &opened, &rejected, &status));
    assert(initial_result == WT_TEST_ACCEPT_PENDING);
    assert(final_result == WT_TEST_ACCEPT_OPEN);
    assert(opened == 1);
    assert(rejected == 0);

    initial_result = final_result = opened = rejected = status = UINT_MAX;
    assert(0 == lsquic_wt_test_accept_resolution(
                    0, WT_TEST_CP_H3_PEER_SETTINGS, 0,
                    &initial_result, &final_result,
                    &opened, &rejected, &status));
    assert(initial_result == WT_TEST_ACCEPT_PENDING);
    assert(final_result == WT_TEST_ACCEPT_REJECT);
    assert(opened == 0);
    assert(rejected == 1);
    assert(status == 400);

    initial_result = final_result = opened = rejected = status = UINT_MAX;
    assert(0 == lsquic_wt_test_accept_resolution(
                    WT_TEST_CP_H3_PEER_SETTINGS | WT_TEST_CP_WEBTRANSPORT
                        | WT_TEST_CP_CONNECT_PROTOCOL,
                    WT_TEST_CP_H3_PEER_SETTINGS | WT_TEST_CP_WEBTRANSPORT
                        | WT_TEST_CP_CONNECT_PROTOCOL,
                    1, &initial_result, &final_result,
                    &opened, &rejected, &status));
    assert(initial_result == WT_TEST_ACCEPT_REJECT);
    assert(final_result == WT_TEST_ACCEPT_REJECT);
    assert(opened == 0);
    assert(rejected == 1);
    assert(status == 429);

    called_before = called_after = UINT_MAX;
    assert(0 == lsquic_wt_test_pending_datagram_replay(&called_before,
                                                       &called_after));
    assert(called_before == 0);
    assert(called_after == 1);
}


static void
test_accept_status_validation (void)
{
    int accepted;

    accepted = -1;
    assert(0 == lsquic_wt_test_accept_status_validation(0, &accepted));
    assert(accepted == 1);

    accepted = -1;
    assert(0 == lsquic_wt_test_accept_status_validation(199, &accepted));
    assert(accepted == 0);

    accepted = -1;
    assert(0 == lsquic_wt_test_accept_status_validation(200, &accepted));
    assert(accepted == 1);

    accepted = -1;
    assert(0 == lsquic_wt_test_accept_status_validation(299, &accepted));
    assert(accepted == 1);

    accepted = -1;
    assert(0 == lsquic_wt_test_accept_status_validation(300, &accepted));
    assert(accepted == 0);
}


static void
test_reject_status_validation (void)
{
    int accepted;

    accepted = -1;
    assert(0 == lsquic_wt_test_reject_status_validation(0, &accepted));
    assert(accepted == 1);

    accepted = -1;
    assert(0 == lsquic_wt_test_reject_status_validation(199, &accepted));
    assert(accepted == 1);

    accepted = -1;
    assert(0 == lsquic_wt_test_reject_status_validation(200, &accepted));
    assert(accepted == 0);

    accepted = -1;
    assert(0 == lsquic_wt_test_reject_status_validation(299, &accepted));
    assert(accepted == 0);

    accepted = -1;
    assert(0 == lsquic_wt_test_reject_status_validation(300, &accepted));
    assert(accepted == 1);
}


static void
test_write_error_closes_stream (void)
{
    int control_closed, data_closed;

    control_closed = data_closed = 0;
    assert(0 == lsquic_wt_test_write_error_closes_stream(&control_closed,
                                                         &data_closed));
    assert(control_closed);
    assert(data_closed);
}


static void
test_control_stream_ops_rejected (void)
{
    unsigned mask;

    mask = 0;
    assert(0 == lsquic_wt_test_control_stream_ops_rejected(&mask));
    assert(mask == 0x3);
}


static void
test_strict_negotiation_behavior (void)
{
    unsigned supports, draft;

    supports = draft = UINT_MAX;
    assert(0 == lsquic_ietf_test_wt_support(
                    0,  /* client side */
                    1,  /* peer SETTINGS received */
                    1,  /* local WT enabled */
                    1,  /* HTTP datagrams */
                    1,  /* QUIC datagrams */
                    1,  /* CONNECT protocol required and present */
                    1, 1,  /* draft-16 WT enabled */
                    0, 0, 0,  /* no WT initial settings */
                    1,  /* reset_stream_at TP */
                    16,
                    &supports, &draft));
    assert(supports == 1);
    assert(draft == 16);

    supports = draft = UINT_MAX;
    assert(0 == lsquic_ietf_test_wt_support(
                    0,  /* client side */
                    1, 1, 1, 1,
                    1,  /* CONNECT protocol required and present */
                    1, 1,  /* draft-16 WT enabled */
                    0, 0, 0,  /* missing WT initial settings */
                    0,  /* no reset_stream_at TP */
                    16,
                    &supports, &draft));
    assert(supports == 0);
    assert(draft == 16);

    supports = draft = UINT_MAX;
    assert(0 == lsquic_ietf_test_wt_support(
                    0, 1, 1, 1, 1,
                    0,  /* missing CONNECT protocol */
                    1, 1,
                    1, 1, 1,
                    1,
                    16,
                    &supports, &draft));
    assert(supports == 0);
    assert(draft == 16);
}


static void
test_pending_replay_stops_on_close (void)
{
    unsigned called_after;
    int is_closing;

    called_after = UINT_MAX;
    is_closing = 0;
    assert(0 == lsquic_wt_test_pending_datagram_replay_stops_on_close(
                                                &called_after, &is_closing));
    assert(called_after == 1);
    assert(is_closing);
}


static void
test_destroy_while_closing (void)
{
    unsigned called;
    int removed;

    called = UINT_MAX;
    removed = 0;
    assert(0 == lsquic_wt_test_destroy_while_closing(0, &called, &removed));
    assert(called == 1);
    assert(removed);

    called = UINT_MAX;
    removed = 0;
    assert(0 == lsquic_wt_test_destroy_while_closing(1, &called, &removed));
    assert(called == 1);
    assert(removed);
}


static void
test_stream_switch_failure_restores_state (void)
{
    int restored_if, restored_ctx, restored_session;

    restored_if = restored_ctx = restored_session = 0;
    assert(0 == lsquic_wt_test_stream_switch_failure_restores_state(
                                                &restored_if, &restored_ctx,
                                                &restored_session));
    assert(restored_if);
    assert(restored_ctx);
    assert(restored_session);
}


/* Deliberately too small to hold any private WebTransport state. */
struct lsquic_stream_ctx
{
    unsigned char               sc_tag;
};


enum wt_stream_case
{
    WT_BIDI,
    WT_UNI_IMMEDIATE,
    WT_UNI_BUFFERED,
    WT_UNI_CLOSE_UNBOUND,
    WT_UNI_SHUTDOWN,
    WT_UNI_CLOSE,
    WT_UNI_EXPLICIT_CODE,
    WT_UNI_RESET_AT,
    N_WT_STREAM_CASES,
};


struct lsquic_wt_session_ctx
{
    struct lsquic_stream       *wsc_data;
    struct lsquic_stream_ctx   *wsc_expected;
    enum wt_stream_case         wsc_case;
    unsigned                    wsc_calls;
    unsigned                    wsc_session_closes;
};


static void
user_stream_progress (struct lsquic_conn *UNUSED_conn)
{
}


static struct lsquic_stream_ctx *
http_on_new_stream (void *ctx, struct lsquic_stream *UNUSED_stream)
{
    return ctx;
}


static void
http_on_close (struct lsquic_stream *stream, struct lsquic_stream_ctx *ctx)
{
    assert(ctx == lsquic_stream_get_ctx(stream));
}


static void
check_wt_hooks_ignored (struct lsquic_stream *stream)
{
    uint64_t code = UINT64_MAX;

    assert(-1 == stream->conn_pub->cp_get_ss_code(stream, &code));
    assert(code == UINT64_MAX);
    stream->conn_pub->cp_on_stream_committed(stream);
}


static struct lsquic_stream_ctx *
wt_on_bidi_stream (struct lsquic_wt_session *sess, struct lsquic_stream *stream)
{
    struct lsquic_wt_session_ctx *ctx = lsquic_wt_session_get_ctx(sess);

    assert(lsquic_wt_session_from_stream(stream) == sess);
    assert(lsquic_stream_get_ctx(stream) == NULL);
    /* Session membership precedes delivery of data callbacks. */
    check_wt_hooks_ignored(stream);
    ctx->wsc_data = stream;
    return ctx->wsc_expected;
}


static void
wt_on_stream_event (struct lsquic_stream *stream, struct lsquic_stream_ctx *ctx)
{
    struct lsquic_wt_session_ctx *sctx;

    sctx = lsquic_wt_session_get_ctx(lsquic_wt_session_from_stream(stream));
    assert(sctx && sctx->wsc_data == stream);
    assert(ctx == sctx->wsc_expected);
    assert(ctx == lsquic_stream_get_ctx(stream));
    ++sctx->wsc_calls;
}


static struct lsquic_stream_ctx *
wt_on_uni_stream (struct lsquic_wt_session *sess, struct lsquic_stream *stream)
{
    struct lsquic_wt_session_ctx *ctx = lsquic_wt_session_get_ctx(sess);
    unsigned char byte;

    assert(!ctx->wsc_data);
    assert(lsquic_wt_session_from_stream(stream) == sess);
    assert(!lsquic_stream_get_ctx(stream));
    ctx->wsc_data = stream;
    switch (ctx->wsc_case)
    {
    case WT_UNI_SHUTDOWN:
        assert(0 == lsquic_stream_shutdown(stream, 0));
        break;
    case WT_UNI_CLOSE:
        assert(0 == lsquic_stream_close(stream));
        break;
    case WT_UNI_EXPLICIT_CODE:
        assert(0 == lsquic_wt_stream_stop_sending(stream, 7));
        break;
    case WT_UNI_RESET_AT:
        assert(1 == lsquic_stream_read(stream, &byte, 1));
        assert(byte == 'x');
        break;
    default:
        break;
    }
    assert(ctx->wsc_calls == 0);
    return ctx->wsc_expected;
}


static void
wt_on_stream_reset (struct lsquic_stream *stream, struct lsquic_stream_ctx *ctx,
                                 const struct lsquic_wt_stream_error *error)
{
    wt_on_stream_event(stream, ctx);
    assert(error->kind == LSQWT_STREAM_ERROR_APPLICATION);
    assert(error->wire_code == WT_APP_ERROR_MIN_H3 + 9);
    assert(error->application_code == 9);
    lsquic_stream_set_ctx(stream, NULL);
}


static void
wt_on_session_close (struct lsquic_wt_session *sess,
    struct lsquic_wt_session_ctx *ctx, uint32_t UNUSED_code,
    const char *UNUSED_reason, size_t UNUSED_reason_len)
{
    assert(ctx == lsquic_wt_session_get_ctx(sess));
    ++ctx->wsc_session_closes;
}


static uint32_t
wt_on_ss_code (struct lsquic_stream *stream, struct lsquic_stream_ctx *ctx)
{
    wt_on_stream_event(stream, ctx);
    return 0;
}


static void
check_wt_data_callbacks (struct lsquic_stream *stream,
                         struct lsquic_wt_session *sess)
{
    struct lsquic_wt_session_ctx *ctx = lsquic_wt_session_get_ctx(sess);
    uint64_t code = UINT64_MAX;

    assert(lsquic_wt_session_from_stream(stream) == sess);
    assert(lsquic_stream_get_ctx(stream) == ctx->wsc_expected);
    ctx->wsc_calls = 0;
    stream->stream_if->on_read(stream, stream->st_ctx);
    assert(ctx->wsc_calls == 1);
    stream->stream_if->on_write(stream, stream->st_ctx);
    assert(ctx->wsc_calls == 2);
    assert(0 == stream->conn_pub->cp_get_ss_code(stream, &code));
    assert(code == WT_APP_ERROR_MIN_H3);
    assert(ctx->wsc_calls == 3);
    stream->conn_pub->cp_on_stream_committed(stream);
    assert(ctx->wsc_calls == 4);
    assert(lsquic_wt_session_from_stream(stream) == sess);
}


static struct lsquic_stream *
new_incoming_uni (struct lsquic_conn_public *pub)
{
    static unsigned char bytes[] = { 4, 'x' };  /* Session ID and payload. */
    struct lsquic_packet_in *packet;
    struct stream_frame *frame;
    struct lsquic_stream *stream;
    lsquic_stream_id_t id;

    id = pub->lconn->cn_flags & LSCONN_SERVER ? 2 : 3;
    stream = lsquic_stream_new(id, pub, lsquic_wt_uni_stream_if(), NULL,
                                0, 0, SCF_IETF | SCF_CALL_ON_NEW);
    assert(stream && lsquic_stream_get_attachment(stream));
    assert(lsquic_hash_insert(pub->all_streams, &stream->id,
                            sizeof(stream->id), stream, &stream->sm_hash_el));
    packet = lsquic_mm_get_packet_in(pub->mm);
    assert(packet);
    packet->pi_data = bytes;
    packet->pi_data_sz = sizeof(bytes);
    packet->pi_refcnt = 1;
    frame = lsquic_malo_get(pub->mm->malo.stream_frame);
    assert(frame);
    memset(frame, 0, sizeof(*frame));
    frame->packet_in = packet;
    frame->data_frame.df_data = bytes;
    frame->data_frame.df_size = sizeof(bytes);
    assert(0 == lsquic_stream_frame_in(stream, frame));
    return stream;
}


static void
check_wt_uni_callbacks (struct lsquic_stream *stream,
                struct lsquic_wt_session_ctx *ctx,
                struct lsquic_stream_ctx *replacement)
{
    switch (ctx->wsc_case)
    {
    case WT_UNI_IMMEDIATE:
    case WT_UNI_BUFFERED:
        assert(lsquic_stream_get_ctx(stream) == ctx->wsc_expected);
        stream->stream_if->on_read(stream, stream->st_ctx);
        assert(ctx->wsc_calls == 1);
        ctx->wsc_expected = replacement;
        lsquic_stream_set_ctx(stream, replacement);
        stream->stream_if->on_read(stream, stream->st_ctx);
        assert(ctx->wsc_calls == 2);
        break;
    case WT_UNI_SHUTDOWN:
    case WT_UNI_CLOSE:
        assert(stream->sm_qflags & SMQF_SEND_STOP_SENDING);
        assert(ctx->wsc_calls == 1);
        assert(stream->sm_ss_code == WT_APP_ERROR_MIN_H3);
        break;
    case WT_UNI_EXPLICIT_CODE:
        assert(stream->sm_qflags & SMQF_SEND_STOP_SENDING);
        assert(ctx->wsc_calls == 0);
        assert(stream->sm_ss_code == WT_APP_ERROR_MIN_H3 + 7);
        break;
    case WT_UNI_RESET_AT:
        assert(ctx->wsc_calls == 1);
        assert(!lsquic_stream_get_ctx(stream));  /* Cleared by on_reset. */
        ctx->wsc_expected = NULL;
        assert(0 == lsquic_stream_reset_stream_at_in(stream, 3, 2,
                                                WT_APP_ERROR_MIN_H3 + 9));
        assert(ctx->wsc_calls == 1);
        break;
    default:
        assert(0);
    }
}


static void
test_wt_uni_contexts (struct lsquic_stream *control,
                      const struct lsquic_wt_accept_params *params)
{
    struct lsquic_conn_public *pub = control->conn_pub;
    struct lsquic_wt_session_ctx *ctx = params->wtap_sess_ctx;
    struct lsquic_stream_ctx replacement = { 4 };
    struct lsquic_wt_session *sess;
    struct lsquic_stream *stream;
    void *attachment;
    unsigned calls;

    stream = new_incoming_uni(pub);
    attachment = lsquic_stream_get_attachment(stream);
    if (ctx->wsc_case == WT_UNI_BUFFERED
                                || ctx->wsc_case == WT_UNI_CLOSE_UNBOUND)
    {
        stream->stream_if->on_read(stream, stream->st_ctx);
        assert(!lsquic_wt_session_from_stream(stream));
        assert(!(stream->sm_qflags & SMQF_WANT_READ));
        assert(lsquic_stream_get_attachment(stream) == attachment);
        if (ctx->wsc_case == WT_UNI_CLOSE_UNBOUND)
        {
            assert(0 == lsquic_stream_close(stream));
            assert(stream->sm_qflags & SMQF_CALL_ONCLOSE);
            lsquic_stream_call_on_close(stream);
            assert(!lsquic_stream_get_attachment(stream));
        }
        assert(0 == lsquic_wt_accept(control, params));
    }
    else
    {
        assert(0 == lsquic_wt_accept(control, params));
        if (ctx->wsc_case == WT_UNI_RESET_AT)
            assert(0 == lsquic_stream_reset_stream_at_in(stream, 3, 2,
                                                    WT_APP_ERROR_MIN_H3 + 9));
        stream->stream_if->on_read(stream, stream->st_ctx);
    }

    sess = lsquic_wt_session_from_stream(control);
    assert(sess);
    if (ctx->wsc_case == WT_UNI_CLOSE_UNBOUND)
    {
        assert(!ctx->wsc_data && !ctx->wsc_calls);
        assert(!lsquic_stream_get_attachment(stream));
    }
    else
    {
        assert(ctx->wsc_data == stream);
        assert(lsquic_wt_session_from_stream(stream) == sess);
        assert(lsquic_stream_get_attachment(stream) == attachment);
        check_wt_uni_callbacks(stream, ctx, &replacement);
        if (!lsquic_stream_is_closed(stream))
            assert(0 == lsquic_stream_close(stream));
        calls = ctx->wsc_calls;
        assert(stream->sm_qflags & SMQF_CALL_ONCLOSE);
        lsquic_stream_call_on_close(stream);
        assert(ctx->wsc_calls == calls + 1);
        assert(!lsquic_stream_get_ctx(stream));
        assert(lsquic_stream_get_attachment(stream) == attachment);
        assert(lsquic_wt_session_from_stream(stream) == sess);
    }

    /* A bound stream pins the session until destruction, even after close. */
    control->stream_flags |= STREAM_FIN_REACHED;
    lsquic_stream_destroy(control);
    assert(ctx->wsc_session_closes == (ctx->wsc_case == WT_UNI_CLOSE_UNBOUND));
    calls = ctx->wsc_calls;
    lsquic_hash_erase(pub->all_streams, &stream->sm_hash_el);
    lsquic_stream_destroy(stream);
    assert(ctx->wsc_calls == calls);
    assert(ctx->wsc_session_closes == 1);
}


static void
test_wt_stream_contexts (int server, enum wt_stream_case test_case)
{
    static const struct conn_iface conn_if = {
        .ci_user_stream_progress = user_stream_progress,
    };
    static const struct lsquic_stream_if http_if = {
        .on_new_stream = http_on_new_stream,
        .on_close = http_on_close,
    };
    static const struct lsquic_webtransport_if wt_if = {
        .wti_on_session_close = wt_on_session_close,
        .wti_on_uni_stream = wt_on_uni_stream,
        .wti_on_bidi_stream = wt_on_bidi_stream,
        .wti_on_stream_reset = wt_on_stream_reset,
        .wti_on_stream_read = wt_on_stream_event,
        .wti_on_stream_write = wt_on_stream_event,
        .wti_on_stream_close = wt_on_stream_event,
        .wti_on_stream_committed = wt_on_stream_event,
        .wti_on_stream_ss_code = wt_on_ss_code,
    };
    static const struct network_path path = { .np_pack_size = 1370 };
    struct lsquic_engine_public enpub = { 0 };
    struct lsquic_conn conn = { 0 };
    struct lsquic_conn_public pub = { 0 };
    struct lsquic_send_ctl send_ctl = { 0 };
    struct lsquic_wt_session_ctx ctx = { 0 };
    struct lsquic_wt_accept_params params = { 0 };
    struct lsquic_stream_ctx request_ctx = { 1 }, control_ctx = { 2 },
                             initial = { 3 }, replacement = { 4 };
    struct lsquic_stream *request, *control, *data;
    struct lsquic_wt_session *sess;
    const enum stream_ctor_flags flags = SCF_IETF | SCF_CALL_ON_NEW;

    enpub.enp_stream_if = &http_if;
    enpub.enp_settings.es_http_datagrams = 1;
    enpub.enp_settings.es_webtransport = 1;
    enpub.enp_flags = ENPUB_HTTP | ENPUB_PROC;
    conn.cn_if = &conn_if;
    if (server)
        conn.cn_flags |= LSCONN_SERVER;
    pub.lconn = &conn;
    pub.enpub = &enpub;
    pub.mm = &enpub.enp_mm;
    assert(0 == lsquic_mm_init(pub.mm));
    pub.send_ctl = &send_ctl;
    pub.path = &path;
    pub.cp_flags = CP_H3_PEER_SETTINGS | CP_WEBTRANSPORT | CP_CONNECT_PROTOCOL;
    pub.all_streams = lsquic_hash_create();
    assert(pub.all_streams);
    TAILQ_INIT(&pub.wt_sessions);
    TAILQ_INIT(&pub.read_streams);
    TAILQ_INIT(&pub.sending_streams);
    TAILQ_INIT(&pub.service_streams);
    lsquic_cfcw_init(&pub.cfcw, &pub, 0x4000);

    control = lsquic_stream_new(4, &pub, &http_if, &control_ctx, 0, 0,
                                flags | SCF_HTTP);
    assert(control);
    if (server) /* The CONNECT response is already being sent. */
        control->sm_send_headers_state = SSHS_HBLOCK_SENDING;
    params.wtap_wt_if = &wt_if;
    params.wtap_sess_ctx = &ctx;
    ctx.wsc_expected = server ? NULL : &initial;
    ctx.wsc_case = test_case;
    if (test_case != WT_BIDI)
    {
        test_wt_uni_contexts(control, &params);
        goto cleanup;
    }
    assert(0 == lsquic_wt_accept(control, &params));
    sess = lsquic_wt_session_from_stream(control);
    assert(sess && lsquic_wt_session_get_ctx(sess) == &ctx);

    request = lsquic_stream_new(8, &pub, &http_if, &request_ctx, 0, 0,
                                flags | SCF_HTTP);
    assert(request);
    check_wt_hooks_ignored(request);
    check_wt_hooks_ignored(control);
    assert(ctx.wsc_calls == 0);
    assert(lsquic_stream_get_ctx(request) == &request_ctx);
    assert(lsquic_stream_get_ctx(control) == &control_ctx);
    assert(lsquic_wt_session_from_stream(request) == NULL);
    assert(lsquic_wt_session_from_stream(control) == sess);

    /* Switch an incoming bidi stream with a pre-existing HTTP context. */
    data = lsquic_stream_new(server ? 12 : 1, &pub, &http_if, &request_ctx,
                             0, 0, flags);
    assert(data);
    pub.cp_on_hq_switch_stream(data, lsquic_stream_id(control));
    assert(!(data->sm_qflags & SMQF_SEND_RST));
    assert(ctx.wsc_data == data);
    check_wt_data_callbacks(data, sess);

    lsquic_stream_set_ctx(data, &replacement);
    ctx.wsc_expected = &replacement;
    check_wt_data_callbacks(data, sess);
    lsquic_stream_set_ctx(data, NULL);
    ctx.wsc_expected = NULL;
    check_wt_data_callbacks(data, sess);

    lsquic_stream_destroy(data);
    assert(ctx.wsc_calls == 5);  /* on_close still sees the session. */
    request->stream_flags |= STREAM_FIN_REACHED;
    control->stream_flags |= STREAM_FIN_REACHED;
    lsquic_stream_destroy(request);
    lsquic_stream_destroy(control);
cleanup:
    assert(TAILQ_EMPTY(&pub.wt_sessions));
    lsquic_conn_http_dg_cleanup(&pub);
    lsquic_hash_destroy(pub.all_streams);
    lsquic_mm_cleanup(pub.mm);
}


static void
test_extra_resp_header_validation (void)
{
    int null_headers_rejected, zero_len_ok, rejected;
    int negative_rejected, overflow_rejected;

    null_headers_rejected = zero_len_ok = rejected = 0;
    negative_rejected = overflow_rejected = 0;
    assert(0 == lsquic_wt_test_extra_resp_header_validation(
                                &null_headers_rejected, &zero_len_ok));
    assert(null_headers_rejected);
    assert(zero_len_ok);

    assert(0 == lsquic_wt_test_send_response_rejects_missing_extra_headers(
                                                                    &rejected));
    assert(rejected);

    assert(0 == lsquic_wt_test_response_header_count_validation(
                                &negative_rejected, &overflow_rejected));
    assert(negative_rejected);
    assert(overflow_rejected);
}


static void
test_dgq_overflow_rejected (void)
{
    int overflow_rejected;

    overflow_rejected = 0;
    assert(0 == lsquic_wt_test_dgq_overflow_rejected(0, &overflow_rejected));
    assert(overflow_rejected);

    overflow_rejected = 0;
    assert(0 == lsquic_wt_test_dgq_overflow_rejected(1, &overflow_rejected));
    assert(overflow_rejected);
}


static void
test_open_stream_init_failure (void)
{
    int aborted, freed_dynamic_onnew;

    aborted = freed_dynamic_onnew = 0;
    assert(0 == lsquic_wt_test_open_stream_init_failure(0, &aborted,
                                                        &freed_dynamic_onnew));
    assert(aborted);
    assert(freed_dynamic_onnew);

    aborted = freed_dynamic_onnew = 0;
    assert(0 == lsquic_wt_test_open_stream_init_failure(1, &aborted,
                                                        &freed_dynamic_onnew));
    assert(aborted);
    assert(freed_dynamic_onnew);
}


static void
test_datagram_write_state_rollback (void)
{
    int want_flag_cleared, send_disarmed;

    want_flag_cleared = send_disarmed = 0;
    assert(0 == lsquic_wt_test_datagram_write_state_rollback(
                                        &want_flag_cleared, &send_disarmed));
    assert(want_flag_cleared);
    assert(send_disarmed);
}


static void
test_http_dg_write_path (void)
{
    static const unsigned char dg[] = { 'd', 'g', };
    unsigned consume_calls, callback_calls, queued_after, disarm_calls;
    int want_flag_set, is_closing, saved_errno;

    consume_calls = callback_calls = queued_after = disarm_calls = 0;
    want_flag_set = is_closing = saved_errno = 0;
    assert(0 == lsquic_wt_test_http_dg_write_path(
                WT_TEST_HTTP_DG_WRITE_PREQUEUE, dg, sizeof(dg), 16,
                &consume_calls, &callback_calls, &queued_after,
                &want_flag_set, &is_closing, &disarm_calls, &saved_errno));
    assert(consume_calls == 1);
    assert(callback_calls == 0);
    assert(queued_after == 0);
    assert(!want_flag_set);
    assert(!is_closing);
    assert(saved_errno == 0);

    consume_calls = callback_calls = queued_after = disarm_calls = 0;
    want_flag_set = is_closing = saved_errno = 0;
    assert(0 == lsquic_wt_test_http_dg_write_path(
                WT_TEST_HTTP_DG_WRITE_WANT | WT_TEST_HTTP_DG_WRITE_CB_QUEUE,
                dg, sizeof(dg), 16, &consume_calls, &callback_calls,
                &queued_after, &want_flag_set, &is_closing, &disarm_calls,
                &saved_errno));
    assert(consume_calls == 1);
    assert(callback_calls == 1);
    assert(queued_after == 0);
    assert(want_flag_set);
    assert(!is_closing);
    assert(disarm_calls == 0);
    assert(saved_errno == 0);

    consume_calls = callback_calls = queued_after = disarm_calls = 0;
    want_flag_set = is_closing = saved_errno = 0;
    assert(-1 == lsquic_wt_test_http_dg_write_path(
                WT_TEST_HTTP_DG_WRITE_WANT | WT_TEST_HTTP_DG_WRITE_CB_QUEUE
              | WT_TEST_HTTP_DG_WRITE_CB_CLOSE,
                dg, sizeof(dg), 16, &consume_calls, &callback_calls,
                &queued_after, &want_flag_set, &is_closing, &disarm_calls,
                &saved_errno));
    assert(consume_calls == 0);
    assert(callback_calls == 1);
    assert(queued_after == 0);
    assert(!want_flag_set);
    assert(is_closing);
    assert(saved_errno == EAGAIN);
}


static void
test_wt_uni_switch_failure (void)
{
    int restored_if, restored_ctx, close_attempted;

    restored_if = restored_ctx = close_attempted = 0;
    assert(0 == lsquic_ietf_test_wt_uni_switch_failure(&restored_if,
                                                       &restored_ctx,
                                                       &close_attempted));
    assert(restored_if);
    assert(restored_ctx);
    assert(close_attempted);
}


static void
test_read_error_closes_stream (void)
{
    int control_closed, uni_closed;

    control_closed = uni_closed = 0;
    assert(0 == lsquic_wt_test_read_error_closes_stream(&control_closed,
                                                        &uni_closed));
    assert(control_closed);
    assert(uni_closed);
}


static void
test_truncated_uni_session_id_is_malformed (void)
{
    static const unsigned char truncated_varint[] = { 0x40, };
    size_t consumed;
    int done, malformed;
    lsquic_stream_id_t session_id;

    consumed = 0;
    done = malformed = 0;
    session_id = 123;
    assert(0 == lsquic_wt_test_uni_read_state(truncated_varint,
                                              sizeof(truncated_varint), 1,
                                              &consumed, &done, &malformed,
                                              &session_id));
    assert(consumed == sizeof(truncated_varint));
    assert(done);
    assert(malformed);
    assert(session_id == 0);
}


static void
test_truncated_capsule_type_fin_aborts (void)
{
    unsigned error_code;

    error_code = 0;
    assert(0 == lsquic_stream_test_truncated_capsule_type_fin_aborts(
                                                                    &error_code));
    assert(error_code == HEC_DATAGRAM_ERROR);
}


int
main (void)
{
    enum wt_stream_case test_case;

    assert(0 == lsquic_global_init(LSQUIC_GLOBAL_CLIENT | LSQUIC_GLOBAL_SERVER));
    test_error_code_mapping();
    test_peer_query_helpers();
    test_stream_helpers();
    test_incoming_session_id_validation();
    test_dgq_policies();
    test_close_capsule_and_close_state();
    test_close_reason_utf8();
    test_deferred_accept_resolution();
    test_accept_status_validation();
    test_reject_status_validation();
    test_write_error_closes_stream();
    test_control_stream_ops_rejected();
    test_strict_negotiation_behavior();
    test_reset_dispatch();
    test_pending_replay_stops_on_close();
    test_destroy_while_closing();
    test_stream_switch_failure_restores_state();
    for (test_case = WT_BIDI; test_case < N_WT_STREAM_CASES; ++test_case)
    {
        test_wt_stream_contexts(0, test_case);
        test_wt_stream_contexts(1, test_case);
    }
    test_extra_resp_header_validation();
    test_dgq_overflow_rejected();
    test_open_stream_init_failure();
    test_datagram_write_state_rollback();
    test_http_dg_write_path();
    test_wt_uni_switch_failure();
    test_read_error_closes_stream();
    test_truncated_uni_session_id_is_malformed();
    test_truncated_capsule_type_fin_aborts();
    lsquic_global_cleanup();
    return 0;
}
