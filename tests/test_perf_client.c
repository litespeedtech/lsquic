/* Copyright (c) 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <errno.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#ifndef WIN32
#include <sys/socket.h>
#include <unistd.h>
#else
#include "vc_compat.h"
#include <io.h>
#endif

#include "lsquic.h"
#include "../bin/test_common.h"
#include "../bin/prog.h"


#define MAX_STREAMS 2


/* How the server's side of a stream ends */
enum stream_end
{
    SE_FIN,         /* All requested bytes, then FIN */
    SE_SHORT_FIN,   /* FIN arrives one byte early */
    SE_CLOSE,       /* All requested bytes, then closed without FIN */
    SE_RESET,       /* All requested bytes, then read error */
};


struct perf_test
{
    const char         *pt_scenarios[MAX_STREAMS];
    enum stream_end     pt_ends[MAX_STREAMS];
    unsigned            pt_n_streams;
    unsigned            pt_n_completed;
    int                 pt_exit_status;
};


static jmp_buf exit_jmp;
static const struct perf_test *perf_test;
static int exit_status;
static ssize_t read_result;
static int want_read, read_shut, write_shut;
static unsigned n_made_streams, n_stream_closes, n_conn_closes, n_conn_aborts;
static unsigned n_stops, n_cleanups;
static struct lsquic_conn_ctx *conn_ctx;
/* The client only passes these pointers around and compares them to NULL. */
static char conn_storage, stream_storage;
static struct lsquic_conn *const test_conn = (void *) &conn_storage;
static struct lsquic_stream *const test_stream = (void *) &stream_storage;


static ssize_t
mock_stream_readf (struct lsquic_stream *stream,
    size_t (*UNUSED_readf)(void *, const unsigned char *, size_t, int),
    void *UNUSED_ctx)
{
    assert(stream == test_stream);
    assert(!read_shut);
    if (read_result < 0)
    {
        errno = -read_result;
        return -1;
    }
    else
        return read_result;
}


static ssize_t
mock_stream_writef (struct lsquic_stream *stream, struct lsquic_reader *reader)
{
    unsigned char buf[0x100];
    size_t size;

    assert(stream == test_stream);
    assert(!write_shut);
    size = reader->lsqr_size(reader->lsqr_ctx);
    if (size > sizeof(buf))
        size = sizeof(buf);
    return reader->lsqr_read(reader->lsqr_ctx, buf, size);
}


static int
mock_stream_wantread (struct lsquic_stream *UNUSED_stream, int want)
{
    int prev = want_read;
    want_read = want;
    return prev;
}


static int
mock_stream_wantwrite (struct lsquic_stream *UNUSED_stream, int UNUSED_want)
{
    return 0;
}


static int
mock_stream_shutdown (struct lsquic_stream *UNUSED_stream, int how)
{
    if (how == 0)
        read_shut = 1;
    else
    {
        assert(1 == how);
        write_shut = 1;
    }
    return 0;
}


static int
mock_stream_close (struct lsquic_stream *UNUSED_stream)
{
    ++n_stream_closes;
    return 0;
}


static struct lsquic_conn *
mock_stream_conn (const struct lsquic_stream *UNUSED_stream)
{
    return test_conn;
}


static void
mock_conn_make_stream (struct lsquic_conn *UNUSED_conn)
{
    ++n_made_streams;
}


static void
mock_conn_close (struct lsquic_conn *UNUSED_conn)
{
    ++n_conn_closes;
}


static void
mock_conn_abort (struct lsquic_conn *UNUSED_conn)
{
    ++n_conn_aborts;
}


static struct lsquic_conn_ctx *
mock_conn_get_ctx (const struct lsquic_conn *UNUSED_conn)
{
    return conn_ctx;
}


static void
mock_conn_set_ctx (struct lsquic_conn *UNUSED_conn,
                                    struct lsquic_conn_ctx *ctx)
{
    conn_ctx = ctx;
}


static int
mock_conn_get_info (struct lsquic_conn *UNUSED_conn,
                                    struct lsquic_conn_info *UNUSED_info)
{
    return -1;
}


static int
mock_prog_init (struct prog *prog, unsigned UNUSED_flags,
               struct sport_head *UNUSED_sports,
               const struct lsquic_stream_if *stream_if, void *stream_if_ctx)
{
    memset(prog, 0, sizeof(*prog));
    prog->prog_api.ea_stream_if = stream_if;
    prog->prog_api.ea_stream_if_ctx = stream_if_ctx;
    return 0;
}


static int
mock_prog_prep (struct prog *UNUSED_prog)
{
    return 0;
}


static int
mock_prog_connect (struct prog *UNUSED_prog, unsigned char *UNUSED_buf,
                                                    size_t UNUSED_size)
{
    return 0;
}


static void
mock_prog_stop (struct prog *UNUSED_prog)
{
    ++n_stops;
}


static void
mock_prog_cleanup (struct prog *UNUSED_prog)
{
    ++n_cleanups;
}


static int
mock_prog_run (struct prog *);


#if defined(_MSC_VER)
__declspec(noreturn)
#elif defined(__GNUC__)
__attribute__((noreturn))
#endif
static void
mock_exit (int status)
{
    exit_status = status;
    longjmp(exit_jmp, 1);
}


#define lsquic_stream_readf mock_stream_readf
#define lsquic_stream_writef mock_stream_writef
#define lsquic_stream_wantread mock_stream_wantread
#define lsquic_stream_wantwrite mock_stream_wantwrite
#define lsquic_stream_shutdown mock_stream_shutdown
#define lsquic_stream_close mock_stream_close
#define lsquic_stream_conn mock_stream_conn
#define lsquic_conn_make_stream mock_conn_make_stream
#define lsquic_conn_close mock_conn_close
#define lsquic_conn_abort mock_conn_abort
#define lsquic_conn_get_ctx mock_conn_get_ctx
#define lsquic_conn_set_ctx mock_conn_set_ctx
#define lsquic_conn_get_info mock_conn_get_info
#define prog_init mock_prog_init
#define prog_prep mock_prog_prep
#define prog_connect mock_prog_connect
#define prog_run mock_prog_run
#define prog_stop mock_prog_stop
#define prog_cleanup mock_prog_cleanup
#define exit mock_exit
#define main perf_client_main
#include "../bin/perf_client.c"
#undef main
#undef exit
#undef prog_cleanup
#undef prog_stop
#undef prog_run
#undef prog_connect
#undef prog_prep
#undef prog_init
#undef lsquic_conn_get_info
#undef lsquic_conn_set_ctx
#undef lsquic_conn_get_ctx
#undef lsquic_conn_abort
#undef lsquic_conn_close
#undef lsquic_conn_make_stream
#undef lsquic_stream_conn
#undef lsquic_stream_close
#undef lsquic_stream_shutdown
#undef lsquic_stream_wantwrite
#undef lsquic_stream_wantread
#undef lsquic_stream_writef
#undef lsquic_stream_readf


static void
run_stream (const struct lsquic_stream_if *stream_if, enum stream_end end)
{
    struct lsquic_stream_ctx *stream_ctx;
    uint64_t to_read;

    want_read = read_shut = write_shut = 0;
    stream_ctx = stream_if->on_new_stream(NULL, test_stream);
    assert(stream_ctx);

    while (!write_shut)
        stream_if->on_write(test_stream, stream_ctx);
    assert(want_read);
    assert(sizeof(uint64_t) == stream_ctx->write_state.n_h);
    assert(stream_ctx->scenario->bytes_to_send
                                    == stream_ctx->write_state.n_written);

    to_read = stream_ctx->scenario->bytes_to_request;
    if (end == SE_SHORT_FIN)
    {
        assert(to_read > 0);
        --to_read;
    }
    if (to_read > 0)
    {
        read_result = to_read;
        stream_if->on_read(test_stream, stream_ctx);
        assert(to_read == stream_ctx->read_state.n_read);
        assert(!read_shut);
    }

    if (end == SE_FIN || end == SE_SHORT_FIN)
    {
        read_result = 0;
        stream_if->on_read(test_stream, stream_ctx);
        assert(read_shut);
    }
    else if (end == SE_RESET)
    {
        read_result = -ECONNRESET;
        stream_if->on_read(test_stream, stream_ctx);
        assert(1 == n_stream_closes);
        assert(1 == n_conn_aborts);
    }

    /* This frees the stream context. */
    stream_if->on_close(test_stream, stream_ctx);
}


/* Drive the real callbacks and main() exit path without sockets or timers. */
static int
mock_prog_run (struct prog *prog)
{
    const struct lsquic_stream_if *const stream_if
                                            = prog->prog_api.ea_stream_if;
    unsigned n;

    conn_ctx = stream_if->on_new_conn(NULL, test_conn);
    assert(conn_ctx);
    for (n = 0; n < perf_test->pt_n_streams; ++n)
    {
        assert(n + 1 == n_made_streams);
        assert(0 == n_conn_closes);
        run_stream(stream_if, perf_test->pt_ends[n]);
    }
    assert(perf_test->pt_n_streams == n_made_streams);
    assert(1 == n_conn_closes);
    assert(perf_test->pt_n_completed == conn_ctx->n_completed);

    /* This frees the connection context. */
    stream_if->on_conn_closed(test_conn);
    assert(NULL == conn_ctx);
    assert(1 == n_stops);
    return 0;
}


static void
run_perf_test (const struct perf_test *test)
{
    char name[] = "perf_client", opt[] = "-p";
    char scenarios[MAX_STREAMS][0x20];
    char *argv[1 + 2 * MAX_STREAMS + 1];
    struct scenario *scenario;
    int argc;
    unsigned n;

    argc = 0;
    argv[argc++] = name;
    for (n = 0; n < test->pt_n_streams; ++n)
    {
        assert(strlen(test->pt_scenarios[n]) < sizeof(scenarios[n]));
        strcpy(scenarios[n], test->pt_scenarios[n]);
        argv[argc++] = opt;
        argv[argc++] = scenarios[n];
    }
    argv[argc] = NULL;

    perf_test = test;
    s_n_scenarios = 0;
    s_n_conns = 0;
    s_incomplete_transfer = 0;
    n_made_streams = n_stream_closes = n_conn_closes = n_conn_aborts = 0;
    n_stops = n_cleanups = 0;
    exit_status = -1;
    optind = 1;

    if (setjmp(exit_jmp) == 0)
    {
        perf_client_main(argc, argv);
        assert(0 && "main must exit");
    }
    assert(test->pt_exit_status == exit_status);
    assert(1 == n_cleanups);

    while ((scenario = STAILQ_FIRST(&s_scenarios)))
    {
        STAILQ_REMOVE_HEAD(&s_scenarios, next);
        free(scenario);
    }
}


int
main (void)
{
    static const struct perf_test tests[] =
    {
        /* Upload only */
        { { "0:1024", }, { SE_FIN, },       1, 1, EXIT_SUCCESS, },
        { { "0:1024", }, { SE_CLOSE, },     1, 0, EXIT_FAILURE, },
        { { "0:1024", }, { SE_RESET, },     1, 0, EXIT_FAILURE, },
        /* Download only */
        { { "1024:0", }, { SE_FIN, },       1, 1, EXIT_SUCCESS, },
        { { "1024:0", }, { SE_SHORT_FIN, }, 1, 0, EXIT_FAILURE, },
        { { "1024:0", }, { SE_CLOSE, },     1, 0, EXIT_FAILURE, },
        { { "1024:0", }, { SE_RESET, },     1, 0, EXIT_FAILURE, },
        /* Both directions */
        { { "2048:1024", }, { SE_FIN, },    1, 1, EXIT_SUCCESS, },
        /* One failure is enough to fail the whole run */
        { { "0:1024", "0:512", }, { SE_FIN, SE_FIN, },
                                            2, 2, EXIT_SUCCESS, },
        { { "0:1024", "0:512", }, { SE_CLOSE, SE_FIN, },
                                            2, 1, EXIT_FAILURE, },
        { { "0:1024", "0:512", }, { SE_FIN, SE_RESET, },
                                            2, 1, EXIT_FAILURE, },
    };
    unsigned n;

    for (n = 0; n < sizeof(tests) / sizeof(tests[0]); ++n)
        run_perf_test(&tests[n]);
    return 0;
}
