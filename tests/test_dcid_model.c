/* Copyright (c) 2026 LiteSpeed Technologies Inc.  See LICENSE. */
/*
 * Model-based randomized test of peer-issued DCID management.  The model
 * itself lives in lsquic_full_conn_ietf.c; see
 * lsquic_ietf_full_conn_test_dcid_model().
 *
 * Usage: test_dcid_model [seed [steps [adversarial [verbose]]]]
 *
 * Without arguments, a fixed set of seeds is run in both conformant and
 * adversarial modes.  With a seed, only that run is performed, which is
 * useful for soak testing and for reproducing failures.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lsquic.h"


/* Must match the definition in lsquic_full_conn_ietf.c */
struct lsquic_dcid_model_stats
{
    unsigned    dms_steps;
    unsigned    dms_ncids;
    unsigned    dms_rpt_raises;
    unsigned    dms_paths_initialized;
    unsigned    dms_switches;
    unsigned    dms_paths_dropped;
    unsigned    dms_assigned_retired_by_rpt;
    unsigned    dms_candidate_retired_by_rpt;
    unsigned    dms_rcids;
    unsigned    dms_dup_rcids;
    unsigned    dms_voluntary;
    unsigned    dms_alarms;
    unsigned    dms_closes;
};


int
lsquic_ietf_full_conn_test_dcid_model (unsigned seed, unsigned n_steps,
        int adversarial, const unsigned char *skip,
        struct lsquic_dcid_model_stats *stats,
        void (*trace)(void *, unsigned, const char *), void *trace_ctx,
        char *errbuf, size_t errbuf_sz);


void
lsquic_ietf_full_conn_test_dcid_model_drain (int adversarial);


enum { DEFAULT_STEPS = 400, DEFAULT_SEEDS = 200, };


static void
print_step (void *UNUSED_ctx, unsigned step, const char *desc)
{
    fprintf(stderr, "  step %4u: %s\n", step, desc);
}


static void
add_stats (struct lsquic_dcid_model_stats *total,
                                    const struct lsquic_dcid_model_stats *run)
{
    total->dms_steps += run->dms_steps;
    total->dms_ncids += run->dms_ncids;
    total->dms_rpt_raises += run->dms_rpt_raises;
    total->dms_paths_initialized += run->dms_paths_initialized;
    total->dms_switches += run->dms_switches;
    total->dms_paths_dropped += run->dms_paths_dropped;
    total->dms_assigned_retired_by_rpt += run->dms_assigned_retired_by_rpt;
    total->dms_candidate_retired_by_rpt += run->dms_candidate_retired_by_rpt;
    total->dms_rcids += run->dms_rcids;
    total->dms_dup_rcids += run->dms_dup_rcids;
    total->dms_voluntary += run->dms_voluntary;
    total->dms_alarms += run->dms_alarms;
    total->dms_closes += run->dms_closes;
}


static void
print_stats (const char *mode, const struct lsquic_dcid_model_stats *stats)
{
    printf("%s: %u steps, %u NEW_CONNECTION_ID frames, %u RPT raises, "
        "%u paths initialized, %u switches, %u paths dropped, "
        "%u assigned DCIDs retired by RPT, %u of them on candidate paths, "
        "%u RETIRE_CONNECTION_ID frames (%u repeated), "
        "%u voluntary retirements, %u alarms, %u closes\n", mode,
        stats->dms_steps, stats->dms_ncids, stats->dms_rpt_raises,
        stats->dms_paths_initialized, stats->dms_switches,
        stats->dms_paths_dropped, stats->dms_assigned_retired_by_rpt,
        stats->dms_candidate_retired_by_rpt, stats->dms_rcids,
        stats->dms_dup_rcids, stats->dms_voluntary, stats->dms_alarms,
        stats->dms_closes);
}


/* Remove steps that are not needed to reproduce the failure and print
 * the remaining ones.
 */
static void
report_failure (unsigned seed, unsigned n_steps, int adversarial,
                                    int failed_step, const char *errmsg)
{
    struct lsquic_dcid_model_stats stats;
    unsigned char *skip;
    char errbuf[256];
    unsigned i;
    int s;

    fprintf(stderr, "seed %u (%s) failed at step %d: %s\n", seed,
            adversarial ? "adversarial" : "conformant", failed_step, errmsg);
    if ((unsigned) failed_step < n_steps)
        n_steps = failed_step + 1;
    skip = calloc(n_steps, 1);
    if (!skip)
        return;
    for (i = n_steps; i-- > 0; )
    {
        skip[i] = 1;
        s = lsquic_ietf_full_conn_test_dcid_model(seed, n_steps, adversarial,
                            skip, &stats, NULL, NULL, errbuf, sizeof(errbuf));
        if (s < 0)
            skip[i] = 0;
    }
    fprintf(stderr, "minimized trace:\n");
    s = lsquic_ietf_full_conn_test_dcid_model(seed, n_steps, adversarial,
                    skip, &stats, print_step, NULL, errbuf, sizeof(errbuf));
    fprintf(stderr, "minimized run failed at step %d: %s\n", s, errbuf);
    free(skip);
}


static int
run (unsigned seed, unsigned n_steps, int adversarial, int verbose,
                                    struct lsquic_dcid_model_stats *total)
{
    struct lsquic_dcid_model_stats stats;
    char errbuf[256];
    int failed_step;

    errbuf[0] = '\0';
    failed_step = lsquic_ietf_full_conn_test_dcid_model(seed, n_steps,
                            adversarial, NULL, &stats,
                            verbose ? print_step : NULL, NULL,
                            errbuf, sizeof(errbuf));
    add_stats(total, &stats);
    if (failed_step >= 0)
    {
        report_failure(seed, n_steps, adversarial, failed_step, errbuf);
        return -1;
    }
    else
        return 0;
}


int
main (int argc, char **argv)
{
    struct lsquic_dcid_model_stats totals[2];
    unsigned seed, n_steps;
    int adversarial, verbose, failed;

    if (0 != lsquic_global_init(LSQUIC_GLOBAL_SERVER))
    {
        fprintf(stderr, "cannot initialize LSQUIC globals\n");
        return 1;
    }

    memset(totals, 0, sizeof(totals));
    failed = 0;
    if (argc > 1)
    {
        seed = strtoul(argv[1], NULL, 0);
        n_steps = argc > 2 ? strtoul(argv[2], NULL, 0) : DEFAULT_STEPS;
        adversarial = argc > 3 ? atoi(argv[3]) : 0;
        verbose = argc > 4 ? atoi(argv[4]) : 0;
        failed = run(seed, n_steps, adversarial, verbose,
                                                    &totals[adversarial != 0]);
        print_stats(adversarial ? "adversarial" : "conformant",
                                                &totals[adversarial != 0]);
    }
    else
    {
        for (adversarial = 0; adversarial < 2; ++adversarial)
        {
            lsquic_ietf_full_conn_test_dcid_model_drain(adversarial);
            for (seed = 1; seed <= DEFAULT_SEEDS; ++seed)
                failed |= run(seed, DEFAULT_STEPS, adversarial, 0,
                                                        &totals[adversarial]);
            print_stats(adversarial ? "adversarial" : "conformant",
                                                        &totals[adversarial]);
        }
        /* Guard against a model that stops reaching the states of
         * interest: GL #100 needs an assigned DCID on a candidate path to
         * be retired by Retire Prior To.
         */
        if (!failed && (totals[0].dms_candidate_retired_by_rpt == 0
                        || totals[0].dms_switches == 0
                        || totals[0].dms_paths_dropped == 0
                        || totals[0].dms_voluntary == 0
                        || totals[0].dms_rcids == 0
                        || totals[1].dms_closes == 0))
        {
            fprintf(stderr, "model did not reach the expected states\n");
            failed = 1;
        }
    }

    lsquic_global_cleanup();
    return failed != 0;
}
