/* Copyright (c) 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <stdio.h>

#include "lsquic.h"


#ifndef NDEBUG
void
lsquic_ietf_full_conn_test_repath (unsigned flags, unsigned old_mtu,
                                  unsigned new_mtu, int keep_properties);


void
lsquic_ietf_full_conn_test_path_exhaustion (unsigned flags, int ipv6);


void
lsquic_ietf_full_conn_test_probe_credit (unsigned flags, unsigned input,
                                                                unsigned mtu);


void
lsquic_ietf_full_conn_test_probe_lifecycle (unsigned flags);


void
lsquic_ietf_full_conn_test_probe_review (unsigned flags, unsigned version);


void
lsquic_ietf_full_conn_test_preferred_address_probe (unsigned flags, int ipv6,
                                            int allow_migration, int retire);
#endif


enum dcid_retirement_test_result
{
    DRTR_PRIMARY_SETUP,
    DRTR_INITIAL_CIDS_ACCEPTED,
    DRTR_NEW_CID_ACCEPTED,
    DRTR_PATHS_DROPPED,
    DRTR_PATH_WORK_CANCELED,
    DRTR_OLD_CIDS_QUEUED,
    DRTR_TOKENS_RECONCILED,
    DRTR_REPLACEMENT_CURRENT,
    DRTR_REPLACEMENT_ASSIGNED,
    DRTR_SPIN_RESET,
    DRTR_STALE_RESPONSE_IGNORED,
    DRTR_STALE_RESPONSE_NO_REVIVE,
    DRTR_DUP_SETUP,
    DRTR_DUP_CID_STORED,
    DRTR_DUP_CID_ACCEPTED,
    DRTR_DUP_OLD_CID_QUEUED,
    DRTR_DUP_REPLACEMENT_CURRENT,
    DRTR_DUP_REPLACEMENT_ASSIGNED,
    DRTR_DUP_TOKEN_REGISTERED_ONCE,
    DRTR_DUP_SPIN_RESET,
    DRTR_UNUSED_TOKEN_NOT_REGISTERED,
    DRTR_RETIRED_INGRESS_NOT_REVIVED,
    DRTR_DUP_TOKEN_MISMATCH_REJECTED,
    DRTR_ASSIGNED_REPLACEMENT_SKIPPED,
    DRTR_REPLACEMENT_EXHAUSTION_CLOSED,
    DRTR_RETIRED_CID_RAISED_RPT,
    DRTR_RETIRED_CID_EXHAUSTION_CLOSED,
    DRTR_MANUAL_RETIRE_RECONCILED,
    DRTR_SUCCESSFUL_MIGRATION_RETIRED,
    N_DCID_RETIREMENT_TEST_RESULTS,
};


void
lsquic_ietf_full_conn_test_dcid_retirement (
                    unsigned results[N_DCID_RETIREMENT_TEST_RESULTS]);


int
main (void)
{
    unsigned results[N_DCID_RETIREMENT_TEST_RESULTS];
#ifndef NDEBUG
    const unsigned flags[] = { 0, LSENG_SERVER, LSENG_HTTP,
                               LSENG_SERVER | LSENG_HTTP };
    const unsigned inputs[] = { 1, 9, 10, 36, 399, 400, 401, 800, 1200 };
    const unsigned mtus[] = { 1200, 1370, 5000 };
    unsigned i, j, k;
    int keep;
#else
    unsigned i;
#endif
    int failed;

    if (0 != lsquic_global_init(LSQUIC_GLOBAL_CLIENT | LSQUIC_GLOBAL_SERVER))
    {
        fprintf(stderr, "cannot initialize LSQUIC globals\n");
        return 1;
    }
    lsquic_ietf_full_conn_test_dcid_retirement(results);
    failed = 0;
    for (i = 0; i < N_DCID_RETIREMENT_TEST_RESULTS; ++i)
        if (results[i] != 1)
        {
            fprintf(stderr, "DCID retirement result %u failed\n", i);
            failed = 1;
        }

#ifndef NDEBUG
    for (i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i)
    {
        for (j = 0; j < sizeof(inputs) / sizeof(inputs[0]); ++j)
            for (k = 0; k < sizeof(mtus) / sizeof(mtus[0]); ++k)
                lsquic_ietf_full_conn_test_probe_credit(flags[i], inputs[j],
                                                                    mtus[k]);
        if (flags[i] & LSENG_SERVER)
            lsquic_ietf_full_conn_test_probe_lifecycle(flags[i]);
        lsquic_ietf_full_conn_test_probe_review(flags[i], LSQVER_I001);
        lsquic_ietf_full_conn_test_probe_review(flags[i], LSQVER_I002);
        lsquic_ietf_full_conn_test_path_exhaustion(flags[i], 0);
        lsquic_ietf_full_conn_test_path_exhaustion(flags[i], 1);
        for (keep = 0; keep < 2; ++keep)
        {
            lsquic_ietf_full_conn_test_repath(flags[i], 1200, 1460, keep);
            lsquic_ietf_full_conn_test_repath(flags[i], 1460, 1200, keep);
        }
    }
    lsquic_ietf_full_conn_test_preferred_address_probe(0, 0, 0, 0);
    lsquic_ietf_full_conn_test_preferred_address_probe(0, 0, 1, 0);
    lsquic_ietf_full_conn_test_preferred_address_probe(LSENG_HTTP, 1, 1, 0);
    lsquic_ietf_full_conn_test_preferred_address_probe(0, 0, 1, 1);
    lsquic_ietf_full_conn_test_preferred_address_probe(LSENG_HTTP, 1, 0, 1);
#endif
    lsquic_global_cleanup();
    return failed;
}
