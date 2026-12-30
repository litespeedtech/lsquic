/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>
#include <string.h>

#include "lsquic.h"

int
main (void)
{
    unsigned mask;
    const char *const *alpns;

    assert(LSQVER_ID29 == 0 && LSQVER_I001 == 1 && LSQVER_I002 == 2);
    assert(LSQVER_RESVED == 3 && N_LSQVER == 4 && LSQVER_VERNEG == 5);
    assert(LSQUIC_DF_VERSIONS == 7 && LSQUIC_SUPPORTED_VERSIONS == 15);
    assert(LSQUIC_IETF_VERSIONS == LSQUIC_SUPPORTED_VERSIONS);
    assert(LSQUIC_IETF_DRAFT_VERSIONS == 9);
    assert(LSQUIC_DEPRECATED_VERSIONS == 0);
    assert(LSQUIC_EXPERIMENTAL_VERSIONS == 8);

    for (mask = 0; mask <= LSQUIC_SUPPORTED_VERSIONS; ++mask)
    {
        assert(!*lsquic_get_alt_svc_versions(mask));
        alpns = lsquic_get_h3_alpns(mask | 0xF000);
        if (mask & (1 << LSQVER_ID29))
            assert(0 == strcmp(*alpns++, "h3-29"));
        if (mask & ((1 << LSQVER_I001)|(1 << LSQVER_I002)))
            assert(0 == strcmp(*alpns++, "h3"));
        assert(!*alpns);
    }
    assert(lsquic_alpn2ver("h3", 2) == LSQVER_I001);
    assert(lsquic_str2ver("h3-v2", 5) == LSQVER_I002);
    return 0;
}
