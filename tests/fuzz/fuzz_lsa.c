#include <libospf/lsa.h>

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    libospf_lsa_t lsa;
    size_t consumed = 0;

    libospf_lsa_init(&lsa);
    (void)libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                            LIBOSPF_LSA_SCOPE_AREA, data, size, &consumed);
    libospf_lsa_destroy(&lsa);

    libospf_lsa_init(&lsa);
    (void)libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                            LIBOSPF_LSA_SCOPE_AREA, data, size, &consumed);
    libospf_lsa_destroy(&lsa);

    return 0;
}
