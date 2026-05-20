#include <libospf/lsa.h>

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    libospf_lsa_t lsa;
    size_t consumed = 0;

    libospf_lsa_init(&lsa);
    if (libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2, LIBOSPF_LSA_SCOPE_AREA,
                          data, size, &consumed) == LIBOSPF_OK) {
        (void)libospf_lsa_validate(&lsa,
                                   LIBOSPF_LSA_VALIDATE_LENGTH |
                                       LIBOSPF_LSA_VALIDATE_SCOPE |
                                       LIBOSPF_LSA_VALIDATE_CHECKSUM);
    }
    libospf_lsa_destroy(&lsa);

    libospf_lsa_init(&lsa);
    if (libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3, LIBOSPF_LSA_SCOPE_AREA,
                          data, size, &consumed) == LIBOSPF_OK) {
        (void)libospf_lsa_validate(&lsa,
                                   LIBOSPF_LSA_VALIDATE_LENGTH |
                                       LIBOSPF_LSA_VALIDATE_SCOPE |
                                       LIBOSPF_LSA_VALIDATE_CHECKSUM);
    }
    libospf_lsa_destroy(&lsa);

    return 0;
}
