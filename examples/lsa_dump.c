#include <libospf/libospf.h>

#include <stdio.h>

static const uint8_t router_lsa[24] = {
    0x00, 0x01, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x02, 0x02, 0x02, 0x02, 0x80, 0x00, 0x00, 0x01,
    0x15, 0x42, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00
};

int main(void)
{
    libospf_lsa_t lsa;
    size_t consumed = 0;
    libospf_err_t err;

    libospf_lsa_init(&lsa);
    err = libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                            LIBOSPF_LSA_SCOPE_AREA, router_lsa,
                            sizeof(router_lsa), &consumed);
    if (err != LIBOSPF_OK) {
        fprintf(stderr, "lsa parse failed: %s\n", libospf_strerror(err));
        libospf_lsa_destroy(&lsa);
        return 1;
    }
    printf("lsa type=%u id=%08x adv=%08x len=%u consumed=%zu\n",
           (unsigned int)lsa.type, lsa.id, lsa.adv_router, lsa.length,
           consumed);
    libospf_lsa_destroy(&lsa);
    return 0;
}
