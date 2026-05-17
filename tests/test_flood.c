#include <libospf/lsa.h>

#include "internal.h"
#include "test_main.h"

static void make_test_router_lsa(libospf_lsa_t *lsa, uint32_t adv_router,
                                 uint32_t sequence)
{
    uint16_t checksum = 0;

    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 1;
    lsa->options = 0x02u;
    lsa->id = adv_router;
    lsa->adv_router = adv_router;
    lsa->sequence = sequence;
    lsa->length = 20;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void test_newer_lsa_from_neighbor_is_acked_and_installed(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t lsa;

    make_test_router_lsa(&lsa, 0x01010101u, 0x80000001u);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_received_lsa(NULL, &lsa, &decision));
    TEST_ASSERT_EQ_INT(1, decision.install);
    TEST_ASSERT_EQ_INT(1, decision.ack_direct);
    TEST_ASSERT_EQ_INT(1, decision.flood_same_area);

    libospf_lsa_destroy(&lsa);
}

static void test_self_originated_lsa_is_acked_but_not_installed(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t lsa;

    make_test_router_lsa(&lsa, 0x02020202u, 0x80000001u);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_self_originated(0x02020202u, &lsa, &decision));
    TEST_ASSERT_EQ_INT(0, decision.install);
    TEST_ASSERT_EQ_INT(1, decision.ack_direct);
    TEST_ASSERT_EQ_INT(0, decision.flood_same_area);

    libospf_lsa_destroy(&lsa);
}

int main(void)
{
    const test_case_t tests[] = {
        {"newer LSA from neighbor is acked and installed",
         test_newer_lsa_from_neighbor_is_acked_and_installed},
        {"self-originated LSA is acked but not installed",
         test_self_originated_lsa_is_acked_but_not_installed},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
