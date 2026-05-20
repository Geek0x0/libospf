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
    TEST_ASSERT_EQ_INT(1, decision.fight_back);
    TEST_ASSERT_EQ_INT(0, decision.flush_self);

    libospf_lsa_destroy(&lsa);
}

static void test_self_originated_max_sequence_lsa_requests_flush(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t lsa;

    make_test_router_lsa(&lsa, 0x02020202u, 0x7fffffffu);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_self_originated(0x02020202u, &lsa, &decision));
    TEST_ASSERT_EQ_INT(1, decision.ack_direct);
    TEST_ASSERT_EQ_INT(0, decision.fight_back);
    TEST_ASSERT_EQ_INT(1, decision.flush_self);
    TEST_ASSERT_EQ_INT(0, decision.install);

    libospf_lsa_destroy(&lsa);
}

static void test_self_originated_max_age_lsa_is_only_acked(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t lsa;

    make_test_router_lsa(&lsa, 0x02020202u, 0x7fffffffu);
    lsa.age = 3600;

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_self_originated(0x02020202u, &lsa, &decision));
    TEST_ASSERT_EQ_INT(1, decision.ack_direct);
    TEST_ASSERT_EQ_INT(0, decision.fight_back);
    TEST_ASSERT_EQ_INT(0, decision.flush_self);
    TEST_ASSERT_EQ_INT(0, decision.install);

    libospf_lsa_destroy(&lsa);
}

static void test_flood_decision_rejects_invalid_arguments(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t lsa;

    make_test_router_lsa(&lsa, 0x01010101u, 0x80000001u);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_received_lsa(NULL, NULL,
                                                      &decision));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_received_lsa(NULL, &lsa, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_self_originated(0x01010101u, NULL,
                                                         &decision));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_self_originated(0x01010101u, &lsa,
                                                         NULL));

    libospf_lsa_destroy(&lsa);
}

static void test_older_lsa_from_neighbor_is_only_acked(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000002u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000001u);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_received_lsa(&existing, &received, &decision));
    TEST_ASSERT_EQ_INT(0, decision.install);
    TEST_ASSERT_EQ_INT(1, decision.ack_direct);
    TEST_ASSERT_EQ_INT(0, decision.flood_same_area);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_IGNORED, decision.event_type);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

static void test_newer_existing_lsa_is_replaced_and_flooded(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000001u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000002u);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_received_lsa(&existing, &received, &decision));
    TEST_ASSERT_EQ_INT(1, decision.install);
    TEST_ASSERT_EQ_INT(1, decision.ack_direct);
    TEST_ASSERT_EQ_INT(1, decision.flood_same_area);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, decision.event_type);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

static void test_same_lsa_flood_decision_matches_public_freshness(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;
    libospf_lsa_freshness_t freshness;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000001u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000001u);
    received.checksum = existing.checksum;

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_lsa_compare_freshness(&received, &existing, &freshness));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SAME, freshness);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_received_lsa(&existing, &received, &decision));
    TEST_ASSERT_EQ_INT(0, decision.install);
    TEST_ASSERT_EQ_INT(1, decision.ack_direct);
    TEST_ASSERT_EQ_INT(0, decision.flood_same_area);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_IGNORED, decision.event_type);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

static void test_min_ls_arrival_suppresses_too_fast_instance(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;
    ospf_lsa_arrival_t arrival;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000001u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000002u);
    memset(&arrival, 0, sizeof(arrival));
    arrival.valid = 1;
    arrival.last_arrival_ms = 10000;
    arrival.now_ms = 10500;
    arrival.min_ls_arrival_ms = 1000;

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_received_lsa_with_arrival(&existing, &received,
                                                    &arrival, &decision));
    TEST_ASSERT_EQ_INT(0, decision.install);
    TEST_ASSERT_EQ_INT(0, decision.flood_same_area);
    TEST_ASSERT_EQ_INT(1, decision.ack_direct);
    TEST_ASSERT_EQ_INT(OSPF_LSA_ACK_DIRECT, decision.ack_action);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_IGNORED, decision.event_type);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

static void test_same_lsa_uses_delayed_ack(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000001u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000001u);
    received.checksum = existing.checksum;

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_received_lsa(&existing, &received, &decision));
    TEST_ASSERT_EQ_INT(0, decision.install);
    TEST_ASSERT_EQ_INT(OSPF_LSA_ACK_DELAYED, decision.ack_action);
    TEST_ASSERT_EQ_INT(0, decision.flood_same_area);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

static void test_retransmitted_newer_lsa_uses_normal_flooding_decision(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000001u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000002u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_flood_decide_retransmitted_lsa(&existing, &received,
                                                           &decision));
    TEST_ASSERT_EQ_INT(0, decision.implicit_ack);
    TEST_ASSERT_EQ_INT(1, decision.install);
    TEST_ASSERT_EQ_INT(1, decision.flood_same_area);
    TEST_ASSERT_EQ_INT(OSPF_LSA_ACK_DIRECT, decision.ack_action);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, decision.event_type);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

static void test_retransmitted_older_lsa_is_direct_acked_not_installed(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000002u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000001u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_flood_decide_retransmitted_lsa(&existing, &received,
                                                           &decision));
    TEST_ASSERT_EQ_INT(0, decision.implicit_ack);
    TEST_ASSERT_EQ_INT(0, decision.install);
    TEST_ASSERT_EQ_INT(0, decision.flood_same_area);
    TEST_ASSERT_EQ_INT(OSPF_LSA_ACK_DIRECT, decision.ack_action);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_IGNORED, decision.event_type);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

static void test_retransmitted_lsa_rejects_invalid_arguments(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t lsa;

    make_test_router_lsa(&lsa, 0x01010101u, 0x80000001u);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_retransmitted_lsa(NULL, &lsa,
                                                           &decision));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_retransmitted_lsa(&lsa, NULL,
                                                           &decision));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_retransmitted_lsa(&lsa, &lsa, NULL));

    libospf_lsa_destroy(&lsa);
}

static void test_min_ls_arrival_ignores_non_monotonic_timestamp(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;
    ospf_lsa_arrival_t arrival;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000001u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000002u);
    memset(&arrival, 0, sizeof(arrival));
    arrival.valid = 1;
    arrival.last_arrival_ms = 10000;
    arrival.now_ms = 9000;
    arrival.min_ls_arrival_ms = 1000;

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_flood_decide_received_lsa_with_arrival(&existing, &received,
                                                    &arrival, &decision));
    TEST_ASSERT_EQ_INT(1, decision.install);
    TEST_ASSERT_EQ_INT(1, decision.flood_same_area);
    TEST_ASSERT_EQ_INT(OSPF_LSA_ACK_DIRECT, decision.ack_action);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, decision.event_type);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

static void test_received_lsa_with_arrival_rejects_invalid_arguments(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t lsa;

    make_test_router_lsa(&lsa, 0x01010101u, 0x80000001u);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_received_lsa_with_arrival(
                           NULL, NULL, NULL, &decision));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_flood_decide_received_lsa_with_arrival(
                           NULL, &lsa, NULL, NULL));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_flood_decide_received_lsa_with_arrival(
                           NULL, &lsa, NULL, &decision));
    TEST_ASSERT_EQ_INT(1, decision.install);
    TEST_ASSERT_EQ_INT(1, decision.flood_same_area);

    libospf_lsa_destroy(&lsa);
}

static void test_flood_back_from_retrans_list_is_implicit_ack(void)
{
    struct ospf_flood_decision decision;
    libospf_lsa_t existing;
    libospf_lsa_t received;

    make_test_router_lsa(&existing, 0x01010101u, 0x80000001u);
    make_test_router_lsa(&received, 0x01010101u, 0x80000001u);
    received.checksum = existing.checksum;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_flood_decide_retransmitted_lsa(&existing, &received,
                                                           &decision));
    TEST_ASSERT_EQ_INT(1, decision.implicit_ack);
    TEST_ASSERT_EQ_INT(OSPF_LSA_ACK_NONE, decision.ack_action);

    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
}

int main(void)
{
    const test_case_t tests[] = {
        {"newer LSA from neighbor is acked and installed",
         test_newer_lsa_from_neighbor_is_acked_and_installed},
        {"self-originated LSA is acked but not installed",
         test_self_originated_lsa_is_acked_but_not_installed},
        {"self-originated max sequence LSA requests flush",
         test_self_originated_max_sequence_lsa_requests_flush},
        {"self-originated MaxAge LSA is only acked",
         test_self_originated_max_age_lsa_is_only_acked},
        {"flood decision rejects invalid arguments",
         test_flood_decision_rejects_invalid_arguments},
        {"older LSA from neighbor is only acked",
         test_older_lsa_from_neighbor_is_only_acked},
        {"newer existing LSA is replaced and flooded",
         test_newer_existing_lsa_is_replaced_and_flooded},
        {"same LSA flood decision matches public freshness",
         test_same_lsa_flood_decision_matches_public_freshness},
        {"MinLSArrival suppresses too-fast instance",
         test_min_ls_arrival_suppresses_too_fast_instance},
        {"same LSA uses delayed ack", test_same_lsa_uses_delayed_ack},
        {"retransmitted newer LSA uses normal flooding decision",
         test_retransmitted_newer_lsa_uses_normal_flooding_decision},
        {"retransmitted older LSA is direct-acked not installed",
         test_retransmitted_older_lsa_is_direct_acked_not_installed},
        {"retransmitted LSA rejects invalid arguments",
         test_retransmitted_lsa_rejects_invalid_arguments},
        {"MinLSArrival ignores non-monotonic timestamp",
         test_min_ls_arrival_ignores_non_monotonic_timestamp},
        {"received LSA with arrival rejects invalid arguments",
         test_received_lsa_with_arrival_rejects_invalid_arguments},
        {"flood back from retrans list is implicit ack",
         test_flood_back_from_retrans_list_is_implicit_ack},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
