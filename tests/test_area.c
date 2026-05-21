#include <libospf/libospf.h>

#include "internal.h"
#include "test_main.h"

#include <string.h>

static libospf_engine_config_t valid_engine_config(void)
{
    libospf_engine_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01020304u;
    return cfg;
}

static libospf_interface_config_t interface_config_for_area(uint32_t area_id)
{
    libospf_interface_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version = LIBOSPF_VERSION_2;
    cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    cfg.area_id = area_id;
    cfg.hello_interval_ms = 10000u;
    cfg.dead_interval_ms = 40000u;
    return cfg;
}

static void add_area_enables_interface_area_validation(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg;
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NORMAL));

    ifcfg = interface_config_for_area(1u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    ifcfg = interface_config_for_area(2u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void interfaces_remain_backward_compatible_before_area_api_use(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg = interface_config_for_area(0u);
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT(if_id != 0u);

    libospf_engine_destroy(&engine);
}

static void first_area_add_imports_existing_interface_areas(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg = interface_config_for_area(2u);
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_engine_add_area(&engine, 2u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(&engine, 2u,
                                                    LIBOSPF_AREA_STUB));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    ifcfg = interface_config_for_area(3u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void duplicate_area_add_returns_exists(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_STUB));

    libospf_engine_destroy(&engine);
}

static void first_area_add_reuses_existing_explicit_interface_area(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg = interface_config_for_area(5u);
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 5u,
                                               LIBOSPF_AREA_STUB));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_engine_add_area(&engine, 5u,
                                               LIBOSPF_AREA_NORMAL));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    ifcfg = interface_config_for_area(6u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void first_area_add_imports_unique_existing_interface_areas(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg;
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    ifcfg = interface_config_for_area(10u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    ifcfg = interface_config_for_area(11u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 12u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_engine_add_area(&engine, 10u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_engine_add_area(&engine, 11u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_engine_add_area(&engine, 12u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(&engine, 12u,
                                                    LIBOSPF_AREA_STUB));

    libospf_engine_destroy(&engine);
}

static void add_area_after_registry_activation_accepts_new_area(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg;
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_STUB));

    ifcfg = interface_config_for_area(1u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    ifcfg = interface_config_for_area(2u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void set_area_type_requires_existing_area(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_set_area_type(&engine, 7u,
                                                    LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 7u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(&engine, 7u,
                                                    LIBOSPF_AREA_STUB));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(
                           &engine, 7u, LIBOSPF_AREA_TOTALLY_STUB));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(&engine, 7u,
                                                    LIBOSPF_AREA_NSSA));

    libospf_engine_destroy(&engine);
}

static void area_type_validation_rejects_invalid_enum_values(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_area_type_t invalid_type = (libospf_area_type_t)99;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_area(&engine, 0u, invalid_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_set_area_type(&engine, 0u,
                                                    invalid_type));

    libospf_engine_destroy(&engine);
}

static void area_api_rejects_invalid_engine(void)
{
    libospf_engine_t engine = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_area(NULL, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_set_area_type(NULL, 0u,
                                                    LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_set_area_type(&engine, 0u,
                                                    LIBOSPF_AREA_NORMAL));
}

static void init_v2_lsa(libospf_lsa_t *lsa, libospf_lsa_type_t type,
                        libospf_lsa_scope_t scope, uint32_t id)
{
    static uint8_t body[] = {0};

    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = type;
    lsa->raw_type = type;
    lsa->scope = scope;
    lsa->id = id;
    lsa->body = body;
    lsa->body_len = sizeof(body);
}

static void normal_area_allows_area_and_as_external_lsas(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_NORMAL,
    };
    libospf_lsa_t lsa;

    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, 1u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_NETWORK, LIBOSPF_LSA_SCOPE_AREA, 2u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0x0a000000u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_ASBR_SUMMARY, LIBOSPF_LSA_SCOPE_AREA,
                0x02020202u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_AS_EXTERNAL, LIBOSPF_LSA_SCOPE_AS,
                0xcb007100u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));
}

static void nssa_area_allows_type7_and_blocks_type5(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_NSSA,
    };
    libospf_lsa_t lsa;

    init_v2_lsa(&lsa, LIBOSPF_LSA_NSSA, LIBOSPF_LSA_SCOPE_AREA, 0xcb007100u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_AS_EXTERNAL, LIBOSPF_LSA_SCOPE_AS,
                0xcb007100u);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0x0a000000u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));
}

static void stub_area_allows_summaries_and_blocks_external_lsas(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_STUB,
    };
    libospf_lsa_t lsa;

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0x0a000000u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_ASBR_SUMMARY, LIBOSPF_LSA_SCOPE_AREA,
                0x02020202u);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_NSSA, LIBOSPF_LSA_SCOPE_AREA, 0xcb007100u);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));
}

static void stub_area_blocks_as_external_lsa(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_STUB,
    };
    libospf_lsa_t lsa;

    init_v2_lsa(&lsa, LIBOSPF_LSA_AS_EXTERNAL, LIBOSPF_LSA_SCOPE_AS,
                0xcb007100u);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));
}

static void totally_stub_area_suppresses_non_default_summaries(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_TOTALLY_STUB,
    };
    libospf_lsa_t lsa;
    uint8_t nondefault_summary_body[4] = {255, 255, 255, 0};
    uint8_t default_summary_body[4] = {0, 0, 0, 0};

    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, 1u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_NETWORK, LIBOSPF_LSA_SCOPE_AREA, 2u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0x0a000000u);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_ASBR_SUMMARY, LIBOSPF_LSA_SCOPE_AREA,
                0x02020202u);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_AS_EXTERNAL, LIBOSPF_LSA_SCOPE_AS,
                0xcb007100u);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_NSSA, LIBOSPF_LSA_SCOPE_AREA, 0xcb007100u);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = nondefault_summary_body;
    lsa.body_len = sizeof(nondefault_summary_body);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = default_summary_body;
    lsa.body_len = sizeof(default_summary_body);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));
}

static void init_v3_lsa(libospf_lsa_t *lsa, libospf_lsa_type_t type,
                        uint32_t raw_type, libospf_lsa_scope_t scope,
                        uint32_t id)
{
    static uint8_t body[] = {0};

    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = type;
    lsa->raw_type = raw_type;
    lsa->scope = scope;
    lsa->id = id;
    lsa->body = body;
    lsa->body_len = sizeof(body);
}

static void init_v3_default_inter_area_prefix_lsa(libospf_lsa_t *lsa,
                                                  uint8_t *body, size_t body_len,
                                                  uint32_t id)
{
    TEST_ASSERT(body_len >= 8u);
    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_V3_INTER_AREA_PREFIX;
    lsa->raw_type = 0x2003u;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = id;
    lsa->body = body;
    lsa->body_len = 8u;
    body[3] = 5u;
}

static void area_lsa_admission_handles_null_lsa(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_TOTALLY_STUB,
    };

    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, NULL));
}

static void ospfv3_area_policy_blocks_external_and_nssa_lsas(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_NORMAL,
    };
    libospf_lsa_t lsa;

    init_v3_lsa(&lsa, LIBOSPF_LSA_V3_AS_EXTERNAL, 0x4005u,
                LIBOSPF_LSA_SCOPE_AS, 0xcb007100u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    area.type = LIBOSPF_AREA_STUB;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    area.type = LIBOSPF_AREA_TOTALLY_STUB;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    area.type = LIBOSPF_AREA_NSSA;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v3_lsa(&lsa, LIBOSPF_LSA_V3_NSSA, 0x2007u,
                LIBOSPF_LSA_SCOPE_AREA, 0xcb007100u);
    area.type = LIBOSPF_AREA_NORMAL;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    area.type = LIBOSPF_AREA_STUB;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    area.type = LIBOSPF_AREA_TOTALLY_STUB;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    area.type = LIBOSPF_AREA_NSSA;
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));
}

static void totally_stub_area_allows_ospfv3_default_inter_area_prefix(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_TOTALLY_STUB,
    };
    libospf_lsa_t lsa;
    uint8_t default_body[8u];
    uint8_t nondefault_body[12u];
    uint8_t short_body[7u] = {0};

    init_v3_default_inter_area_prefix_lsa(&lsa, default_body,
                                          sizeof(default_body), 99u);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));

    init_v3_default_inter_area_prefix_lsa(&lsa, nondefault_body,
                                          sizeof(nondefault_body), 100u);
    lsa.body_len = 12u;
    lsa.body[4] = 64u;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v3_default_inter_area_prefix_lsa(&lsa, default_body,
                                          sizeof(default_body), 101u);
    lsa.body = NULL;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_V3_INTER_AREA_PREFIX;
    lsa.raw_type = 0x2003u;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.id = 102u;
    lsa.body = short_body;
    lsa.body_len = sizeof(short_body);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));
}

static void totally_stub_area_requires_default_summary_mask(void)
{
    ospf_area_t area = {
        .id = 1u,
        .type = LIBOSPF_AREA_TOTALLY_STUB,
    };
    libospf_lsa_t lsa;
    uint8_t short_body[3] = {0, 0, 0};
    uint8_t null_first_octet_body[4] = {1, 0, 0, 0};
    uint8_t null_second_octet_body[4] = {0, 1, 0, 0};
    uint8_t null_third_octet_body[4] = {0, 0, 1, 0};
    uint8_t null_fourth_octet_body[4] = {0, 0, 0, 1};
    uint8_t default_body[4] = {0, 0, 0, 0};

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = NULL;
    lsa.body_len = 4u;
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = short_body;
    lsa.body_len = sizeof(short_body);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = null_first_octet_body;
    lsa.body_len = sizeof(null_first_octet_body);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = null_second_octet_body;
    lsa.body_len = sizeof(null_second_octet_body);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = null_third_octet_body;
    lsa.body_len = sizeof(null_third_octet_body);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = null_fourth_octet_body;
    lsa.body_len = sizeof(null_fourth_octet_body);
    TEST_ASSERT_EQ_INT(0, ospf_area_lsa_allowed(&area, &lsa));

    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, 0u);
    lsa.body = default_body;
    lsa.body_len = sizeof(default_body);
    TEST_ASSERT_EQ_INT(1, ospf_area_lsa_allowed(&area, &lsa));
}

static void nssa_translator_role_validates_area_and_role(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg;
    libospf_if_id_t if_id = 0;
    libospf_nssa_translator_role_t invalid_role =
        (libospf_nssa_translator_role_t)99;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_set_nssa_translator_role(
                           NULL, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 1u, invalid_role));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(&engine, 1u,
                                                    LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));

    ifcfg = interface_config_for_area(1u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_DISABLED));

    libospf_engine_destroy(&engine);
}

static void nssa_translator_role_rejects_non_nssa_area_and_clears_on_disable(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg;
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 7u,
                                               LIBOSPF_AREA_NSSA));

    ifcfg = interface_config_for_area(7u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 7u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(&engine, 7u,
                                                    LIBOSPF_AREA_STUB));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 7u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(&engine, 7u,
                                                    LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_nssa_translator_role(
                           &engine, 7u, LIBOSPF_NSSA_TRANSLATOR_DISABLED));

    libospf_engine_destroy(&engine);
}

static void originate_area_default_validates_area_type_and_metric(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = valid_engine_config();
    libospf_interface_config_t ifcfg;
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_originate_area_default(NULL, 1u, 1u));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_originate_area_default(&engine, 1u, 1u));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_originate_area_default(&engine, 1u,
                                                             0x01000000u));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_originate_area_default(&engine, 1u, 1u));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_originate_area_default(&engine, 1u, 1u));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_set_area_type(&engine, 1u,
                                                    LIBOSPF_AREA_STUB));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_originate_area_default(&engine, 1u, 1u));

    ifcfg = interface_config_for_area(1u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_area_default(&engine, 1u, 1u));

    libospf_engine_destroy(&engine);
}

static void area_static_branch_helper(void)
{
    TEST_ASSERT(ospf_area_test_static_branch_coverage() > 0u);
}

int main(void)
{
    const test_case_t tests[] = {
        {"add area enables interface area validation",
         add_area_enables_interface_area_validation},
        {"interfaces remain backward compatible before area API use",
         interfaces_remain_backward_compatible_before_area_api_use},
        {"first area add imports existing interface areas",
         first_area_add_imports_existing_interface_areas},
        {"duplicate area add returns exists", duplicate_area_add_returns_exists},
        {"first area add reuses existing explicit interface area",
         first_area_add_reuses_existing_explicit_interface_area},
        {"first area add imports unique existing interface areas",
         first_area_add_imports_unique_existing_interface_areas},
        {"add area after registry activation accepts new area",
         add_area_after_registry_activation_accepts_new_area},
        {"set area type requires existing area",
         set_area_type_requires_existing_area},
        {"area type validation rejects invalid enum values",
         area_type_validation_rejects_invalid_enum_values},
        {"area API rejects invalid engine", area_api_rejects_invalid_engine},
        {"normal area allows area and AS external LSAs",
         normal_area_allows_area_and_as_external_lsas},
        {"NSSA area allows Type-7 and blocks Type-5",
         nssa_area_allows_type7_and_blocks_type5},
        {"stub area allows summaries and blocks external LSAs",
         stub_area_allows_summaries_and_blocks_external_lsas},
        {"stub area blocks AS external LSA",
         stub_area_blocks_as_external_lsa},
        {"totally stub area suppresses non-default summaries",
         totally_stub_area_suppresses_non_default_summaries},
        {"area LSA admission handles null LSA",
         area_lsa_admission_handles_null_lsa},
        {"OSPFv3 area policy blocks external and NSSA LSAs",
         ospfv3_area_policy_blocks_external_and_nssa_lsas},
        {"totally stub area allows OSPFv3 default inter-area prefix",
         totally_stub_area_allows_ospfv3_default_inter_area_prefix},
        {"totally stub area requires default summary mask",
         totally_stub_area_requires_default_summary_mask},
        {"NSSA translator role validates area and role",
         nssa_translator_role_validates_area_and_role},
        {"NSSA translator role rejects non-NSSA area and clears on disable",
         nssa_translator_role_rejects_non_nssa_area_and_clears_on_disable},
        {"originate area default validates area type and metric",
         originate_area_default_validates_area_type_and_metric},
        {"area static branch helper", area_static_branch_helper},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
