#include <libospf/libospf.h>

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
        {"set area type requires existing area",
         set_area_type_requires_existing_area},
        {"area type validation rejects invalid enum values",
         area_type_validation_rejects_invalid_enum_values},
        {"area API rejects invalid engine", area_api_rejects_invalid_engine},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
