#include "test_main.h"

#include <libospf/libospf.h>
#include <libospf/types.h>

enum local_version_aliases {
    VERSION_2 = 20,
    VERSION_3 = 30
};

static void strerror_returns_messages(void)
{
    TEST_ASSERT_MEM_EQ("ok", libospf_strerror(LIBOSPF_OK), sizeof("ok"));
    TEST_ASSERT_MEM_EQ("error", libospf_strerror(LIBOSPF_ERR), sizeof("error"));
    TEST_ASSERT_MEM_EQ("parse error", libospf_strerror(LIBOSPF_ERR_PARSE),
                       sizeof("parse error"));
    TEST_ASSERT_MEM_EQ("write error", libospf_strerror(LIBOSPF_ERR_WRITE),
                       sizeof("write error"));
    TEST_ASSERT_MEM_EQ("bad type", libospf_strerror(LIBOSPF_ERR_BAD_TYPE),
                       sizeof("bad type"));
    TEST_ASSERT_MEM_EQ("bad length", libospf_strerror(LIBOSPF_ERR_BAD_LEN),
                       sizeof("bad length"));
    TEST_ASSERT_MEM_EQ("buffer error", libospf_strerror(LIBOSPF_ERR_BUFFER),
                       sizeof("buffer error"));
    TEST_ASSERT_MEM_EQ("invalid argument", libospf_strerror(LIBOSPF_ERR_INVALID),
                       sizeof("invalid argument"));
    TEST_ASSERT_MEM_EQ("checksum error", libospf_strerror(LIBOSPF_ERR_CHECKSUM),
                       sizeof("checksum error"));
    TEST_ASSERT_MEM_EQ("authentication error", libospf_strerror(LIBOSPF_ERR_AUTH),
                       sizeof("authentication error"));
    TEST_ASSERT_MEM_EQ("unsupported", libospf_strerror(LIBOSPF_ERR_UNSUPPORTED),
                       sizeof("unsupported"));
    TEST_ASSERT_MEM_EQ("already exists", libospf_strerror(LIBOSPF_ERR_EXISTS),
                       sizeof("already exists"));
    TEST_ASSERT_MEM_EQ("not found", libospf_strerror(LIBOSPF_ERR_NOT_FOUND),
                       sizeof("not found"));
    TEST_ASSERT_MEM_EQ("out of memory", libospf_strerror(LIBOSPF_ERR_NOMEM),
                       sizeof("out of memory"));
    TEST_ASSERT_MEM_EQ("unknown error", libospf_strerror((libospf_err_t)1234),
                       sizeof("unknown error"));
}

static void packet_public_api_rejects_invalid_arguments_and_versions(void)
{
    libospf_packet_t packet;
    uint8_t buffer[LIBOSPF_OSPFV2_HEADER_LEN] = {0};
    size_t count;

    libospf_packet_init(&packet);
    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse(NULL, LIBOSPF_VERSION_2, buffer,
                                            sizeof(buffer), &count));
    TEST_ASSERT_EQ_SIZE(99, count);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2, NULL,
                                            sizeof(buffer), &count));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2, buffer,
                                            sizeof(buffer), NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_packet_parse(&packet, (libospf_version_t)99,
                                            buffer, sizeof(buffer), &count));

    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write(NULL, buffer, sizeof(buffer), &count));
    TEST_ASSERT_EQ_SIZE(99, count);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write(&packet, NULL, sizeof(buffer),
                                            &count));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write(&packet, buffer, sizeof(buffer),
                                            NULL));
    packet.version = (libospf_version_t)99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_packet_write(&packet, buffer, sizeof(buffer),
                                            &count));
}

static void packet_header_exposes_ls_request_body(void)
{
    libospf_ls_request_entry_t entries[1] = {{0}};
    libospf_ls_request_body_t body = {
        .entry_count = 1,
        .entries = entries,
    };
    libospf_packet_t packet;

    libospf_packet_init(&packet);
    packet.body.ls_req = body;

    TEST_ASSERT(packet.body.ls_req.entry_count == 1);
    TEST_ASSERT(packet.body.ls_req.entries == entries);
}

static void public_headers_do_not_reserve_generic_version_names(void)
{
    TEST_ASSERT_EQ_INT(20, VERSION_2);
    TEST_ASSERT_EQ_INT(30, VERSION_3);
    TEST_ASSERT_EQ_INT(2, LIBOSPF_VERSION_2);
    TEST_ASSERT_EQ_INT(3, LIBOSPF_VERSION_3);
}

static void engine_interface_config_exposes_cost(void)
{
    libospf_interface_config_t cfg = {0};

    cfg.cost = 25;
    TEST_ASSERT_EQ_INT(25, cfg.cost);
}

int main(void)
{
    const test_case_t tests[] = {
        {"headers expose strerror", strerror_returns_messages},
        {"packet public API rejects invalid arguments and versions",
         packet_public_api_rejects_invalid_arguments_and_versions},
        {"packet header exposes LS request body", packet_header_exposes_ls_request_body},
        {"public headers do not reserve generic version names",
         public_headers_do_not_reserve_generic_version_names},
        {"engine interface config exposes cost",
         engine_interface_config_exposes_cost},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
