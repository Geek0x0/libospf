#include "test_main.h"

#include <libospf/libospf.h>
#include <libospf/types.h>

enum local_version_aliases {
    VERSION_2 = 20,
    VERSION_3 = 30
};

static void strerror_returns_messages(void)
{
    TEST_ASSERT(libospf_strerror(LIBOSPF_OK) != NULL);
    TEST_ASSERT(libospf_strerror(LIBOSPF_ERR_PARSE) != NULL);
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

int main(void)
{
    const test_case_t tests[] = {
        {"headers expose strerror", strerror_returns_messages},
        {"packet header exposes LS request body", packet_header_exposes_ls_request_body},
        {"public headers do not reserve generic version names",
         public_headers_do_not_reserve_generic_version_names},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
