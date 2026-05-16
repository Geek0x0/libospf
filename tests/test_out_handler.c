#include "test_main.h"

#include <libospf/out_handler.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct capture_ctx {
    uint8_t buf[32];
    size_t len;
} capture_ctx_t;

static libospf_io_result_t capture_send(void *ctx, const uint8_t *buf,
                                        size_t len)
{
    capture_ctx_t *capture = ctx;

    if (len > sizeof(capture->buf))
        return -1;

    memcpy(capture->buf, buf, len);
    capture->len = len;
    return (libospf_io_result_t)len;
}

static void send_uses_configured_callback(void)
{
    static const uint8_t payload[] = {0x02, 0x01, 0x00, 0x10};
    capture_ctx_t capture = {{0}, 0};
    libospf_io_ops_t ops = {
        capture_send,
        NULL,
        &capture,
    };
    libospf_out_handler_t handler;
    size_t sent = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_ops(&handler, &ops);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_send(
                                      &handler, payload, sizeof(payload),
                                      &sent));
    TEST_ASSERT_EQ_SIZE(sizeof(payload), sent);
    TEST_ASSERT_EQ_SIZE(sizeof(payload), capture.len);
    TEST_ASSERT_MEM_EQ(payload, capture.buf, sizeof(payload));

    libospf_out_handler_destroy(&handler);
}

int main(void)
{
    const test_case_t tests[] = {
        {"send uses configured callback", send_uses_configured_callback},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
