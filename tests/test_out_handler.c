#include "test_main.h"

#include <libospf/io_adapter.h>
#include <libospf/out_handler.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct capture_ctx {
    uint8_t buf[32];
    size_t len;
    libospf_io_result_t result;
} capture_ctx_t;

static libospf_io_result_t capture_send(void *ctx, const uint8_t *buf,
                                        size_t len)
{
    capture_ctx_t *capture = ctx;

    if (len > sizeof(capture->buf))
        return -1;

    memcpy(capture->buf, buf, len);
    capture->len = len;
    if (capture->result != 0)
        return capture->result;
    return (libospf_io_result_t)len;
}

static libospf_io_result_t capture_recv(void *ctx, uint8_t *buf, size_t len)
{
    capture_ctx_t *capture = ctx;
    size_t copy_len = capture->len;

    if (capture->result != 0)
        return capture->result;
    if (copy_len > len)
        copy_len = len;

    memcpy(buf, capture->buf, copy_len);
    return (libospf_io_result_t)copy_len;
}

static libospf_io_result_t fixed_send_result(void *ctx, const uint8_t *buf,
                                             size_t len)
{
    (void)buf;
    (void)len;
    return *(libospf_io_result_t *)ctx;
}

static libospf_io_result_t fixed_recv_result(void *ctx, uint8_t *buf,
                                             size_t len)
{
    (void)buf;
    (void)len;
    return *(libospf_io_result_t *)ctx;
}

static void lifecycle_and_noop_boundaries_are_safe(void)
{
    libospf_out_handler_t handler;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_out_handler_init(NULL));
    libospf_out_handler_destroy(NULL);
    libospf_out_handler_set_fd(NULL, 1);
    libospf_out_handler_set_ops(NULL, NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_destroy(&handler);
    libospf_out_handler_destroy(&handler);
}

static void zero_length_io_succeeds_without_transport(void)
{
    libospf_out_handler_t handler;
    size_t count = 99;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_out_handler_send(&handler, NULL, 0, &count));
    TEST_ASSERT_EQ_SIZE(0, count);
    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_out_handler_recv(&handler, NULL, 0, &count));
    TEST_ASSERT_EQ_SIZE(0, count);

    libospf_out_handler_destroy(&handler);
}

static void nonzero_io_requires_buffer_and_transport(void)
{
    static const uint8_t payload[] = {0x02, 0x01};
    libospf_out_handler_t handler;
    uint8_t buf[sizeof(payload)] = {0};
    size_t count = 99;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_out_handler_send(&handler, NULL,
                                                sizeof(payload), &count));
    TEST_ASSERT_EQ_SIZE(0, count);
    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_out_handler_recv(&handler, NULL, sizeof(buf),
                                                &count));
    TEST_ASSERT_EQ_SIZE(0, count);
    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), &count));
    TEST_ASSERT_EQ_SIZE(0, count);
    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_out_handler_recv(&handler, buf, sizeof(buf),
                                                &count));
    TEST_ASSERT_EQ_SIZE(0, count);

    libospf_out_handler_destroy(&handler);
}

static void send_uses_configured_callback(void)
{
    static const uint8_t payload[] = {0x02, 0x01, 0x00, 0x10};
    capture_ctx_t capture = {{0}, 0, 0};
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

static void recv_uses_configured_callback(void)
{
    static const uint8_t payload[] = {0x02, 0x01, 0x00, 0x10};
    capture_ctx_t capture = {{0}, sizeof(payload), 0};
    libospf_io_ops_t ops = {
        NULL,
        capture_recv,
        &capture,
    };
    libospf_out_handler_t handler;
    uint8_t buf[sizeof(payload)] = {0};
    size_t received = 0;

    memcpy(capture.buf, payload, sizeof(payload));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_ops(&handler, &ops);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_recv(
                                      &handler, buf, sizeof(buf), &received));
    TEST_ASSERT_EQ_SIZE(sizeof(payload), received);
    TEST_ASSERT_MEM_EQ(payload, buf, sizeof(payload));

    libospf_out_handler_destroy(&handler);
}

static void configured_callbacks_must_match_io_direction(void)
{
    static const uint8_t payload[] = {0x02, 0x01};
    capture_ctx_t capture = {{0}, sizeof(payload), 0};
    libospf_io_ops_t send_only_ops = {
        capture_send,
        NULL,
        &capture,
    };
    libospf_io_ops_t recv_only_ops = {
        NULL,
        capture_recv,
        &capture,
    };
    libospf_out_handler_t handler;
    uint8_t buf[sizeof(payload)] = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));

    libospf_out_handler_set_ops(&handler, &recv_only_ops);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), NULL));
    libospf_out_handler_set_ops(&handler, &send_only_ops);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_out_handler_recv(&handler, buf, sizeof(buf),
                                                NULL));

    libospf_out_handler_destroy(&handler);
}

static void callback_result_larger_than_len_is_error(void)
{
    static const uint8_t payload[] = {0x02, 0x01};
    capture_ctx_t capture = {{0}, 0, (libospf_io_result_t)(sizeof(payload) + 1)};
    libospf_io_ops_t ops = {
        capture_send,
        capture_recv,
        &capture,
    };
    libospf_out_handler_t handler;
    uint8_t buf[sizeof(payload)] = {0};
    size_t count = 99;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_ops(&handler, &ops);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), &count));
    TEST_ASSERT_EQ_SIZE(0, count);
    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR,
                       libospf_out_handler_recv(&handler, buf, sizeof(buf),
                                                &count));
    TEST_ASSERT_EQ_SIZE(0, count);

    libospf_out_handler_destroy(&handler);
}

static void negative_callback_result_is_error(void)
{
    static const uint8_t payload[] = {0x02, 0x01};
    capture_ctx_t capture = {{0}, 0, -1};
    libospf_io_ops_t ops = {
        capture_send,
        capture_recv,
        &capture,
    };
    libospf_out_handler_t handler;
    uint8_t buf[sizeof(payload)] = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_ops(&handler, &ops);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR,
                       libospf_out_handler_recv(&handler, buf, sizeof(buf),
                                                NULL));

    libospf_out_handler_destroy(&handler);
}

static void null_counts_are_allowed_for_success(void)
{
    static const uint8_t payload[] = {0x02, 0x01};
    capture_ctx_t capture = {{0}, sizeof(payload), 0};
    libospf_io_ops_t ops = {
        capture_send,
        capture_recv,
        &capture,
    };
    libospf_out_handler_t handler;
    uint8_t buf[sizeof(payload)] = {0};

    memcpy(capture.buf, payload, sizeof(payload));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_ops(&handler, &ops);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_out_handler_recv(&handler, buf, sizeof(buf),
                                                NULL));

    libospf_out_handler_destroy(&handler);
}

static void zero_callback_result_is_success(void)
{
    static const uint8_t payload[] = {0x02, 0x01};
    libospf_io_result_t result = 0;
    libospf_io_ops_t ops = {
        fixed_send_result,
        fixed_recv_result,
        &result,
    };
    libospf_out_handler_t handler;
    uint8_t buf[sizeof(payload)] = {0};
    size_t count = 99;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_ops(&handler, &ops);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), &count));
    TEST_ASSERT_EQ_SIZE(0, count);
    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_out_handler_recv(&handler, buf, sizeof(buf),
                                                &count));
    TEST_ASSERT_EQ_SIZE(0, count);

    libospf_out_handler_destroy(&handler);
}

static void partial_callback_result_is_success(void)
{
    static const uint8_t payload[] = {0x02, 0x01, 0x00, 0x10};
    libospf_io_result_t result = 2;
    libospf_io_ops_t ops = {
        fixed_send_result,
        fixed_recv_result,
        &result,
    };
    libospf_out_handler_t handler;
    uint8_t buf[sizeof(payload)] = {0};
    size_t count = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_ops(&handler, &ops);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), &count));
    TEST_ASSERT_EQ_SIZE((size_t)result, count);
    count = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_out_handler_recv(&handler, buf, sizeof(buf),
                                                &count));
    TEST_ASSERT_EQ_SIZE((size_t)result, count);

    libospf_out_handler_destroy(&handler);
}

static void set_ops_null_resets_to_invalid_unconfigured_handler(void)
{
    static const uint8_t payload[] = {0x02, 0x01};
    capture_ctx_t capture = {{0}, 0, 0};
    libospf_io_ops_t ops = {
        capture_send,
        NULL,
        &capture,
    };
    libospf_out_handler_t handler;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_ops(&handler, &ops);
    libospf_out_handler_set_ops(&handler, NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), NULL));

    libospf_out_handler_destroy(&handler);
}

static void set_ops_null_after_fd_mode_leaves_handler_unconfigured(void)
{
    static const uint8_t payload[] = {0x02, 0x01};
    capture_ctx_t capture = {{0}, 0, 0};
    libospf_io_ops_t ops = {
        capture_send,
        NULL,
        &capture,
    };
    libospf_out_handler_t handler;
    int sockets[2];
    size_t sent = 99;

    TEST_ASSERT_EQ_INT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_fd(&handler, sockets[0]);
    libospf_out_handler_set_ops(&handler, &ops);
    libospf_out_handler_set_ops(&handler, NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_out_handler_send(&handler, payload,
                                                sizeof(payload), &sent));
    TEST_ASSERT_EQ_SIZE(0, sent);

    libospf_out_handler_destroy(&handler);
    close(sockets[0]);
    close(sockets[1]);
}

static void posix_io_adapter_reports_unsupported_raw_socket(void)
{
    libospf_io_adapter_t adapter;
    libospf_io_adapter_config_t cfg;

    memset(&adapter, 0xff, sizeof(adapter));
    memset(&cfg, 0, sizeof(cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_io_adapter_posix_raw_socket_init(NULL, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_UNSUPPORTED,
                       libospf_io_adapter_posix_raw_socket_init(&adapter,
                                                               &cfg));
    TEST_ASSERT(adapter.impl == NULL);
}

static void posix_io_adapter_recv_and_send_are_unsupported(void)
{
    libospf_io_adapter_t adapter;
    libospf_if_id_t if_id = 7;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    uint8_t buf[8];
    size_t received = 99;

    memset(&adapter, 0, sizeof(adapter));
    memset(&meta, 0, sizeof(meta));
    memset(&out, 0, sizeof(out));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_UNSUPPORTED,
                       libospf_io_adapter_recv_datagram(&adapter, &if_id,
                                                        &meta, buf,
                                                        sizeof(buf),
                                                        &received));
    TEST_ASSERT_EQ_SIZE(0, received);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_UNSUPPORTED,
                       libospf_io_adapter_recv_datagram(&adapter, &if_id,
                                                        &meta, buf,
                                                        sizeof(buf), NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_UNSUPPORTED,
                       libospf_io_adapter_send_outgoing(&adapter, &out));
}

static void fd_path_sends_over_socketpair(void)
{
    static const uint8_t payload[] = {0x02, 0x01, 0x00, 0x10};
    libospf_out_handler_t handler;
    int sockets[2];
    uint8_t buf[sizeof(payload)] = {0};
    size_t sent = 0;
    ssize_t received;

    TEST_ASSERT_EQ_INT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_fd(&handler, sockets[0]);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_send(
                                      &handler, payload, sizeof(payload),
                                      &sent));
    received = recv(sockets[1], buf, sizeof(buf), 0);

    TEST_ASSERT_EQ_SIZE(sizeof(payload), sent);
    TEST_ASSERT_EQ_SIZE(sizeof(payload), (size_t)received);
    TEST_ASSERT_MEM_EQ(payload, buf, sizeof(payload));

    libospf_out_handler_destroy(&handler);
    close(sockets[0]);
    close(sockets[1]);
}

static void fd_path_receives_over_socketpair(void)
{
    static const uint8_t payload[] = {0x02, 0x01, 0x00, 0x10};
    libospf_out_handler_t handler;
    int sockets[2];
    uint8_t buf[sizeof(payload)] = {0};
    size_t received = 0;
    ssize_t sent;

    TEST_ASSERT_EQ_INT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_init(&handler));
    libospf_out_handler_set_fd(&handler, sockets[0]);

    sent = send(sockets[1], payload, sizeof(payload), 0);
    TEST_ASSERT_EQ_SIZE(sizeof(payload), (size_t)sent);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_out_handler_recv(
                                      &handler, buf, sizeof(buf), &received));

    TEST_ASSERT_EQ_SIZE(sizeof(payload), received);
    TEST_ASSERT_MEM_EQ(payload, buf, sizeof(payload));

    libospf_out_handler_destroy(&handler);
    close(sockets[0]);
    close(sockets[1]);
}

int main(void)
{
    const test_case_t tests[] = {
        {"lifecycle and noop boundaries are safe",
         lifecycle_and_noop_boundaries_are_safe},
        {"zero length IO succeeds without transport",
         zero_length_io_succeeds_without_transport},
        {"nonzero IO requires buffer and transport",
         nonzero_io_requires_buffer_and_transport},
        {"send uses configured callback", send_uses_configured_callback},
        {"recv uses configured callback", recv_uses_configured_callback},
        {"configured callbacks must match IO direction",
         configured_callbacks_must_match_io_direction},
        {"callback result larger than len is error",
         callback_result_larger_than_len_is_error},
        {"negative callback result is error", negative_callback_result_is_error},
        {"null counts are allowed for success", null_counts_are_allowed_for_success},
        {"zero callback result is success", zero_callback_result_is_success},
        {"partial callback result is success", partial_callback_result_is_success},
        {"set ops null resets to invalid unconfigured handler",
         set_ops_null_resets_to_invalid_unconfigured_handler},
        {"set ops null after fd mode leaves handler unconfigured",
         set_ops_null_after_fd_mode_leaves_handler_unconfigured},
        {"posix io adapter reports unsupported raw socket",
         posix_io_adapter_reports_unsupported_raw_socket},
        {"posix io adapter recv and send are unsupported",
         posix_io_adapter_recv_and_send_are_unsupported},
        {"fd path sends over socketpair", fd_path_sends_over_socketpair},
        {"fd path receives over socketpair", fd_path_receives_over_socketpair},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
