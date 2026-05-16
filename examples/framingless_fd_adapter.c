#include <libospf/libospf.h>

#include <stdio.h>
#include <string.h>

typedef struct capture_ctx {
    uint8_t buf[64];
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

int main(void)
{
    static const uint8_t payload[] = {
        0x02, 0x01, 0x00, 0x18, 0x01, 0x01, 0x01, 0x01,
    };
    capture_ctx_t capture = {{0}, 0};
    libospf_io_ops_t ops = {
        capture_send,
        NULL,
        &capture,
    };
    libospf_out_handler_t handler;
    size_t sent = 0;
    libospf_err_t rc;

    rc = libospf_out_handler_init(&handler);
    if (rc != LIBOSPF_OK) {
        printf("out handler init failed: %s\n", libospf_strerror(rc));
        return 1;
    }

    libospf_out_handler_set_ops(&handler, &ops);
    rc = libospf_out_handler_send(&handler, payload, sizeof(payload), &sent);
    if (rc != LIBOSPF_OK) {
        printf("send failed: %s\n", libospf_strerror(rc));
        libospf_out_handler_destroy(&handler);
        return 1;
    }

    printf("captured send bytes=%zu first=%02x\n", sent, capture.buf[0]);
    libospf_out_handler_destroy(&handler);
    return 0;
}
