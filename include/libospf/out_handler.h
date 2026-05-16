#ifndef LIBOSPF_OUT_HANDLER_H
#define LIBOSPF_OUT_HANDLER_H

#include <libospf/types.h>

#include <stddef.h>
#include <stdint.h>

typedef ptrdiff_t libospf_io_result_t;
typedef libospf_io_result_t (*libospf_io_send_fn)(void *ctx,
                                                  const uint8_t *buf,
                                                  size_t len);
typedef libospf_io_result_t (*libospf_io_recv_fn)(void *ctx, uint8_t *buf,
                                                  size_t len);

typedef struct libospf_io_ops {
    libospf_io_send_fn send_fn;
    libospf_io_recv_fn recv_fn;
    void *ctx;
} libospf_io_ops_t;

struct libospf_out_handler {
    void *impl;
};

LIBOSPF_API libospf_err_t
libospf_out_handler_init(libospf_out_handler_t *handler);
LIBOSPF_API void libospf_out_handler_destroy(libospf_out_handler_t *handler);
LIBOSPF_API void
libospf_out_handler_set_fd(libospf_out_handler_t *handler, int fd);
LIBOSPF_API void
libospf_out_handler_set_ops(libospf_out_handler_t *handler,
                            const libospf_io_ops_t *ops);
LIBOSPF_API libospf_err_t
libospf_out_handler_send(libospf_out_handler_t *handler, const uint8_t *buf,
                         size_t len, size_t *sent);
LIBOSPF_API libospf_err_t
libospf_out_handler_recv(libospf_out_handler_t *handler, uint8_t *buf,
                         size_t len, size_t *received);

#endif
