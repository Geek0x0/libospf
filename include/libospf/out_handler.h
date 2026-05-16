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
/*
 * Configures a file descriptor transport. The caller owns the descriptor and
 * must keep it open while the handler uses it. Destroying the handler does not
 * close the descriptor. Selecting fd transport clears any callback transport.
 * Sends suppress SIGPIPE where the platform provides MSG_NOSIGNAL; otherwise
 * callers should ignore or handle SIGPIPE according to their process policy.
 */
LIBOSPF_API void
libospf_out_handler_set_fd(libospf_out_handler_t *handler, int fd);
/*
 * Configures callback transport. The caller owns ops->ctx and any resources it
 * references, and must keep them valid while the handler uses them. Selecting
 * callback transport clears any file descriptor transport. Passing NULL clears
 * callback transport and leaves the handler invalid unless a transport is
 * configured later.
 */
LIBOSPF_API void
libospf_out_handler_set_ops(libospf_out_handler_t *handler,
                            const libospf_io_ops_t *ops);
/*
 * sent and received may be NULL. Each call performs a single send or receive
 * operation and may report a short or zero count; callers that require exactly
 * len bytes must loop. Callback return values must be between 0 and len
 * inclusive; negative or oversized results are reported as LIBOSPF_ERR.
 */
LIBOSPF_API libospf_err_t
libospf_out_handler_send(libospf_out_handler_t *handler, const uint8_t *buf,
                         size_t len, size_t *sent);
LIBOSPF_API libospf_err_t
libospf_out_handler_recv(libospf_out_handler_t *handler, uint8_t *buf,
                         size_t len, size_t *received);

#endif
