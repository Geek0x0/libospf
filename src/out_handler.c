#define _GNU_SOURCE

#include <libospf/out_handler.h>

#include "internal.h"

#include <stdbool.h>
#include <sys/socket.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

typedef struct out_handler_impl {
    int fd;
    bool has_ops;
    libospf_io_ops_t ops;
    ospf_lock_t lock;
} out_handler_impl_t;

static out_handler_impl_t *out_handler_impl_get(
    const libospf_out_handler_t *handler)
{
    if (handler == NULL)
        return NULL;
    return handler->impl;
}

libospf_err_t libospf_out_handler_init(libospf_out_handler_t *handler)
{
    out_handler_impl_t *impl;

    if (handler == NULL)
        return LIBOSPF_ERR_INVALID;

    handler->impl = NULL;
    impl = libospf_calloc(1, sizeof(*impl));
    if (impl == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->fd = -1;
    if (ospf_lock_init(&impl->lock) != 0) {
        libospf_free(impl);
        return LIBOSPF_ERR;
    }
    handler->impl = impl;

    return LIBOSPF_OK;
}

void libospf_out_handler_destroy(libospf_out_handler_t *handler)
{
    out_handler_impl_t *impl = out_handler_impl_get(handler);

    if (impl == NULL)
        return;

    handler->impl = NULL;
    ospf_lock_destroy(&impl->lock);
    libospf_free(impl);
}

void libospf_out_handler_set_fd(libospf_out_handler_t *handler, int fd)
{
    out_handler_impl_t *impl = out_handler_impl_get(handler);

    if (impl == NULL)
        return;

    ospf_lock_lock(&impl->lock);
    impl->fd = fd;
    impl->has_ops = false;
    impl->ops.send_fn = NULL;
    impl->ops.recv_fn = NULL;
    impl->ops.ctx = NULL;
    ospf_lock_unlock(&impl->lock);
}

void libospf_out_handler_set_ops(libospf_out_handler_t *handler,
                                 const libospf_io_ops_t *ops)
{
    out_handler_impl_t *impl = out_handler_impl_get(handler);

    if (impl == NULL)
        return;

    ospf_lock_lock(&impl->lock);
    impl->fd = -1;
    if (ops == NULL) {
        impl->has_ops = false;
        impl->ops.send_fn = NULL;
        impl->ops.recv_fn = NULL;
        impl->ops.ctx = NULL;
    } else {
        impl->ops = *ops;
        impl->has_ops = true;
    }
    ospf_lock_unlock(&impl->lock);
}

static libospf_err_t out_handler_finish_result(libospf_io_result_t result,
                                               size_t len, size_t *count)
{
    if (result < 0 || (size_t)result > len)
        return LIBOSPF_ERR;

    if (count != NULL)
        *count = (size_t)result;
    return LIBOSPF_OK;
}

libospf_err_t libospf_out_handler_send(libospf_out_handler_t *handler,
                                       const uint8_t *buf, size_t len,
                                       size_t *sent)
{
    out_handler_impl_t *impl;
    libospf_io_ops_t ops;
    libospf_io_result_t result;
    bool has_ops;
    int fd;

    if (sent != NULL)
        *sent = 0;
    if (len == 0)
        return LIBOSPF_OK;
    if (buf == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = out_handler_impl_get(handler);
    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    ospf_lock_lock(&impl->lock);
    has_ops = impl->has_ops;
    ops = impl->ops;
    fd = impl->fd;
    ospf_lock_unlock(&impl->lock);

    if (has_ops) {
        if (ops.send_fn == NULL)
            return LIBOSPF_ERR_INVALID;
        result = ops.send_fn(ops.ctx, buf, len);
    } else {
        if (fd < 0)
            return LIBOSPF_ERR_INVALID;
        result = send(fd, buf, len, MSG_NOSIGNAL);
    }

    return out_handler_finish_result(result, len, sent);
}

libospf_err_t libospf_out_handler_recv(libospf_out_handler_t *handler,
                                       uint8_t *buf, size_t len,
                                       size_t *received)
{
    out_handler_impl_t *impl;
    libospf_io_ops_t ops;
    libospf_io_result_t result;
    bool has_ops;
    int fd;

    if (received != NULL)
        *received = 0;
    if (len == 0)
        return LIBOSPF_OK;
    if (buf == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = out_handler_impl_get(handler);
    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    ospf_lock_lock(&impl->lock);
    has_ops = impl->has_ops;
    ops = impl->ops;
    fd = impl->fd;
    ospf_lock_unlock(&impl->lock);

    if (has_ops) {
        if (ops.recv_fn == NULL)
            return LIBOSPF_ERR_INVALID;
        result = ops.recv_fn(ops.ctx, buf, len);
    } else {
        if (fd < 0)
            return LIBOSPF_ERR_INVALID;
        result = recv(fd, buf, len, 0);
    }

    return out_handler_finish_result(result, len, received);
}
