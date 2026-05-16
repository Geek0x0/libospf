#ifndef LIBOSPF_IO_ADAPTER_H
#define LIBOSPF_IO_ADAPTER_H

#include <libospf/engine.h>
#include <libospf/types.h>

#include <stddef.h>
#include <stdint.h>

typedef struct libospf_io_adapter_config {
    int reserved;
} libospf_io_adapter_config_t;

struct libospf_io_adapter {
    void *impl;
};

LIBOSPF_API libospf_err_t
libospf_io_adapter_posix_raw_socket_init(
    libospf_io_adapter_t *adapter, const libospf_io_adapter_config_t *cfg);
LIBOSPF_API libospf_err_t
libospf_io_adapter_recv_datagram(libospf_io_adapter_t *adapter,
                                 libospf_if_id_t *if_id,
                                 libospf_rx_meta_t *meta, uint8_t *buf,
                                 size_t len, size_t *received);
LIBOSPF_API libospf_err_t
libospf_io_adapter_send_outgoing(libospf_io_adapter_t *adapter,
                                 const libospf_outgoing_t *out);

#endif
