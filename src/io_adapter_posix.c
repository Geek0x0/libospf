#include <libospf/io_adapter.h>

libospf_err_t libospf_io_adapter_posix_raw_socket_init(
    libospf_io_adapter_t *adapter, const libospf_io_adapter_config_t *cfg)
{
    (void)cfg;

    if (adapter == NULL)
        return LIBOSPF_ERR_INVALID;

    adapter->impl = NULL;
    return LIBOSPF_ERR_UNSUPPORTED;
}

libospf_err_t libospf_io_adapter_recv_datagram(libospf_io_adapter_t *adapter,
                                               libospf_if_id_t *if_id,
                                               libospf_rx_meta_t *meta,
                                               uint8_t *buf, size_t len,
                                               size_t *received)
{
    (void)adapter;
    (void)if_id;
    (void)meta;
    (void)buf;
    (void)len;

    if (received != NULL)
        *received = 0;

    return LIBOSPF_ERR_UNSUPPORTED;
}

libospf_err_t
libospf_io_adapter_send_outgoing(libospf_io_adapter_t *adapter,
                                 const libospf_outgoing_t *out)
{
    (void)adapter;
    (void)out;

    return LIBOSPF_ERR_UNSUPPORTED;
}
