#include <libospf/alloc.h>
#include <libospf/packet.h>

#include <string.h>

libospf_err_t ospf_packet_parse_v2(libospf_packet_t *pkt, const uint8_t *buf,
                                   size_t len, size_t *consumed);
libospf_err_t
ospf_packet_write_v2(const libospf_packet_t *pkt,
                     const libospf_packet_io_context_t *ctx, uint8_t *buf,
                     size_t buf_len, size_t *written);
libospf_err_t ospf_packet_parse_v3(libospf_packet_t *pkt, const uint8_t *buf,
                                   size_t len, size_t *consumed);
libospf_err_t
ospf_packet_parse_v3_with_context(libospf_packet_t *pkt,
                                  const libospf_packet_io_context_t *ctx,
                                  const uint8_t *buf, size_t len,
                                  size_t *consumed);
libospf_err_t ospf_packet_write_v3(const libospf_packet_t *pkt, uint8_t *buf,
                                   size_t buf_len, size_t *written);
libospf_err_t
ospf_packet_write_v3_with_context(const libospf_packet_t *pkt,
                                  const libospf_packet_io_context_t *ctx,
                                  uint8_t *buf, size_t buf_len,
                                  size_t *written);

void libospf_packet_init(libospf_packet_t *pkt)
{
    if (pkt == NULL)
        return;

    memset(pkt, 0, sizeof(*pkt));
    pkt->type = LIBOSPF_PACKET_UNKNOWN;
    pkt->header.type = LIBOSPF_PACKET_UNKNOWN;
}

void libospf_packet_destroy(libospf_packet_t *pkt)
{
    size_t i;

    if (pkt == NULL)
        return;

    if (pkt->type == LIBOSPF_PACKET_HELLO)
        libospf_free(pkt->body.hello.neighbors);
    else if (pkt->type == LIBOSPF_PACKET_LS_REQ)
        libospf_free(pkt->body.ls_req.requests);
    else if (pkt->type == LIBOSPF_PACKET_LS_UPDATE) {
        if (pkt->body.ls_update.lsas != NULL) {
            for (i = 0; i < pkt->body.ls_update.lsa_count; i++)
                libospf_lsa_destroy(&pkt->body.ls_update.lsas[i]);
        }
        libospf_free(pkt->body.ls_update.lsas);
    } else if (pkt->type == LIBOSPF_PACKET_LS_ACK) {
        if (pkt->body.ls_ack.headers != NULL) {
            for (i = 0; i < pkt->body.ls_ack.lsa_count; i++)
                libospf_lsa_destroy(&pkt->body.ls_ack.headers[i]);
        }
        libospf_free(pkt->body.ls_ack.headers);
    }
    libospf_free(pkt->raw_body);
    libospf_packet_init(pkt);
}

libospf_err_t libospf_packet_parse(libospf_packet_t *pkt,
                                   libospf_version_t version,
                                   const uint8_t *buf, size_t len,
                                   size_t *consumed)
{
    return libospf_packet_parse_with_context(pkt, version, NULL, buf, len,
                                             consumed);
}

libospf_err_t
libospf_packet_parse_with_context(libospf_packet_t *pkt,
                                  libospf_version_t version,
                                  const libospf_packet_io_context_t *ctx,
                                  const uint8_t *buf, size_t len,
                                  size_t *consumed)
{
    if (pkt == NULL || buf == NULL || consumed == NULL)
        return LIBOSPF_ERR_INVALID;

    *consumed = 0;

    switch (version) {
    case LIBOSPF_VERSION_2:
        libospf_packet_destroy(pkt);
        return ospf_packet_parse_v2(pkt, buf, len, consumed);
    case LIBOSPF_VERSION_3:
        libospf_packet_destroy(pkt);
        return ospf_packet_parse_v3_with_context(pkt, ctx, buf, len, consumed);
    default:
        return LIBOSPF_ERR_BAD_TYPE;
    }
}

libospf_err_t libospf_packet_write(const libospf_packet_t *pkt, uint8_t *buf,
                                   size_t buf_len, size_t *written)
{
    return libospf_packet_write_with_context(pkt, NULL, buf, buf_len, written);
}

libospf_err_t
libospf_packet_write_with_context(const libospf_packet_t *pkt,
                                  const libospf_packet_io_context_t *ctx,
                                  uint8_t *buf, size_t buf_len,
                                  size_t *written)
{
    if (pkt == NULL || buf == NULL || written == NULL)
        return LIBOSPF_ERR_INVALID;

    *written = 0;

    switch (pkt->version) {
    case LIBOSPF_VERSION_2:
        return ospf_packet_write_v2(pkt, ctx, buf, buf_len, written);
    case LIBOSPF_VERSION_3:
        return ospf_packet_write_v3_with_context(pkt, ctx, buf, buf_len,
                                                 written);
    default:
        return LIBOSPF_ERR_BAD_TYPE;
    }
}
