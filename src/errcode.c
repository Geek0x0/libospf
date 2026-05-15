#include <libospf/types.h>

const char *libospf_strerror(libospf_err_t err)
{
    switch (err) {
    case LIBOSPF_OK:
        return "ok";
    case LIBOSPF_ERR:
        return "error";
    case LIBOSPF_ERR_PARSE:
        return "parse error";
    case LIBOSPF_ERR_WRITE:
        return "write error";
    case LIBOSPF_ERR_BAD_TYPE:
        return "bad type";
    case LIBOSPF_ERR_BAD_LEN:
        return "bad length";
    case LIBOSPF_ERR_BUFFER:
        return "buffer error";
    case LIBOSPF_ERR_INVALID:
        return "invalid argument";
    case LIBOSPF_ERR_CHECKSUM:
        return "checksum error";
    case LIBOSPF_ERR_AUTH:
        return "authentication error";
    case LIBOSPF_ERR_UNSUPPORTED:
        return "unsupported";
    case LIBOSPF_ERR_EXISTS:
        return "already exists";
    case LIBOSPF_ERR_NOT_FOUND:
        return "not found";
    case LIBOSPF_ERR_NOMEM:
        return "out of memory";
    }

    return "unknown error";
}
