#include <libospf/engine.h>

static int valid_interface_version(libospf_version_t version)
{
    return version == LIBOSPF_VERSION_2 || version == LIBOSPF_VERSION_3;
}

static int valid_interface_type(libospf_interface_type_t type)
{
    return type == LIBOSPF_IF_BROADCAST ||
           type == LIBOSPF_IF_POINT_TO_POINT || type == LIBOSPF_IF_NBMA ||
           type == LIBOSPF_IF_POINT_TO_MULTIPOINT ||
           type == LIBOSPF_IF_VIRTUAL_LINK;
}

int ospf_interface_config_valid(const libospf_interface_config_t *cfg)
{
    if (cfg == NULL)
        return 0;

    return valid_interface_version(cfg->version) &&
           valid_interface_type(cfg->type);
}
