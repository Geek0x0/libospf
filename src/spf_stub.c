#include <libospf/alloc.h>
#include <libospf/spf.h>

typedef struct ospf_spf_impl {
    libospf_spf_config_t cfg;
    size_t snapshot_count;
} ospf_spf_impl_t;

static int spf_version_is_valid(libospf_version_t version)
{
    return version == LIBOSPF_VERSION_2 || version == LIBOSPF_VERSION_3;
}

libospf_err_t libospf_spf_init(libospf_spf_context_t *spf,
                               const libospf_spf_config_t *cfg)
{
    ospf_spf_impl_t *impl;

    if (spf == NULL || cfg == NULL)
        return LIBOSPF_ERR_INVALID;

    if (spf->impl != NULL)
        return LIBOSPF_ERR_EXISTS;

    if (!spf_version_is_valid(cfg->version))
        return LIBOSPF_ERR_INVALID;

    impl = libospf_calloc(1, sizeof(*impl));
    if (impl == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->cfg = *cfg;
    spf->impl = impl;
    return LIBOSPF_OK;
}

void libospf_spf_destroy(libospf_spf_context_t *spf)
{
    if (spf == NULL || spf->impl == NULL)
        return;

    libospf_free(spf->impl);
    spf->impl = NULL;
}

libospf_err_t
libospf_spf_load_lsdb_snapshot(libospf_spf_context_t *spf,
                               const libospf_lsdb_snapshot_t *snapshot)
{
    ospf_spf_impl_t *impl;

    if (spf == NULL || spf->impl == NULL || snapshot == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = spf->impl;
    impl->snapshot_count = snapshot->count;
    return LIBOSPF_OK;
}

libospf_err_t libospf_spf_run(libospf_spf_context_t *spf)
{
    if (spf == NULL || spf->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    return LIBOSPF_OK;
}

libospf_err_t libospf_spf_pop_route(libospf_spf_context_t *spf,
                                    libospf_route_t *route)
{
    if (spf == NULL || spf->impl == NULL || route == NULL)
        return LIBOSPF_ERR_INVALID;

    return LIBOSPF_ERR_NOT_FOUND;
}
