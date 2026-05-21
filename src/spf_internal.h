#ifndef LIBOSPF_SPF_INTERNAL_H
#define LIBOSPF_SPF_INTERNAL_H

#include <libospf/spf.h>

typedef struct ospf_spf_impl ospf_spf_impl_t;

typedef struct ospf_spf_router_reachability {
    uint32_t router_id;
    uint32_t metric;
    uint32_t first_hop;
} ospf_spf_router_reachability_t;

typedef struct ospf_spf_heap_node {
    size_t vertex;
    uint32_t distance;
} ospf_spf_heap_node_t;

typedef struct ospf_spf_heap {
    ospf_spf_heap_node_t *nodes;
    size_t count;
    size_t capacity;
} ospf_spf_heap_t;

libospf_err_t ospf_spf_run_v2(ospf_spf_impl_t *impl);
libospf_err_t ospf_spf_run_v3(ospf_spf_impl_t *impl);
const libospf_spf_config_t *ospf_spf_config(const ospf_spf_impl_t *impl);
const libospf_lsa_t *const *ospf_spf_snapshot_items(
    const ospf_spf_impl_t *impl);
size_t ospf_spf_snapshot_count(const ospf_spf_impl_t *impl);

libospf_err_t ospf_route_append(ospf_spf_impl_t *impl,
                                const libospf_route_t *route);
int ospf_route_is_better(const libospf_route_t *candidate,
                         const libospf_route_t *current);
libospf_err_t ospf_route_merge_ecmp(libospf_route_t *route,
                                    const libospf_route_t *candidate);

libospf_route_t *ospf_route_find_ipv4(ospf_spf_impl_t *impl, uint32_t prefix,
                                      uint32_t mask);
libospf_route_t *ospf_route_find_mergeable_ipv4(
    ospf_spf_impl_t *impl, uint32_t prefix, uint32_t mask, uint32_t metric,
    libospf_route_path_type_t path_type,
    libospf_route_destination_type_t dest_type);
int ospf_route_exists_ipv4(ospf_spf_impl_t *impl, uint32_t prefix,
                           uint32_t mask);
int ospf_route_path_type_is_external(libospf_route_path_type_t path_type);
int ospf_route_external_is_better(const libospf_route_t *current,
                                  libospf_route_path_type_t path_type,
                                  int type2_metric, uint32_t metric,
                                  uint32_t asbr_cost, uint32_t adv_router,
                                  uint32_t first_hop,
                                  int current_type2_metric,
                                  uint32_t current_asbr_cost,
                                  uint32_t current_first_hop);
int ospf_route_external_type2_at(const ospf_spf_impl_t *impl,
                                 const libospf_route_t *route);
void ospf_route_set_external_type2(ospf_spf_impl_t *impl,
                                   const libospf_route_t *route,
                                   int external_type2);

size_t ospf_spf_route_count(const ospf_spf_impl_t *impl);
libospf_route_t *ospf_spf_route_at(ospf_spf_impl_t *impl, size_t index);
libospf_route_t *ospf_spf_route_find_ipv4(ospf_spf_impl_t *impl,
                                          uint32_t prefix, uint32_t mask);
size_t ospf_spf_router_reachability_count(const ospf_spf_impl_t *impl);
const ospf_spf_router_reachability_t *
ospf_spf_router_reachability_at(const ospf_spf_impl_t *impl, size_t index);
libospf_err_t ospf_spf_set_router_reachability(
    ospf_spf_impl_t *impl, const uint32_t *router_ids,
    const uint32_t *metrics, const uint32_t *first_hops, size_t count);
libospf_err_t ospf_spf_add_route_slot(ospf_spf_impl_t *impl,
                                      const libospf_route_t *source,
                                      int external_type2);
int ospf_spf_route_external_type2_at(const ospf_spf_impl_t *impl,
                                     size_t index);
void ospf_spf_set_route_external_type2_at(ospf_spf_impl_t *impl,
                                          size_t index,
                                          int external_type2);

libospf_err_t ospf_route_add_next_hop(libospf_route_t *route,
                                      const libospf_addr_t *addr,
                                      uint32_t adv_router);
libospf_err_t ospf_route_set_single_next_hop(libospf_route_t *route,
                                             const libospf_addr_t *addr,
                                             uint32_t adv_router);
libospf_err_t ospf_route_copy(libospf_route_t *dst,
                              const libospf_route_t *src);
void ospf_spf_clear_routes(ospf_spf_impl_t *impl);

#ifdef LIBOSPF_ENABLE_TEST_API
unsigned int ospf_spf_v2_test_static_branch_coverage(void);
unsigned int ospf_spf_v3_test_static_branch_coverage(void);
unsigned int ospf_route_select_test_static_branch_coverage(void);
#endif

#endif
