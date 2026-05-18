#include "test_main.h"

#include <libospf/event.h>

#include "internal.h"

static int freed_items;

static void count_free(void *item)
{
    if (item != NULL)
        freed_items++;
}

static void event_init_sets_defaults_and_destroy_clears_owned_fields(void)
{
    libospf_event_t event;

    libospf_event_init(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(0, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_DOWN,
                       event.data.neighbor_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_DOWN,
                       event.data.neighbor_state.new_state);

    event.type = LIBOSPF_EVENT_NEIGHBOR_STATE;
    event.if_id = 42;
    event.data.neighbor_state.old_state = LIBOSPF_NEIGHBOR_INIT;
    event.data.neighbor_state.new_state = LIBOSPF_NEIGHBOR_FULL;

    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_NEIGHBOR_STATE, event.type);
    TEST_ASSERT_EQ_INT(42, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_INIT,
                       event.data.neighbor_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_FULL,
                       event.data.neighbor_state.new_state);
    TEST_ASSERT(strcmp("neighbor-state",
                       libospf_event_name(event.type)) == 0);

    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(0, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_DOWN,
                       event.data.neighbor_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_DOWN,
                       event.data.neighbor_state.new_state);

    libospf_event_init(NULL);
    libospf_event_destroy(NULL);
}

static void event_name_returns_stable_names(void)
{
    TEST_ASSERT(strcmp("interface-state",
                       libospf_event_name(
                           LIBOSPF_EVENT_INTERFACE_STATE)) == 0);
    TEST_ASSERT(strcmp("neighbor-state",
                       libospf_event_name(
                           LIBOSPF_EVENT_NEIGHBOR_STATE)) == 0);
    TEST_ASSERT(strcmp("packet-accepted",
                       libospf_event_name(
                           LIBOSPF_EVENT_PACKET_ACCEPTED)) == 0);
    TEST_ASSERT(strcmp("packet-rejected",
                       libospf_event_name(
                           LIBOSPF_EVENT_PACKET_REJECTED)) == 0);
    TEST_ASSERT(strcmp("auth-failure",
                       libospf_event_name(LIBOSPF_EVENT_AUTH_FAILURE)) == 0);
    TEST_ASSERT(strcmp("lsa-installed",
                       libospf_event_name(LIBOSPF_EVENT_LSA_INSTALLED)) == 0);
    TEST_ASSERT(strcmp("lsa-replaced",
                       libospf_event_name(LIBOSPF_EVENT_LSA_REPLACED)) == 0);
    TEST_ASSERT(strcmp("lsa-flushed",
                       libospf_event_name(LIBOSPF_EVENT_LSA_FLUSHED)) == 0);
    TEST_ASSERT(strcmp("lsa-ignored",
                       libospf_event_name(LIBOSPF_EVENT_LSA_IGNORED)) == 0);
    TEST_ASSERT(strcmp("lsdb-sync-complete",
                       libospf_event_name(
                           LIBOSPF_EVENT_LSDB_SYNC_COMPLETE)) == 0);
    TEST_ASSERT(strcmp("outgoing-queued",
                       libospf_event_name(
                           LIBOSPF_EVENT_OUTGOING_QUEUED)) == 0);
    TEST_ASSERT(strcmp("feature-hook",
                       libospf_event_name(LIBOSPF_EVENT_FEATURE_HOOK)) == 0);
    TEST_ASSERT(strcmp("unknown", libospf_event_name(255)) == 0);
}

static void queue_preserves_fifo_order_and_count(void)
{
    ospf_queue_t *queue;
    int first = 1;
    int second = 2;

    queue = ospf_queue_new(NULL);
    TEST_ASSERT(queue != NULL);
    TEST_ASSERT_EQ_SIZE(0, ospf_queue_count(queue));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_queue_push(queue, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_queue_push(queue, &second));
    TEST_ASSERT_EQ_SIZE(2, ospf_queue_count(queue));

    TEST_ASSERT(ospf_queue_pop(queue) == &first);
    TEST_ASSERT_EQ_SIZE(1, ospf_queue_count(queue));
    TEST_ASSERT(ospf_queue_pop(queue) == &second);
    TEST_ASSERT_EQ_SIZE(0, ospf_queue_count(queue));
    TEST_ASSERT(ospf_queue_pop(queue) == NULL);

    ospf_queue_free(queue);
}

static void queue_free_releases_remaining_owned_items(void)
{
    ospf_queue_t *queue;
    int first = 1;
    int second = 2;
    int *popped;

    freed_items = 0;
    queue = ospf_queue_new(count_free);
    TEST_ASSERT(queue != NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_queue_push(queue, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_queue_push(queue, &second));

    popped = ospf_queue_pop(queue);
    TEST_ASSERT(popped == &first);
    TEST_ASSERT_EQ_INT(0, freed_items);

    ospf_queue_free(queue);

    TEST_ASSERT_EQ_INT(1, freed_items);
}

static void queue_handles_null_inputs(void)
{
    ospf_queue_t *queue;
    int item = 1;

    queue = ospf_queue_new(NULL);
    TEST_ASSERT(queue != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, ospf_queue_push(queue, NULL));

    TEST_ASSERT_EQ_SIZE(0, ospf_queue_count(NULL));
    TEST_ASSERT(ospf_queue_pop(NULL) == NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, ospf_queue_push(NULL, &item));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, ospf_queue_push(NULL, NULL));
    ospf_queue_free(queue);
    ospf_queue_free(NULL);
}

static void queue_reserved_push_commit_is_single_use(void)
{
    ospf_queue_t *queue;
    ospf_queue_node_t *node = NULL;
    int item = 1;

    queue = ospf_queue_new(NULL);
    TEST_ASSERT(queue != NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_queue_reserve_push(queue, &item, &node));
    TEST_ASSERT(node != NULL);

    ospf_queue_node_t *copied = node;
    ospf_queue_commit_reserved_push(queue, &node);
    TEST_ASSERT(node == NULL);
    TEST_ASSERT(copied != NULL);
    ospf_queue_commit_reserved_push(queue, &copied);
    TEST_ASSERT(copied == NULL);
    ospf_queue_commit_reserved_push(queue, &node);
    ospf_queue_abort_reserved_push(&node);

    TEST_ASSERT_EQ_SIZE(1, ospf_queue_count(queue));
    TEST_ASSERT(ospf_queue_pop(queue) == &item);
    TEST_ASSERT_EQ_SIZE(0, ospf_queue_count(queue));
    ospf_queue_commit_reserved_push(queue, &node);
    ospf_queue_abort_reserved_push(&node);
    TEST_ASSERT(ospf_queue_pop(queue) == NULL);

    ospf_queue_free(queue);
}

static void queue_reserved_push_abort_clears_reservation(void)
{
    ospf_queue_t *queue;
    ospf_queue_node_t *node = NULL;
    int item = 1;

    queue = ospf_queue_new(NULL);
    TEST_ASSERT(queue != NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_queue_reserve_push(queue, &item, &node));
    TEST_ASSERT(node != NULL);

    ospf_queue_abort_reserved_push(&node);
    TEST_ASSERT(node == NULL);
    ospf_queue_abort_reserved_push(&node);

    TEST_ASSERT_EQ_SIZE(0, ospf_queue_count(queue));
    TEST_ASSERT(ospf_queue_pop(queue) == NULL);

    ospf_queue_free(queue);
}

static void queue_reserved_push_commit_after_abort_is_ignored(void)
{
    ospf_queue_t *queue;
    ospf_queue_node_t *node = NULL;
    int item = 1;

    queue = ospf_queue_new(NULL);
    TEST_ASSERT(queue != NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_queue_reserve_push(queue, &item, &node));
    TEST_ASSERT(node != NULL);

    ospf_queue_abort_reserved_push(&node);
    ospf_queue_commit_reserved_push(queue, &node);

    TEST_ASSERT_EQ_SIZE(0, ospf_queue_count(queue));
    TEST_ASSERT(ospf_queue_pop(queue) == NULL);

    ospf_queue_free(queue);
}

int main(void)
{
    const test_case_t tests[] = {
        {"event init sets defaults and destroy clears owned fields",
         event_init_sets_defaults_and_destroy_clears_owned_fields},
        {"event name returns stable names", event_name_returns_stable_names},
        {"queue preserves fifo order and count",
         queue_preserves_fifo_order_and_count},
        {"queue free releases remaining owned items",
         queue_free_releases_remaining_owned_items},
        {"queue handles null inputs", queue_handles_null_inputs},
        {"queue reserved push commit is single-use",
         queue_reserved_push_commit_is_single_use},
        {"queue reserved push abort clears reservation",
         queue_reserved_push_abort_clears_reservation},
        {"queue reserved push commit after abort is ignored",
         queue_reserved_push_commit_after_abort_is_ignored},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
