#include "internal.h"

struct ospf_queue_node {
    void *item;
    struct ospf_queue_node *next;
    int committed;
};

struct ospf_queue {
    ospf_queue_node_t *head;
    ospf_queue_node_t *tail;
    size_t count;
    ospf_queue_free_fn free_fn;
};

ospf_queue_t *ospf_queue_new(ospf_queue_free_fn free_fn)
{
    ospf_queue_t *queue;

    queue = libospf_calloc(1, sizeof(*queue));
    if (queue == NULL)
        return NULL;

    queue->free_fn = free_fn;
    return queue;
}

void ospf_queue_free(ospf_queue_t *queue)
{
    ospf_queue_node_t *node;

    if (queue == NULL)
        return;

    node = queue->head;
    while (node != NULL) {
        ospf_queue_node_t *next = node->next;

        if (queue->free_fn != NULL)
            queue->free_fn(node->item);
        libospf_free(node);
        node = next;
    }

    libospf_free(queue);
}

libospf_err_t ospf_queue_push(ospf_queue_t *queue, void *item)
{
    ospf_queue_node_t *node;
    libospf_err_t rc;

    rc = ospf_queue_reserve_push(queue, item, &node);
    if (rc != LIBOSPF_OK)
        return rc;

    ospf_queue_commit_reserved_push(queue, &node);
    return LIBOSPF_OK;
}

libospf_err_t ospf_queue_reserve_push(ospf_queue_t *queue, void *item,
                                      ospf_queue_node_t **node_out)
{
    ospf_queue_node_t *node;

    if (queue == NULL || item == NULL || node_out == NULL)
        return LIBOSPF_ERR_INVALID;

    node = libospf_malloc(sizeof(*node));
    if (node == NULL)
        return LIBOSPF_ERR_NOMEM;

    node->item = item;
    node->next = NULL;
    node->committed = 0;
    *node_out = node;
    return LIBOSPF_OK;
}

void ospf_queue_commit_reserved_push(ospf_queue_t *queue,
                                     ospf_queue_node_t **node)
{
    ospf_queue_node_t *reserved;

    if (queue == NULL || node == NULL || *node == NULL)
        return;

    reserved = *node;
    if (reserved->committed) {
        *node = NULL;
        return;
    }

    reserved->committed = 1;
    if (queue->tail != NULL)
        queue->tail->next = reserved;
    else
        queue->head = reserved;
    queue->tail = reserved;
    queue->count++;
    *node = NULL;
}

void ospf_queue_abort_reserved_push(ospf_queue_node_t **node)
{
    ospf_queue_node_t *reserved;

    if (node == NULL || *node == NULL)
        return;

    reserved = *node;
    *node = NULL;
    if (reserved->committed)
        return;

    libospf_free(reserved);
}

void *ospf_queue_pop(ospf_queue_t *queue)
{
    ospf_queue_node_t *node;
    void *item;

    if (queue == NULL || queue->head == NULL)
        return NULL;

    node = queue->head;
    item = node->item;
    queue->head = node->next;
    if (queue->head == NULL)
        queue->tail = NULL;
    queue->count--;
    libospf_free(node);

    return item;
}

size_t ospf_queue_count(const ospf_queue_t *queue)
{
    if (queue == NULL)
        return 0;

    return queue->count;
}
