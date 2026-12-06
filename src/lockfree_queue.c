/*
 * Copyright (c) 2020 YuQing <384681@qq.com>
 *
 * This program is free software: you can use, redistribute, and/or modify
 * it under the terms of the GNU Affero General Public License, version 3
 * or later ("AGPL"), as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include "fc_memory.h"
#include "shared_func.h"
#include "lockfree_queue.h"

int fc_lockfree_queue_init_ex(FCLockFreeQueue *queue,
        const FCLockFreeQueueType type, const uint32_t ring_size)
{
    size_t bytes; 

    queue->ring.capacity = 1;
    while (queue->ring.capacity < ring_size) {
        queue->ring.capacity *= 2;
    }
    bytes = sizeof(void *) * ring_size;
    queue->ring.elements = fc_malloc(bytes);
    if (queue->ring.elements == NULL) {
        return ENOMEM;
    }
    memset(queue->ring.elements, 0, bytes);
    queue->type = type;
    queue->head = queue->tail = 0;
    queue->ring.mask = queue->ring.capacity - 1;

    queue->single_producer = (type == FC_LOCKFREE_QUEUE_TYPE_1vN ||
            type == FC_LOCKFREE_QUEUE_TYPE_1v1);
    queue->single_consumer = (type == FC_LOCKFREE_QUEUE_TYPE_Mv1 ||
            type == FC_LOCKFREE_QUEUE_TYPE_1v1);

    return 0;
}

void fc_lockfree_queue_push(FCLockFreeQueue *queue, void *data)
{
    uint32_t index;

    if (queue->single_producer) {
        index = (queue->tail & queue->ring.mask);
    } else {
        index = (__sync_fetch_and_add(&queue->tail, 1) & queue->ring.mask);
    }

    do {
        if (queue->ring.elements[index] == NULL) {
            queue->ring.elements[index] = data;
            if (queue->single_producer) {
                queue->tail++;
            }
            return;
        }

        fc_sleep_us(10);
    } while (1);
}

void *fc_lockfree_queue_pop(FCLockFreeQueue *queue)
{
    uint32_t index;
    void *data;

    if (queue->single_consumer) {
        index = (queue->head & queue->ring.mask);
    } else {
        index = (__sync_fetch_and_add(&queue->head, 1) & queue->ring.mask);
    }

    do {
        if (queue->ring.elements[index] != NULL) {
            data = queue->ring.elements[index];
            queue->ring.elements[index] = NULL;
            if (queue->single_consumer) {
                queue->head++;
            }
            return data;
        }

        fc_sleep_us(10);
    } while (1);

    return NULL;
}
