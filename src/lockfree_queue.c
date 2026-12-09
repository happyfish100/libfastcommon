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
#include "fc_atomic.h"
#include "shared_func.h"
#include "lockfree_queue.h"

int fc_lockfree_queue_init_ex(FCLockFreeQueue *queue,
        const FCLockFreeQueueType type, const uint32_t ring_size)
{
    size_t bytes;

    queue->ring.capacity = 256;
    while (queue->ring.capacity < ring_size) {
        queue->ring.capacity *= 2;
    }
    bytes = sizeof(void *) * queue->ring.capacity;
    queue->ring.elements = (void **)fc_malloc(bytes);
    if (queue->ring.elements == NULL) {
        return ENOMEM;
    }
    memset(queue->ring.elements, 0, bytes);
    queue->type = type;
    queue->head = queue->tail = 0;
    queue->producer_locked = queue->consumer_locked = 0;
    queue->ring.mask = queue->ring.capacity - 1;

    queue->single_producer = (type == FC_LOCKFREE_QUEUE_TYPE_1vN ||
            type == FC_LOCKFREE_QUEUE_TYPE_1v1);
    queue->single_consumer = (type == FC_LOCKFREE_QUEUE_TYPE_Mv1 ||
            type == FC_LOCKFREE_QUEUE_TYPE_1v1);

    return 0;
}

static inline void lockfree_yield(int64_t *count)
{
    ++(*count);
    if (*count <= 10) {
        //busy wait
    } else if (*count <= 100) {
        sched_yield();
    } else if (*count <= 200) {
        fc_sleep_us(1);
    } else if (*count <= 500) {
        fc_sleep_us(10);
    } else {
        fc_sleep_us(100);
    }
}

void fc_lockfree_queue_push(FCLockFreeQueue *queue, void *data)
{
    uint64_t head;
    uint64_t tail;
    uint32_t index;
    int64_t count;

    if (!queue->single_producer) {
        count = 0;
        while (!__sync_bool_compare_and_swap(&queue->producer_locked, 0, 1)) {
            lockfree_yield(&count);
        }
    }

    while (1) {
        tail = __sync_fetch_and_add(&queue->tail, 1);
        index = (tail & queue->ring.mask);

        count = 0;
        while (1) {
            head = FC_ATOMIC_GET(queue->head);
            if (tail - head < queue->ring.capacity) {
                if (FC_ATOMIC_GET(queue->ring.elements[index]) == NULL) {
                    if (__sync_bool_compare_and_swap(&queue->ring.
                                elements[index], NULL, data))
                    {
                        if (!queue->single_producer) {
                            __sync_bool_compare_and_swap(&queue->producer_locked, 1, 0);
                        }
                        return;
                    } else {  //occupied by other thread, try again
                        break;
                    }
                }
            }

            lockfree_yield(&count);
        }
    }
}

void *fc_lockfree_queue_pop(FCLockFreeQueue *queue)
{
    uint32_t index;
    int64_t head;
    int64_t count;
    void *data;

    if (!queue->single_consumer) {
        count = 0;
        while (!__sync_bool_compare_and_swap(&queue->consumer_locked, 0, 1)) {
            lockfree_yield(&count);
        }
    }

    head = FC_ATOMIC_GET(queue->head);
    index = (head & queue->ring.mask);
    count = 0;
    while (1) {
        if ((data=FC_ATOMIC_GET(queue->ring.elements[index])) != NULL) {
            if (__sync_bool_compare_and_swap(&queue->ring.
                        elements[index], data, NULL))
            {
                __sync_fetch_and_add(&queue->head, 1);
            } else {  //consumed by other thread
                data = NULL;
            }

            break;
        }

        lockfree_yield(&count);
    }

    if (!queue->single_consumer) {
        __sync_bool_compare_and_swap(&queue->consumer_locked, 1, 0);
    }

    return data;
}
