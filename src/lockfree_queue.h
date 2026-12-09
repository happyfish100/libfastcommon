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

#ifndef FC_LOCKFREE_QUEUE_H
#define FC_LOCKFREE_QUEUE_H

#define FC_CACHE_LINE_SIZE   64

#include "common_define.h"

typedef enum {
    FC_LOCKFREE_QUEUE_TYPE_MvN = 0, //multi producer and multi consumer
    FC_LOCKFREE_QUEUE_TYPE_Mv1,     //multi producer and single consumer
    FC_LOCKFREE_QUEUE_TYPE_1vN,     //single producer and multi consumer
    FC_LOCKFREE_QUEUE_TYPE_1v1      //single producer and single consumer
} FCLockFreeQueueType;

#if defined(__x86_64__) || defined(__i386__)
    #include <immintrin.h>
    #define FC_YIELD() _mm_pause()
#elif defined(__aarch64__) || defined(__ARM_ARCH_8A__) || defined(__arm__)
    #define FC_YIELD() asm volatile("yield" ::: "memory")
#else
    #include <pthread.h>
    #define FC_YIELD() pthread_yield()
#endif

typedef struct fc_lockfree_queue
{
    volatile int consumer_locked;
    volatile int producer_locked;
    volatile uint64_t head;
    volatile uint64_t tail;

    struct {
        void **elements;
        uint32_t capacity;
        uint32_t mask;
    } ring;

    FCLockFreeQueueType type;
    bool single_producer;
    bool single_consumer;
} __attribute__((aligned(FC_CACHE_LINE_SIZE))) FCLockFreeQueue;

#ifdef __cplusplus
extern "C" {
#endif

    /** init the lock-free queue
     *  parameters:
     *      queue: the queue to init
     *      ring_size: the size of ring / array
     *  return: none
     */
    int fc_lockfree_queue_init_ex(FCLockFreeQueue *queue,
            const FCLockFreeQueueType type, const uint32_t ring_size);


    /** push an element into the lock-free queue
     *  parameters:
     *      queue: the context for lock-free queue
     *      data: the element to push
     *  return: 0 for success, != 0 for error
     */
    void fc_lockfree_queue_push(FCLockFreeQueue *queue, void *data);

    void *fc_lockfree_queue_pop(FCLockFreeQueue *queue);

    static inline const char *fc_lockfree_queue_get_type_caption(
            const FCLockFreeQueueType type)
    {
        switch (type) {
            case FC_LOCKFREE_QUEUE_TYPE_MvN:
                return "MvN (multi producer and multi consumer)";
            case FC_LOCKFREE_QUEUE_TYPE_Mv1:
                return "Mv1 (multi producer and single consumer)";
            case FC_LOCKFREE_QUEUE_TYPE_1vN:
                return "1vN (single producer and multi consumer)";
            case FC_LOCKFREE_QUEUE_TYPE_1v1:
                return "1v1 (single producer and single consumer)";
            default:
                return "UNKOWN";
        }
    }

#define fc_lockfree_queue_init(queue, ring_size) fc_lockfree_queue_init_ex( \
        queue, FC_LOCKFREE_QUEUE_TYPE_MvN, ring_size)

#ifdef __cplusplus
}
#endif

#endif
