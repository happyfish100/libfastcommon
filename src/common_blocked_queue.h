/*
 * Copyright (c) 2020 YuQing <384681@qq.com>
 *
 * This program is free software: you can use, redistribute, and/or modify
 * it under the terms of the Lesser GNU General Public License, version 3
 * or later ("LGPL"), as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.
 *
 * You should have received a copy of the Lesser GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

//common_blocked_queue.h

#ifndef _COMMON_BLOCKED_QUEUE_H
#define _COMMON_BLOCKED_QUEUE_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "common_define.h"
#include "fast_mblock.h"

struct common_blocked_node
{
    void *data;
    struct common_blocked_node *next;
};

struct common_blocked_chain
{
    struct common_blocked_node *head;
    struct common_blocked_node *tail;
};

struct common_blocked_queue
{
	struct common_blocked_node *head;
	struct common_blocked_node *tail;
    struct fast_mblock_man mblock;
    pthread_lock_cond_pair_t lc_pair;
    uint64_t waiting_counter;  //total waiting count, since V1.0.90
    uint64_t notify_counter;   //total notify count, since V1.0.90
};

#ifdef __cplusplus
extern "C" {
#endif

int common_blocked_queue_init_ex(struct common_blocked_queue *queue,
        const int alloc_elements_once);

#define common_blocked_queue_init(queue)  \
        common_blocked_queue_init_ex(queue, 1024)

void common_blocked_queue_destroy(struct common_blocked_queue *queue);

static inline void common_blocked_queue_terminate(
        struct common_blocked_queue *queue)
{
    pthread_cond_signal(&(queue->lc_pair.cond));
}

static inline void common_blocked_queue_terminate_all(
        struct common_blocked_queue *queue, const int count)
{
    int i;
    for (i=0; i<count; i++)
    {
        pthread_cond_signal(&(queue->lc_pair.cond));
    }
}

//notify by the caller
int common_blocked_queue_push_ex(struct common_blocked_queue *queue,
        void *data, bool *notify);

static inline int common_blocked_queue_push(struct common_blocked_queue
        *queue, void *data)
{
    bool notify;
    int result;

    if ((result=common_blocked_queue_push_ex(queue, data, &notify)) == 0)
    {
        if (notify)
        {
            pthread_cond_signal(&(queue->lc_pair.cond));
        }
    }

    return result;
}

static inline struct common_blocked_node *common_blocked_queue_alloc_node(
        struct common_blocked_queue *queue)
{
    struct common_blocked_node *node;

    pthread_mutex_lock(&(queue->lc_pair.lock));
    node = (struct common_blocked_node *)fast_mblock_alloc_object(&queue->mblock);
    pthread_mutex_unlock(&(queue->lc_pair.lock));
    return node;
}

static inline void common_blocked_queue_free_node(
        struct common_blocked_queue *queue,
        struct common_blocked_node *node)
{
    pthread_mutex_lock(&(queue->lc_pair.lock));
    fast_mblock_free_object(&queue->mblock, node);
    pthread_mutex_unlock(&(queue->lc_pair.lock));
}

void common_blocked_queue_push_chain_ex(struct common_blocked_queue *queue,
        struct common_blocked_chain *chain, int *notify_count);

static inline void common_blocked_queue_push_chain(
        struct common_blocked_queue *queue,
        struct common_blocked_chain *chain)
{
    int notify_count;
    int i;

    common_blocked_queue_push_chain_ex(queue, chain, &notify_count);
    if (notify_count > 0) {
        for (i=0; i<notify_count; i++) {
            pthread_cond_signal(&(queue->lc_pair.cond));
        }
    }
}

void common_blocked_queue_return_nodes(struct common_blocked_queue *queue,
        struct common_blocked_node *node);

void *common_blocked_queue_pop_ex(struct common_blocked_queue *queue,
        const bool blocked);

static inline bool common_blocked_queue_empty(
        struct common_blocked_queue *queue)
{
    bool empty;

    pthread_mutex_lock(&queue->lc_pair.lock);
    empty = (queue->head == NULL);
    pthread_mutex_unlock(&queue->lc_pair.lock);
    return empty;
}

static inline int common_blocked_queue_count(
        struct common_blocked_queue *queue)
{
    int count;
    struct common_blocked_node *node;

    count = 0;
    pthread_mutex_lock(&queue->lc_pair.lock);
    node = queue->head;
    while (node != NULL)
    {
        ++count;
        node = node->next;
    }
    pthread_mutex_unlock(&queue->lc_pair.lock);
    return count;
}


#define common_blocked_queue_pop(queue) \
    common_blocked_queue_pop_ex(queue, true)

#define common_blocked_queue_try_pop(queue) \
    common_blocked_queue_pop_ex(queue, false)

struct common_blocked_node *common_blocked_queue_pop_all_nodes_ex(
        struct common_blocked_queue *queue, const bool blocked);

#define common_blocked_queue_pop_all_nodes(queue)  \
    common_blocked_queue_pop_all_nodes_ex(queue, true)

#define common_blocked_queue_try_pop_all_nodes(queue)  \
    common_blocked_queue_pop_all_nodes_ex(queue, false)

#define common_blocked_queue_free_one_node(queue, node) \
    common_blocked_queue_free_node(&queue->mblock, node)

void common_blocked_queue_free_all_nodes(struct common_blocked_queue *queue,
        struct common_blocked_node *node);

void *common_blocked_queue_timedpop(struct common_blocked_queue *queue,
        const int timeout, const int time_unit);

#define common_blocked_queue_timedpop_sec(queue, timeout) \
    common_blocked_queue_timedpop(queue, timeout, FC_TIME_UNIT_SECOND)

#define common_blocked_queue_timedpop_ms(queue, timeout) \
    common_blocked_queue_timedpop(queue, timeout, FC_TIME_UNIT_MSECOND)

#define common_blocked_queue_timedpop_us(queue, timeout) \
    common_blocked_queue_timedpop(queue, timeout, FC_TIME_UNIT_USECOND)

#ifdef __cplusplus
}
#endif

#endif
