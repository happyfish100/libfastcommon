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

//common_blocked_queue.c

#include <errno.h>
#include <pthread.h>
#include <inttypes.h>
#include "logger.h"
#include "shared_func.h"
#include "pthread_func.h"
#include "common_blocked_queue.h"

int common_blocked_queue_init_ex(struct common_blocked_queue *queue,
        const int alloc_elements_once)
{
    const int64_t alloc_elements_limit = 0;
	int result;

	if ((result=init_pthread_lock_cond_pair(&queue->lc_pair)) != 0)
	{
		return result;
	}

    if ((result=fast_mblock_init_ex1(&queue->mblock, "queue-node",
                    sizeof(struct common_blocked_node),
                    alloc_elements_once, alloc_elements_limit,
                    NULL, NULL, false)) != 0)
    {
        return result;
    }

	queue->head = NULL;
	queue->tail = NULL;
    queue->waiting_counter = 0;
    queue->notify_counter = 0;

	return 0;
}

void common_blocked_queue_destroy(struct common_blocked_queue *queue)
{
    destroy_pthread_lock_cond_pair(&queue->lc_pair);
    fast_mblock_destroy(&queue->mblock);
}

int common_blocked_queue_push_ex(struct common_blocked_queue *queue,
        void *data, bool *notify)
{
	int result;
    struct common_blocked_node *node;

	if ((result=pthread_mutex_lock(&(queue->lc_pair.lock))) != 0)
	{
		logError("file: "__FILE__", line: %d, " \
			"call pthread_mutex_lock fail, " \
			"errno: %d, error info: %s", \
			__LINE__, result, STRERROR(result));
        *notify = false;
		return result;
	}

    node = (struct common_blocked_node *)fast_mblock_alloc_object(
            &queue->mblock);
    if (node == NULL)
    {
        *notify = false;
        pthread_mutex_unlock(&(queue->lc_pair.lock));
        return ENOMEM;
    }

	node->data = data;
	node->next = NULL;
	if (queue->tail == NULL)
	{
		queue->head = node;
	}
	else
	{
		queue->tail->next = node;
	}
	queue->tail = node;

    if (queue->notify_counter < queue->waiting_counter) {
        queue->notify_counter++;
        *notify = true;
    } else {
        *notify = false;
    }

	if ((result=pthread_mutex_unlock(&(queue->lc_pair.lock))) != 0)
	{
		logError("file: "__FILE__", line: %d, " \
			"call pthread_mutex_unlock fail, " \
			"errno: %d, error info: %s", \
			__LINE__, result, STRERROR(result));
	}

	return 0;
}

static inline void calculate_notify_count(struct common_blocked_queue *queue,
        struct common_blocked_chain *chain, int *notify_count)
{
    int waiting_count;
    struct common_blocked_node *node;

    if (queue->waiting_counter <= queue->notify_counter) {
        *notify_count = 0;
    } else {
        waiting_count = queue->waiting_counter - queue->notify_counter;
        if (waiting_count == 1) {
            *notify_count = 1;
            queue->notify_counter++;
        } else {
            *notify_count = 0;
            node = chain->head;
            do {
                ++(*notify_count);
                node = node->next;
            } while (node != NULL && *notify_count < waiting_count);

            queue->notify_counter += *notify_count;
        }
    }
}

void common_blocked_queue_push_chain_ex(struct common_blocked_queue *queue,
        struct common_blocked_chain *chain, int *notify_count)
{
    if (chain->head == NULL)
    {
        *notify_count = 0;
        return;
    }

    PTHREAD_MUTEX_LOCK(&(queue->lc_pair.lock));
    if (queue->head == NULL)
    {
        queue->head = chain->head;
    }
    else
    {
        queue->tail->next = chain->head;
    }
    queue->tail = chain->tail;

    calculate_notify_count(queue, chain, notify_count);
    PTHREAD_MUTEX_UNLOCK(&(queue->lc_pair.lock));
}

void common_blocked_queue_return_nodes(struct common_blocked_queue *queue,
        struct common_blocked_node *node)
{
    struct common_blocked_node *last;
    int count;
    int waiting_count;
    int notify_count;
    int i;

    if (node == NULL) {
        return;
    }

    count = 1;
    last = node;
    while (last->next != NULL) {
        ++count;
        last = last->next;
    }

    PTHREAD_MUTEX_LOCK(&(queue->lc_pair.lock));
    last->next = queue->head;
    queue->head = node;
    if (queue->tail == NULL) {
        queue->tail = last;
    }

    if (queue->waiting_counter <= queue->notify_counter) {
        notify_count = 0;
    } else {
        waiting_count = queue->waiting_counter - queue->notify_counter;
        notify_count = FC_MIN(waiting_count, count);
        queue->notify_counter += notify_count;
    }
    PTHREAD_MUTEX_UNLOCK(&(queue->lc_pair.lock));

    if (notify_count > 0) {
        for (i=0; i<notify_count; i++) {
            pthread_cond_signal(&(queue->lc_pair.cond));
        }
    }
}

static inline void common_blocked_queue_cond_wait(
        struct common_blocked_queue *queue)
{
    queue->waiting_counter++;
    pthread_cond_wait(&queue->lc_pair.cond, &queue->lc_pair.lock);
}

void *common_blocked_queue_pop_ex(struct common_blocked_queue *queue,
        const bool blocked)
{
    struct common_blocked_node *node;
	void *data;
	int result;

	if ((result=pthread_mutex_lock(&(queue->lc_pair.lock))) != 0)
	{
		logError("file: "__FILE__", line: %d, " \
			"call pthread_mutex_lock fail, " \
			"errno: %d, error info: %s", \
			__LINE__, result, STRERROR(result));
		return NULL;
	}

    do {
        node = queue->head;
        if (node == NULL)
        {
            if (!blocked)
            {
                data = NULL;
                break;
            }

            common_blocked_queue_cond_wait(queue);
            node = queue->head;
        }

        if (node != NULL)
        {
            queue->head = node->next;
            if (queue->head == NULL)
            {
                queue->tail = NULL;
            }

            data = node->data;
            fast_mblock_free_object(&queue->mblock, node);
        }
        else
        {
            data = NULL;
        }
    } while (0);

	if ((result=pthread_mutex_unlock(&(queue->lc_pair.lock))) != 0)
	{
		logError("file: "__FILE__", line: %d, " \
			"call pthread_mutex_unlock fail, " \
			"errno: %d, error info: %s", \
			__LINE__, result, STRERROR(result));
	}

	return data;
}

void *common_blocked_queue_timedpop(struct common_blocked_queue *queue,
        const int timeout, const int time_unit)
{
    struct common_blocked_node *node;
    void *data;
    uint64_t old_notify_counter;
    int result;

    if ((result=pthread_mutex_lock(&(queue->lc_pair.lock))) != 0)
    {
        logError("file: "__FILE__", line: %d, "
                "call pthread_mutex_lock fail, "
                "errno: %d, error info: %s",
                __LINE__, result, STRERROR(result));
        return NULL;
    }

    do {
        node = queue->head;
        if (node == NULL)
        {
            queue->waiting_counter++;
            old_notify_counter = queue->notify_counter;
            if (fc_cond_timedwait(&queue->lc_pair, timeout, time_unit) == ETIMEDOUT)
            {
                if (queue->notify_counter == old_notify_counter)
                {
                    queue->notify_counter++;  //do NOT (skip) notify when timeout
                }
            }
            node = queue->head;
        }

        if (node != NULL)
        {
            queue->head = node->next;
            if (queue->head == NULL)
            {
                queue->tail = NULL;
            }

            data = node->data;
            fast_mblock_free_object(&queue->mblock, node);
        }
        else
        {
            data = NULL;
        }
    } while (0);

    if ((result=pthread_mutex_unlock(&(queue->lc_pair.lock))) != 0)
    {
        logError("file: "__FILE__", line: %d, "
                "call pthread_mutex_unlock fail, "
                "errno: %d, error info: %s",
                __LINE__, result, STRERROR(result));
    }

    return data;
}

struct common_blocked_node *common_blocked_queue_pop_all_nodes_ex(
        struct common_blocked_queue *queue, const bool blocked)
{
    struct common_blocked_node *node;
	int result;

	if ((result=pthread_mutex_lock(&(queue->lc_pair.lock))) != 0)
	{
		logError("file: "__FILE__", line: %d, "
			"call pthread_mutex_lock fail, "
			"errno: %d, error info: %s",
			__LINE__, result, STRERROR(result));
		return NULL;
	}

    if (queue->head == NULL)
    {
        if (blocked)
        {
            common_blocked_queue_cond_wait(queue);
        }
    }

    node = queue->head;
    queue->head = queue->tail = NULL;
	if ((result=pthread_mutex_unlock(&(queue->lc_pair.lock))) != 0)
	{
		logError("file: "__FILE__", line: %d, "
			"call pthread_mutex_unlock fail, "
			"errno: %d, error info: %s",
			__LINE__, result, STRERROR(result));
	}

	return node;
}

void common_blocked_queue_free_all_nodes(struct common_blocked_queue *queue,
        struct common_blocked_node *node)
{
    struct common_blocked_node *deleted;

    PTHREAD_MUTEX_LOCK(&(queue->lc_pair.lock));
    while (node != NULL) {
        deleted = node;
        node = node->next;
        fast_mblock_free_object(&queue->mblock, deleted);
    }
    PTHREAD_MUTEX_UNLOCK(&(queue->lc_pair.lock));
}
