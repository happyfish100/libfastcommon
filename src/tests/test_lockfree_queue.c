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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <inttypes.h>
#include <sys/time.h>
#include "fastcommon/logger.h"
#include "fastcommon/shared_func.h"
#include "fastcommon/sched_thread.h"
#include "fastcommon/fc_atomic.h"
#include "fastcommon/fc_queue.h"
#include "fastcommon/lockfree_queue.h"

#define USE_ALLOCATOR   1

#define PRODUCER_THREAD_COUNT 4
#define CONSUMER_THREAD_COUNT 2

typedef struct my_record {
    char type;
    struct my_record *next;  //for queue
} MyRecord;

static const int producer_loop_count = 10 * 1000 * 1000;
static int consumer_loop_count = producer_loop_count;
static volatile bool g_continue_flag = true;
static struct fast_mblock_man record_allocator;
static struct fc_queue lock_queue;
static FCLockFreeQueue free_queue;
static FCLockFreeQueueType queue_type = FC_LOCKFREE_QUEUE_TYPE_MvN;
static bool use_lock = false;
static int producer_threads = 0;
static int consumer_threads = 0;
static volatile int running_threads = 0;

void *producer_thread_run(void *arg)
{
    int64_t count;
    long thread_index;
    MyRecord *record;

    thread_index = (long)arg;
    printf("producer thread %ld started\n", thread_index);

    count = 0;
    while (g_continue_flag && count < producer_loop_count) {
#ifdef USE_ALLOCATOR
        if ((record=fast_mblock_alloc_object(&record_allocator)) == NULL) {
            break;
        }
#else
        if (use_lock) {
            if ((record=fast_mblock_alloc_object(&record_allocator)) == NULL) {
                break;
            }
        } else {
            record = (MyRecord *)(long)((thread_index << 32) | (count + 1));
        }
#endif
        if (use_lock) {
            fc_queue_push(&lock_queue, record);
        } else {
            fc_lockfree_queue_push(&free_queue, record);
        }
        count++;

        if (count % 1000000 == 0) {
            printf("producer #%ld count: %"PRId64"\n", (long)arg, count);
        }
    }

    __sync_sub_and_fetch(&running_threads, 1);
    printf("producer thread %ld exit. loop count: %"PRId64", "
            "running threads: %d\n", (long)arg, count,
            FC_ATOMIC_GET(running_threads));

    return NULL;
}

void *consumer_thread_run(void *arg)
{
    int64_t count;
    MyRecord *record;

    printf("consumer thread %ld started\n", (long)arg);

    count = 0;
    while (g_continue_flag && count < consumer_loop_count) {
        if (use_lock) {
            record = (MyRecord *)fc_queue_pop(&lock_queue);
        } else {
            record = (MyRecord *)fc_lockfree_queue_pop(&free_queue);
        }
        if (record != NULL) {
            ++count;
#ifdef USE_ALLOCATOR
            fast_mblock_free_object(&record_allocator, record);
#else
            if (use_lock) {
                fast_mblock_free_object(&record_allocator, record);
            }
#endif

            if (count % 1000000 == 0) {
                printf("consumer #%ld count: %"PRId64"\n", (long)arg, count);
            }
        }
    }

    __sync_sub_and_fetch(&running_threads, 1);
    printf("consumer thread %ld exit.\n", (long)arg);
    return NULL;
}

static void sigQuitHandler(int sig)
{
    g_continue_flag = false;
    if (use_lock) {
        fc_queue_terminate(&lock_queue);
    }

    fprintf(stderr, "file: "__FILE__", line: %d, "
            "catch signal %d, program exiting...\n",
            __LINE__, sig);
}

static int start_threads()
{
    pthread_t tid;
    int result;
    int i;

    switch (queue_type) {
        case FC_LOCKFREE_QUEUE_TYPE_MvN:
            producer_threads = PRODUCER_THREAD_COUNT;
            consumer_threads = CONSUMER_THREAD_COUNT;
            break;
        case FC_LOCKFREE_QUEUE_TYPE_Mv1:
            producer_threads = PRODUCER_THREAD_COUNT;
            consumer_threads = 1;
            break;
        case FC_LOCKFREE_QUEUE_TYPE_1vN:
            producer_threads = 1;
            consumer_threads = CONSUMER_THREAD_COUNT;
            break;
        case FC_LOCKFREE_QUEUE_TYPE_1v1:
            producer_threads = 1;
            consumer_threads = 1;
            break;
        default:
            return EINVAL;
    }

    running_threads = producer_threads + consumer_threads;
    consumer_loop_count = producer_loop_count * producer_threads / consumer_threads;

    for (i=0; i<producer_threads; i++) {
        if ((result=pthread_create(&tid, NULL, producer_thread_run, (void *)((long)(i + 1)))) != 0) {
            return result;
        }
    }

    for (i=0; i<consumer_threads; i++) {
        if ((result=pthread_create(&tid, NULL, consumer_thread_run, (void *)((long)(i + 1)))) != 0) {
            return result;
        }
    }

    return 0;
}

int main(int argc, char *argv[])
{
    const int alloc_elements_once = 8 * 1024;
    int elements_limit;
    struct sigaction act;
    int result;
    int qps;
    int64_t total_loop_count;
    int64_t start_time;
    int64_t end_time;
    int64_t time_used;
    char time_buff[32];

    start_time = get_current_time_ms();

    srand(time(NULL));
    log_init();
    g_log_context.log_level = LOG_DEBUG;

    memset(&act, 0, sizeof(act));
    sigemptyset(&act.sa_mask);
    act.sa_handler = sigQuitHandler;
    if(sigaction(SIGINT, &act, NULL) < 0 ||
            sigaction(SIGTERM, &act, NULL) < 0 ||
            sigaction(SIGQUIT, &act, NULL) < 0)
    {
        logCrit("file: "__FILE__", line: %d, " \
                "call sigaction fail, errno: %d, error info: %s", \
                __LINE__, errno, STRERROR(errno));
        logCrit("exit abnormally!\n");
        return errno;
    }

    if (argc > 1) {
        if (strcasecmp(argv[1], "MvN") == 0) {
            queue_type = FC_LOCKFREE_QUEUE_TYPE_MvN;
        } else if (strcasecmp(argv[1], "Mv1") == 0) {
            queue_type = FC_LOCKFREE_QUEUE_TYPE_Mv1;
        } else if (strcasecmp(argv[1], "1vN") == 0) {
            queue_type = FC_LOCKFREE_QUEUE_TYPE_1vN;
        } else if (strcasecmp(argv[1], "1v1") == 0) {
            queue_type = FC_LOCKFREE_QUEUE_TYPE_1v1;
        } else {
            fprintf(stderr, "invalid queue type: %s\n", argv[1]);
            return EINVAL;
        }

        if (argc > 2 && strcasecmp(argv[2], "lock") == 0) {
            use_lock = true;
        }
    }

    printf("sizeof(FCLockFreeQueue): %d\n", (int)sizeof(FCLockFreeQueue));
    printf("%s by %s\n", fc_lockfree_queue_get_type_caption(queue_type),
            use_lock ? "mutex lock" : "lock free");

    fast_mblock_manager_init();

    elements_limit = 4 * alloc_elements_once;
    if ((result=fast_mblock_init_ex1(&record_allocator,
                    "my_record", sizeof(MyRecord),
                    alloc_elements_once, elements_limit,
                    NULL, NULL, true)) != 0)
    {
        return result;
    }
    if (elements_limit > 0) {
        fast_mblock_set_need_wait(&record_allocator,
                true, (bool *)&g_continue_flag);
    }

    if (use_lock) {
        if ((result=fc_queue_init(&lock_queue, (long)(
                            &((MyRecord *)NULL)->next))) != 0)
        {
            return result;
        }
    } else {
        if ((result=fc_lockfree_queue_init_ex(&free_queue,
                        queue_type, elements_limit)) != 0)
        {
            return result;
        }
    }

    if ((result=start_threads()) != 0) {
        return result;
    }

    printf("producer_threads: %d, loop_count per producer thread: %d, "
            "consumer_threads: %d, loop_count per consumer thread: %d\n",
            producer_threads, producer_loop_count,
            consumer_threads, consumer_loop_count);

    while (g_continue_flag && FC_ATOMIC_GET(running_threads) > 0) {
        fc_sleep_ms(1);
    }

    end_time = get_current_time_ms();
    time_used = end_time - start_time;
    long_to_comma_str(time_used, time_buff);

    fast_mblock_manager_stat_print(false);

    if (g_continue_flag) {
        total_loop_count = producer_loop_count * producer_threads;
        qps =  total_loop_count * 1000LL / time_used;
        printf("%s count: %"PRId64", time used: %s ms, QPS: %d\n",
                use_lock ? "mutex lock" : "lock free", total_loop_count, time_buff, qps);
        return 0;
    } else {
        return EINTR;
    }
}
