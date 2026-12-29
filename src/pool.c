#include "tld.h"
#include <pthread.h>
#include <stdatomic.h>

#define MAX_WORKERS 8

typedef void (*PoolFn)(void *arg, size_t idx);

static pthread_t workers[MAX_WORKERS];
static int nworkers;
static int pool_started;
static pthread_mutex_t pm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv_start = PTHREAD_COND_INITIALIZER;
static pthread_cond_t cv_done = PTHREAD_COND_INITIALIZER;
static _Atomic size_t next_task;
static size_t task_count;
static PoolFn cur_fn;
static void *cur_arg;
static uint64_t generation;
static int active_workers;
static int shutting_down;

static void *worker_main(void *unused) {
    (void)unused;
    uint64_t seen = 0;
    for (;;) {
        pthread_mutex_lock(&pm);
        while (generation == seen && !shutting_down)
            pthread_cond_wait(&cv_start, &pm);
        if (shutting_down) {
            pthread_mutex_unlock(&pm);
            return NULL;
        }
        seen = generation;
        PoolFn fn = cur_fn;
        void *arg = cur_arg;
        size_t n = task_count;
        pthread_mutex_unlock(&pm);
        for (;;) {
            size_t i = atomic_fetch_add_explicit(&next_task, 1, memory_order_relaxed);
            if (i >= n) break;
            fn(arg, i);
        }
        pthread_mutex_lock(&pm);
        active_workers--;
        if (active_workers == 0) pthread_cond_signal(&cv_done);
        pthread_mutex_unlock(&pm);
    }
}

void pool_init(int nw) {
    if (pool_started) return;
    if (nw < 0) nw = 0;
    if (nw > MAX_WORKERS) nw = MAX_WORKERS;
    nworkers = nw;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    for (int i = 0; i < nworkers; i++) {
        if (pthread_create(&workers[i], &attr, worker_main, NULL) != 0)
            die("cannot create worker thread %d", i);
    }
    pthread_attr_destroy(&attr);
    pool_started = 1;
}

void pool_shutdown(void) {
    if (!pool_started) return;
    pthread_mutex_lock(&pm);
    shutting_down = 1;
    generation++;
    pthread_cond_broadcast(&cv_start);
    pthread_mutex_unlock(&pm);
    for (int i = 0; i < nworkers; i++) pthread_join(workers[i], NULL);
    pool_started = 0;
}

void pool_parallel(PoolFn fn, void *arg, size_t n) {
    if (n == 0) return;
    if (!pool_started || nworkers == 0 || n == 1) {
        for (size_t i = 0; i < n; i++) fn(arg, i);
        return;
    }
    pthread_mutex_lock(&pm);
    cur_fn = fn;
    cur_arg = arg;
    task_count = n;
    atomic_store_explicit(&next_task, 0, memory_order_relaxed);
    active_workers = nworkers;
    generation++;
    pthread_cond_broadcast(&cv_start);
    pthread_mutex_unlock(&pm);
    for (;;) {
        size_t i = atomic_fetch_add_explicit(&next_task, 1, memory_order_relaxed);
        if (i >= n) break;
        fn(arg, i);
    }
    pthread_mutex_lock(&pm);
    while (active_workers > 0) pthread_cond_wait(&cv_done, &pm);
    pthread_mutex_unlock(&pm);
}

int pool_workers(void) { return nworkers + 1; }
