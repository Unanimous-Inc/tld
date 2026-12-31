#include "tld.h"
#include <pthread.h>
#include <stdatomic.h>

/* Worker pool contract.  Other phases call pool_parallel() for work whose
   results live in per-index storage, and pool_parallel_ordered() when a
   second stage must see the results in ascending index order regardless of
   thread scheduling or thread count.  pool_init(0) (--no-threads) runs both
   stages inline on the calling thread in index order. */

#define MAX_WORKERS 8
#define MAX_CLAIM 32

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

/* Claim tasks from the shared counter.  The chunk starts at MAX_CLAIM for
   long runs and shrinks as the tail approaches so one expensive task cannot
   strand a worker while keeping the atomic traffic low on large task lists. */
static void run_tasks(PoolFn fn, void *arg, size_t n, int participants) {
    for (;;) {
        size_t cur = atomic_load_explicit(&next_task, memory_order_relaxed);
        if (cur >= n) break;
        size_t rem = n - cur;
        size_t chunk = rem / (size_t)(participants * 2);
        if (chunk < 1) chunk = 1;
        if (chunk > MAX_CLAIM) chunk = MAX_CLAIM;
        size_t base = atomic_fetch_add_explicit(&next_task, chunk, memory_order_relaxed);
        if (base >= n) break;
        size_t end = base + chunk;
        if (end > n) end = n;
        for (size_t i = base; i < end; i++) fn(arg, i);
    }
}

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
        run_tasks(fn, arg, n, nworkers + 1);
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
    pthread_mutex_lock(&pm);
    shutting_down = 0;
    generation = 0;
    active_workers = 0;
    pthread_mutex_unlock(&pm);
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
    nworkers = 0;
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
    run_tasks(fn, arg, n, nworkers + 1);
    pthread_mutex_lock(&pm);
    while (active_workers > 0) pthread_cond_wait(&cv_done, &pm);
    pthread_mutex_unlock(&pm);
}

/* Deterministic ordered loop: fn(arg, idx) runs for every idx in [0, n) and
   finishes before any commit (on the pool when workers exist, inline
   otherwise), then commit(arg, idx) runs for idx = 0..n-1 in ascending order
   on the calling thread.  fn must not depend on commit's mutations, since
   commit always runs after every fn; any state whose order must not depend on
   scheduling belongs in commit. */
void pool_parallel_ordered(PoolFn fn, PoolFn commit, void *arg, size_t n) {
    if (n == 0) return;
    if (!pool_started || nworkers == 0) {
        for (size_t i = 0; i < n; i++) fn(arg, i);
        if (commit)
            for (size_t i = 0; i < n; i++) commit(arg, i);
        return;
    }
    pool_parallel(fn, arg, n);
    if (commit)
        for (size_t i = 0; i < n; i++) commit(arg, i);
}

int pool_workers(void) { return nworkers + 1; }
