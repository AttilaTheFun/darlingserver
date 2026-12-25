#ifndef _DARLINGSERVER_DUCT_TAPE_LOCKS_H_
#define _DARLINGSERVER_DUCT_TAPE_LOCKS_H_

#include <stdbool.h>
#include <stdint.h>
#include <sys/queue.h>

#include <libsimple/lock.h>

struct dtape_mutex_head;

/**
 * One wait in the queue of a mutex or a condition variable. It lives on the stack of the wait.
 *
 * It can't be a member of the thread: a thread can have more than one wait at a time. A signal can interrupt a call that
 * waits, and what handles it takes locks of its own before it goes on with the call. And a microthread that impersonates a
 * thread (e.g. for a kqueue channel) can wait while that thread waits as well.
 */
typedef struct dtape_mutex_link {
	// `tqe_prev` is NULL when it isn't in the queue (anymore)
	TAILQ_ENTRY(dtape_mutex_link) link;
	// the context of the thread that really waits (not of one it impersonates)
	void* context;
	libsimple_lock_t* queue_lock;
	struct dtape_mutex_head* queue_head;
	// the next older wait of the same thread
	struct dtape_mutex_link* older;
} dtape_mutex_link_t;

typedef TAILQ_HEAD(dtape_mutex_head, dtape_mutex_link) dtape_mutex_head_t;

typedef struct dtape_mutex {
	volatile uintptr_t dtape_owner;
	libsimple_lock_t dtape_queue_lock;
	dtape_mutex_head_t dtape_queue_head;
} dtape_mutex_t;

typedef struct lck_mtx {
	dtape_mutex_t dtape_mutex;
} lck_mtx_t;

typedef struct lck_spin {
	lck_mtx_t dtape_interlock;
} lck_spin_t;

// adds the current thread to the end of the queue and suspends it. `queue_lock` must be held; it's dropped once the thread
// is suspended, and held again on return. the wait may end without a wakeup, so callers must check what they wait for.
void dtape_wait_in_queue(dtape_mutex_head_t* queue_head, libsimple_lock_t* queue_lock);
// takes the oldest wait out of the queue and resumes its thread; false if there is none. `queue_lock` must be held.
bool dtape_wake_first_in_queue(dtape_mutex_head_t* queue_head);

void dtape_mutex_init(dtape_mutex_t* mutex);
void dtape_mutex_lock(dtape_mutex_t* mutex);
void dtape_mutex_unlock(dtape_mutex_t* mutex);
bool dtape_mutex_try_lock(dtape_mutex_t* mutex);
void dtape_mutex_assert(dtape_mutex_t* mutex, bool should_be_owned);

#endif // _DARLINGSERVER_DUCT_TAPE_LOCKS_H_
