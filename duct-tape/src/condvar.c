#if JUICEBOX_LOCKCHECK
void juicebox_check_no_locks(void);
#endif
#include <darlingserver/duct-tape/condvar.h>
#include <darlingserver/duct-tape/thread.h>
#include <darlingserver/duct-tape/hooks.internal.h>

// an extremely unoptimized (and honestly, half-assed) implementation of condition variables for duct-taped code

void dtape_condvar_init(dtape_condvar_t* condvar) {
	libsimple_lock_init(&condvar->queue_lock);
	TAILQ_INIT(&condvar->queue_head);
};

void dtape_condvar_signal(dtape_condvar_t* condvar, size_t count) {
	libsimple_lock_lock(&condvar->queue_lock);
	while (count > 0 && dtape_wake_first_in_queue(&condvar->queue_head)) {
		--count;
	}
	libsimple_lock_unlock(&condvar->queue_lock);
};

void dtape_condvar_wait(dtape_condvar_t* condvar, dtape_mutex_t* mutex) {
#if JUICEBOX_LOCKCHECK
	juicebox_check_no_locks(); // (a call that can suspend the microthread)
#endif
	libsimple_lock_lock(&condvar->queue_lock);

	// unlocking the mutex here is safe;
	// we can't be signaled until we drop the queue lock,
	// which we only do once we actually suspend ourselves,
	// so there's no chance for us to miss a wakeup here.
	dtape_mutex_unlock(mutex);

	// now let's wait; this also drops the queue lock while we do.
	dtape_wait_in_queue(&condvar->queue_head, &condvar->queue_lock);
	libsimple_lock_unlock(&condvar->queue_lock);

	// we've been awoken; reacquire the mutex
	dtape_mutex_lock(mutex);
};
