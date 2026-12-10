// darlingserver's rule: no native lock across a microthread suspend.
//
// darlingserver runs each call of an Apple process as a microthread, which can be suspended (and later resumed, on
// another worker when there are several) wherever the XNU emulation waits: on its own mutexes, semaphores and
// condition variables. A native lock (std::mutex, std::shared_mutex: pthread locks) held across such a wait stays
// held by a worker that has gone on to other work, and anything that then wants the lock waits for a microthread
// that may need that very thing to run again. With one worker this rarely shows; with several the container's boot
// deadlocked at its first process (docs/per-processor-server.md, step A).
//
// This is the check, as a debug build of darlingserver (install.sh: -DJUICEBOX_LOCKCHECK=ON): the pthread lock calls
// of darlingserver's own code are wrapped at link time and counted per microthread, and every call that can suspend
// one (Thread::suspend; the emulation's dtape_mutex_lock, dtape_semaphore_down[_simple], dtape_condvar_wait) asks
// whether its microthread holds any. If it does, a backtrace goes to /tmp/darlingserver-lockcheck.log (in the
// lease), once for each distinct stack. Symbolize it with addr2line -f -C -e <that darlingserver> <offset - 1>.
#include <execinfo.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

extern "C" void* juicebox_current_microthread(void); // (thread.cpp: the microthread running on this thread, or null)

namespace {

struct Slot {
	void* microthread;
	int held;
};

// (per worker thread: the microthreads it has run that hold a native lock, and how many)
thread_local Slot slots[256];

Slot* slotFor(bool make) {
	void* microthread = juicebox_current_microthread();
	if (!microthread)
		return nullptr;
	Slot* free = nullptr;
	for (auto& slot : slots) {
		if (slot.microthread == microthread)
			return &slot;
		if (!slot.microthread && !free)
			free = &slot;
	}
	if (make && free) {
		free->microthread = microthread;
		free->held = 0;
		return free;
	}
	return nullptr;
}

void taken() {
	if (Slot* slot = slotFor(true))
		slot->held++;
}

void released() {
	if (Slot* slot = slotFor(false)) {
		if (--slot->held <= 0)
			slot->microthread = nullptr;
	}
}

uint64_t reported[4096];
int reportedCount;

} // namespace

extern "C" {

int __real_pthread_mutex_lock(pthread_mutex_t*);
int __real_pthread_mutex_trylock(pthread_mutex_t*);
int __real_pthread_mutex_unlock(pthread_mutex_t*);
int __real_pthread_rwlock_rdlock(pthread_rwlock_t*);
int __real_pthread_rwlock_wrlock(pthread_rwlock_t*);
int __real_pthread_rwlock_tryrdlock(pthread_rwlock_t*);
int __real_pthread_rwlock_trywrlock(pthread_rwlock_t*);
int __real_pthread_rwlock_unlock(pthread_rwlock_t*);

int __wrap_pthread_mutex_lock(pthread_mutex_t* mutex) { int r = __real_pthread_mutex_lock(mutex); if (!r) taken(); return r; }
int __wrap_pthread_mutex_trylock(pthread_mutex_t* mutex) { int r = __real_pthread_mutex_trylock(mutex); if (!r) taken(); return r; }
int __wrap_pthread_mutex_unlock(pthread_mutex_t* mutex) { released(); return __real_pthread_mutex_unlock(mutex); }
int __wrap_pthread_rwlock_rdlock(pthread_rwlock_t* lock) { int r = __real_pthread_rwlock_rdlock(lock); if (!r) taken(); return r; }
int __wrap_pthread_rwlock_wrlock(pthread_rwlock_t* lock) { int r = __real_pthread_rwlock_wrlock(lock); if (!r) taken(); return r; }
int __wrap_pthread_rwlock_tryrdlock(pthread_rwlock_t* lock) { int r = __real_pthread_rwlock_tryrdlock(lock); if (!r) taken(); return r; }
int __wrap_pthread_rwlock_trywrlock(pthread_rwlock_t* lock) { int r = __real_pthread_rwlock_trywrlock(lock); if (!r) taken(); return r; }
int __wrap_pthread_rwlock_unlock(pthread_rwlock_t* lock) { released(); return __real_pthread_rwlock_unlock(lock); }

void juicebox_check_no_locks(void) {
	Slot* slot = slotFor(false);
	if (!slot || slot->held <= 0)
		return;
	void* frames[32];
	int count = backtrace(frames, 32);
	uint64_t hash = 1469598103934665603ull;
	for (int i = 1; i < count && i < 12; i++)
		hash = (hash ^ (uint64_t) frames[i]) * 1099511628211ull;
	for (int i = 0; i < reportedCount; i++)
		if (reported[i] == hash)
			return;
	if (reportedCount < 4096)
		reported[reportedCount++] = hash;
	int fd = open("/tmp/darlingserver-lockcheck.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
	if (fd < 0)
		return;
	char line[96];
	int length = snprintf(line, sizeof(line), "== a microthread can suspend here holding %d native lock(s)\n", slot->held);
	write(fd, line, length);
	backtrace_symbols_fd(frames, count, fd);
	close(fd);
}

} // extern "C"
