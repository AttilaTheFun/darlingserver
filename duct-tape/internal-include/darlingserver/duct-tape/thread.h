#ifndef _DARLINGSERVER_DUCT_TAPE_THREAD_H_
#define _DARLINGSERVER_DUCT_TAPE_THREAD_H_

#include <kern/thread.h>
#include <darlingserver/duct-tape/locks.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/condvar.h>

#include <sys/event.h>

typedef struct dtape_thread dtape_thread_t;

struct dtape_reserved_region {
	// the kernel-side object the region is for: an out-of-line memory copy or an out-of-line port array
	const void* key;
	uintptr_t address;
	size_t size;
};

struct dtape_opaque_ksyn_waitq_element {
	// more than enough for the actual structure (should be a max of 56 bytes)
	char opaque[64];
};

typedef struct dtape_thread_user_state {
	LIST_ENTRY(dtape_thread_user_state) link;

#if __x86_64__
	x86_thread_state_t thread_state;
	x86_float_state_t float_state;
#elif __aarch64__
	arm_unified_thread_state_t thread_state;
	arm_neon_state64_t float_state;
#endif

	// the exception state of the signal frame, if the guest supplied it
	bool has_exception_state;
	dtape_exception_state_t exception_state;
} dtape_thread_user_state_t;

typedef LIST_HEAD(dtape_thread_user_state_head, dtape_thread_user_state) dtape_thread_user_state_head_t;

// a mach_msg call whose message is held, still intact, because a signal interrupted mapping its out-of-line memory into
// the caller: libsystem_kernel makes the same call again once the signal has been handled, and says so
// (DSERVER_MACH_MSG_RESTARTED). it is known by its buffer, which is in use until the call returns
struct dtape_held_call {
	struct dtape_held_call* next;
	uint64_t address;
	struct ipc_kmsg* kmsg;
	// a message that was dequeued to be received: the port or port set it is from (referenced). the restarted call gets
	// it if it receives from the same one, and sends nothing again
	struct ipc_object* object;
	mach_port_seqno_t seqno;
	// a message whose send failed (`object` is null): the restarted call gives it back and returns `send_result`;
	// `send_restart` is that send's `kobject_restart_requested`
	int send_result;
	bool send_restart;
	// the thread's `reserved_regions` for it
	struct dtape_reserved_region* reserved_regions;
	size_t reserved_region_count;
};

struct dtape_thread {
	void* context;
	// the waits in the queues of mutexes and condition variables that this thread is in, the newest first.
	// only used by the thread itself (whichever of its stacks it's on)
	dtape_mutex_link_t* waits;
	const char* name;
	uintptr_t pthread_handle;
	uintptr_t dispatch_qaddr;
	struct kevent_ctx_s kevent_ctx;
	dtape_thread_user_state_head_t user_states;
	dtape_thread_user_state_t default_state;
	bool processing_signal;
	// (juicebox: crash reports) the Mach exception that became the thread's signal, as XNU's uthread keeps it
	// (uu_exception, uu_code, uu_subcode), for a crash report; 0 for a signal that came from no exception
	int crash_exception;
	int64_t crash_code;
	int64_t crash_subcode;
	// (juicebox: crash reports) while it is held for its crash report: when the waits for the reporter end
	uint64_t crash_deadline;

	// a mach_msg send to a kernel object that fails only because a server-to-client call it needed was interrupted
	// is handed back to the sender to be restarted (see ipc_kobject_server()).
	// set by mach_msg_overwrite_trap() around its send and consumed by the first ipc_kobject_server() call
	bool kobject_restart_allowed;
	// set by ipc_kobject_server() when it handed the request back instead of performing it
	bool kobject_restart_requested;
	// the object of a memory entry whose creation failed after its memory may have been mapped into the task;
	// kept until the thread's next mach_msg send completes, so a restarted request finds it (see mach_make_memory_entry_internal())
	struct dtape_map_shared_descriptor* kept_descriptor;

	// the out-of-line regions of the message this thread is receiving, mapped into its task before the message's
	// copyout starts (see dtape_kmsg_reserve_out_of_line()) and taken by the copyout instead of mapping new ones
	struct dtape_reserved_region* reserved_regions;
	size_t reserved_region_count;
	// set by mach_msg_overwrite_trap() for its receive, with the buffer it is into; consumed by mach_msg_receive_results(),
	// which may then have the call restarted (see there)
	bool receive_restart_allowed;
	uint64_t receive_call_address;
	// the calls of this thread that a signal interrupted and that are to be made again (newest first; one that the
	// signal's handler makes can be interrupted as well). see mach_msg_overwrite_trap()
	struct dtape_held_call* held_calls;
	// set for a receive the task waits for itself when the port's shared queue is empty (mach_msg_sq_receive);
	// dtape_sq_mqueue_receive() then sets `sq_local_wait_result` instead of leaving the mode
	bool sq_local_wait;
	bool sq_local_wait_result;

	bool waiting_suspended;
	// x86Sim (willi/darlingserver#10): set by dtape_thread_dying(), under the task lock: off its task's thread list
	bool off_task_list;
	// set (with the thread locked) when thread_unblock() ends a wait, cleared once the woken thread has picked up its
	// wait result. while it is set, the wait has already been completed (e.g. a receive has been handed its message)
	// and must not be turned into an interruption; see dtape_thread_sigexc_enter()
	bool wakeup_pending;
	// set when a signal arrived while `wakeup_pending` was set: the woken call runs on, but the next interruptible wait
	// it starts before it returns is interrupted at once. cleared then, or once the interrupted call is done
	// (dtape_thread_sigexc_enter2())
	bool interrupt_deferred;
	// held from the TH_WAIT check in thread_block_parameter() until the
	// microthread has been suspended; see thread_block_parameter()
	libsimple_lock_t block_suspend_gate;
	dtape_mutex_t suspension_mutex;

	dtape_condvar_t suspension_condvar;
	// protects suspend_count, `parked_suspended` and `suspension_dying`, and is held from the suspend_count check in
	// dtape_thread_wait_while_user_suspended() until the microthread has been suspended
	libsimple_lock_t suspension_gate;
	// the thread is parked in dtape_thread_wait_while_user_suspended(), and thread_release() has to resume it
	bool parked_suspended;
	// set by dtape_thread_dying(); the thread no longer parks
	bool suspension_dying;

	//
	// uthread stuff for psynch
	//
	struct dtape_opaque_ksyn_waitq_element kwe;
	lck_mtx_t  *uu_mtx;
	uint16_t uu_pri;
	caddr_t uu_wchan;
	int (*uu_continuation)(int);
	const char* uu_wmesg;
	int uu_flag;

	struct thread xnu_thread;
};

__attribute__((always_inline))
static dtape_thread_t* dtape_thread_for_xnu_thread(thread_t xnu_thread) {
	if (!xnu_thread) {
		return NULL;
	}
	return (dtape_thread_t*)((char*)xnu_thread - offsetof(dtape_thread_t, xnu_thread));
};

__attribute__((always_inline))
static dtape_task_t* dtape_task_for_thread(dtape_thread_t* thread) {
	if (!thread) {
		return NULL;
	}
	return dtape_task_for_xnu_task(thread->xnu_thread.task);
};

// gives up the message held for a restarted receive (if any) of a thread that is going away
void dtape_thread_abandon_held_calls(dtape_thread_t* thread);

// waits until the threads of a suspended task have stopped; false if one hasn't after a second
bool dtape_task_wait_still(dtape_task_t* task);

#endif // _DARLINGSERVER_DUCT_TAPE_THREAD_H_
