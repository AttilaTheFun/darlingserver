#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/thread.h>
#include <darlingserver/duct-tape/hooks.internal.h>
#include <darlingserver/duct-tape/log.h>
#include <darlingserver/duct-tape/psynch.h>
#include <darlingserver/duct-tape/memory.h>

#include <kern/thread.h>
#include <kern/ipc_tt.h>
#include <kern/policy_internal.h>
#include <mach/thread_act.h>
#if defined(__aarch64__)
#include <mach/arm/thread_status.h>
#include <mach/arm/exception.h>
#endif
#include <sys/systm.h>
#include <sys/ux_exception.h>

#include <stdlib.h>

// On ARM64, arm/cpu_data.h defines current_thread() as a macro expanding to
// current_thread_fast(). We need to undef it because Darling defines its own
// current_thread() function and uses dtape_hooks->current_thread().
#ifdef current_thread
#undef current_thread
#endif

#include <rtsig.h>

#define LINUX_ENOSYS 38
#define LINUX_EFAULT 14

#define LINUX_SI_USER 0
#define LINUX_SI_KERNEL 0x80
#define LINUX_TRAP_HWBKPT 4
#define LINUX_SEGV_ACCERR 2
#define LINUX_SEGV_PKUERR 4
#define LINUX_BUS_ADRERR 2
#define LINUX_BUS_OBJERR 3

#define LINUX_SIGSEGV 11
#define LINUX_SIGBUS 7
#define LINUX_SIGILL 4
#define LINUX_SIGFPE 8
#define LINUX_SIGTRAP 5

// stub
uint32_t sched_mach_factor = 0;

// stub
const qos_policy_params_t thread_qos_policy_params;

// stub
int thread_max = CONFIG_THREAD_MAX;

kern_return_t thread_set_state(register thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t state_count);

kern_return_t thread_get_state(thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t* state_count);

thread_t current_thread(void);

dtape_thread_t* dtape_thread_create(dtape_task_t* task, uint64_t nsid, void* context) {
	dtape_thread_t* thread = malloc(sizeof(dtape_thread_t));
	if (!thread) {
		return NULL;
	}

	thread->context = context;
	thread->waits = NULL;
	thread->processing_signal = false;
	thread->crash_exception = 0; // (juicebox: crash reports)
	thread->crash_code = 0;
	thread->crash_subcode = 0;
	thread->crash_deadline = 0;
	thread->kobject_restart_allowed = false;
	thread->kept_descriptor = NULL;
	thread->kobject_restart_requested = false;
	thread->reserved_regions = NULL;
	thread->reserved_region_count = 0;
	thread->receive_restart_allowed = false;
	thread->receive_call_address = 0;
	thread->held_calls = NULL;
	thread->sq_local_wait = false;
	thread->sq_local_wait_result = false;
	thread->name = NULL;
	thread->waiting_suspended = false;
	thread->off_task_list = false; // x86Sim (willi/darlingserver#10)
	thread->wakeup_pending = false;
	thread->interrupt_deferred = false;
	libsimple_lock_init(&thread->block_suspend_gate);
	libsimple_lock_init(&thread->suspension_gate);
	thread->parked_suspended = false;
	thread->suspension_dying = false;
	LIST_INIT(&thread->user_states);
	dtape_mutex_init(&thread->suspension_mutex);
	dtape_condvar_init(&thread->suspension_condvar);
	memset(&thread->xnu_thread, 0, sizeof(thread->xnu_thread));
	memset(&thread->kwe, 0, sizeof(thread->kwe));
	thread->uu_flag = 0;

	memset(&thread->default_state, 0, sizeof(thread->default_state));
	LIST_INSERT_HEAD(&thread->user_states, &thread->default_state, link);

	// this next section uses code adapted from XNU's thread_create_internal() in osfmk/kern/thread.c

	thread->xnu_thread.wait_result = THREAD_WAITING;
	thread->xnu_thread.options = THREAD_ABORTSAFE;
	thread->xnu_thread.state = TH_RUN;

	os_ref_init_count(&thread->xnu_thread.ref_count, NULL, 1);

	thread->xnu_thread.task = &task->xnu_task;

	thread_lock_init(&thread->xnu_thread);
	wake_lock_init(&thread->xnu_thread);

	lck_mtx_init(&thread->xnu_thread.mutex, LCK_GRP_NULL, LCK_ATTR_NULL);

	ipc_thread_init(&thread->xnu_thread, IPC_THREAD_INIT_NONE);

	task_lock(&task->xnu_task);

	task_reference_internal(&task->xnu_task);

	queue_enter(&task->xnu_task.threads, &thread->xnu_thread, thread_t, task_threads);
	task->xnu_task.thread_count++;

	os_atomic_inc(&task->xnu_task.active_thread_count, relaxed);

	thread->xnu_thread.active = true;

	thread->xnu_thread.turnstile = turnstile_alloc();

	// as XNU's thread_create_internal(): a thread of a suspended task starts held. (It has every signal blocked until it
	// has checked in, and stops then.)
	if (task->xnu_task.suspend_count > 0) {
		thread_hold(&thread->xnu_thread);
	}

	task_unlock(&task->xnu_task);

	thread->xnu_thread.thread_id = nsid;

	thread->xnu_thread.map = task->xnu_task.map;

	timer_call_setup(&thread->xnu_thread.wait_timer, thread_timer_expire, &thread->xnu_thread);

	dtape_psynch_thread_init(thread);

	return thread;
};

void dtape_thread_destroy(dtape_thread_t* thread) {
	dtape_log_debug("%llu: thread being destroyed", thread->xnu_thread.thread_id);

	dtape_psynch_thread_destroy(thread);
	dtape_thread_release_kept_descriptor(thread);
	dtape_thread_abandon_held_calls(thread);

	// this next section uses code adapted from XNU's thread_deallocate_complete() in osfmk/kern/thread.c

	ipc_thread_disable(&thread->xnu_thread);
	ipc_thread_terminate(&thread->xnu_thread);

	if (thread->xnu_thread.turnstile) {
		turnstile_deallocate(thread->xnu_thread.turnstile);
	}

	if (IPC_VOUCHER_NULL != thread->xnu_thread.ith_voucher) {
		ipc_voucher_release(thread->xnu_thread.ith_voucher);
	}

	thread_lock(&thread->xnu_thread);

	/*
	 *	Cancel wait timer, and wait for
	 *	concurrent expirations.
	 */
	if (thread->xnu_thread.wait_timer_is_set) {
		thread->xnu_thread.wait_timer_is_set = FALSE;

		if (timer_call_cancel(&thread->xnu_thread.wait_timer)) {
			thread->xnu_thread.wait_timer_active--;
		}
	}

	while (thread->xnu_thread.wait_timer_active > 0);

	// pull the thread from any waitqs it might have been waiting on
	thread->xnu_thread.state |= TH_TERMINATE;
	thread->xnu_thread.state &= ~(TH_UNINT);
	clear_wait_internal(&thread->xnu_thread, THREAD_INTERRUPTED);

	thread_unlock(&thread->xnu_thread);

	lck_mtx_destroy(&thread->xnu_thread.mutex, LCK_GRP_NULL);

	// remove this thread from the task's thread list, unless dtape_thread_dying() has (x86Sim, willi/darlingserver#10)
	task_lock(thread->xnu_thread.task);
	if (!thread->off_task_list) {
		queue_remove(&thread->xnu_thread.task->threads, &thread->xnu_thread, thread_t, task_threads);
		thread->xnu_thread.task->thread_count--;
	}
	task_unlock(thread->xnu_thread.task);

	task_deallocate(thread->xnu_thread.task);

	dtape_hooks->thread_context_dispose(thread->context);

	free(thread);
};

// `state` is changed atomically here and in thread_unblock(), which another OS thread runs while this one enters or
// exits: a plain read-modify-write could undo its update (bringing TH_WAIT back). The thread lock can't be taken here:
// our callers hold the thread's _rwlock, which thread_unblock() takes (to resume us) with the thread lock held.
void dtape_thread_entering(dtape_thread_t* thread) {
	// a running thread is not waiting.
	// TH_UNINT stays: a thread resumed although nobody ended its wait is still on the wait queue and goes back to
	// waiting (see thread_block_parameter()), and that wait must still not be interrupted. ending a wait clears it.
	thread->xnu_thread.state &= ~TH_WAIT;
	thread->xnu_thread.state |= TH_RUN;
	thread->xnu_thread.block_hint = kThreadWaitNone;
};

void dtape_thread_exiting(dtape_thread_t* thread) {
	__atomic_and_fetch(&thread->xnu_thread.state, ~TH_RUN, __ATOMIC_SEQ_CST);
};

void dtape_thread_set_handles(dtape_thread_t* thread, uintptr_t pthread_handle, uintptr_t dispatch_qaddr) {
	thread_lock(&thread->xnu_thread);
	thread->pthread_handle = pthread_handle;
	thread->dispatch_qaddr = dispatch_qaddr;
	thread_unlock(&thread->xnu_thread);
};

dtape_thread_t* dtape_thread_for_port(uint32_t thread_port) {
	thread_t xnu_thread = port_name_to_thread(thread_port, PORT_TO_THREAD_NONE);
	if (!xnu_thread) {
		return NULL;
	}
	// port_name_to_thread returns a reference on the thread upon success.
	// because we cannot take a reference on the duct-taped thread owner,
	// this reference is meaningless. therefore, we drop it.
	// we entrust our caller with the responsibility of ensuring it remains alive.
	thread_deallocate(xnu_thread);
	return dtape_thread_for_xnu_thread(xnu_thread);
};

void* dtape_thread_context(dtape_thread_t* thread) {
	return thread->context;
};

void dtape_thread_set_exception_state(dtape_thread_t* thread, const dtape_exception_state_t* state) {
	thread_lock(&thread->xnu_thread);
	dtape_thread_user_state_t* user_state = LIST_FIRST(&thread->user_states);
	user_state->has_exception_state = state != NULL;
	if (state) {
		user_state->exception_state = *state;
	}
	thread_unlock(&thread->xnu_thread);
};

// The caller's buffers have its build architecture's layout, not the task's under an emulator
// (x86_64 code in an arm64 task); with no conversion, the state is not transferred.
static bool dtape_thread_user_state_matches_task(dtape_task_t* task, dserver_rpc_architecture_t caller_architecture) {
	if (caller_architecture == task->architecture) {
		return true;
	}
	dtape_log_debug("caller architecture %d differs from task architecture %d: thread state transfer skipped", caller_architecture, task->architecture);
	return false;
};

int dtape_thread_load_state_from_user(dtape_thread_t* thread, dserver_rpc_architecture_t caller_architecture, uintptr_t thread_state_address, uintptr_t float_state_address) {
	dtape_task_t* task = dtape_task_for_thread(thread);

	if (!dtape_thread_user_state_matches_task(task, caller_architecture)) {
		return 0;
	}

#if __x86_64__ || __i386__
	if (task->architecture == dserver_rpc_architecture_x86_64) {
		x86_thread_state64_t tstate;
		x86_float_state64_t fstate;

		if (copyin(thread_state_address, &tstate, sizeof(tstate)) || copyin(float_state_address, &fstate, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}

		thread_set_state(current_thread(), x86_THREAD_STATE64, (thread_state_t) &tstate, x86_THREAD_STATE64_COUNT);
		thread_set_state(current_thread(), x86_FLOAT_STATE64, (thread_state_t) &fstate, x86_FLOAT_STATE64_COUNT);
	} else if (task->architecture == dserver_rpc_architecture_i386) {
		x86_thread_state32_t tstate;
		x86_float_state32_t fstate;

		if (copyin(thread_state_address, &tstate, sizeof(tstate)) || copyin(float_state_address, &fstate, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}

		thread_set_state(current_thread(), x86_THREAD_STATE32, (thread_state_t) &tstate, x86_THREAD_STATE32_COUNT);
		thread_set_state(current_thread(), x86_FLOAT_STATE32, (thread_state_t) &fstate, x86_FLOAT_STATE32_COUNT);
	} else
#endif
#if __aarch64__
	if (task->architecture == dserver_rpc_architecture_arm64) {
		arm_thread_state64_t tstate;
		arm_neon_state64_t fstate;

		if (copyin(thread_state_address, &tstate, sizeof(tstate)) || copyin(float_state_address, &fstate, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}

		thread_set_state(current_thread(), ARM_THREAD_STATE64, (thread_state_t) &tstate, ARM_THREAD_STATE64_COUNT);
		thread_set_state(current_thread(), ARM_NEON_STATE64, (thread_state_t) &fstate, ARM_NEON_STATE64_COUNT);
	} else
#endif
	{
		dtape_log_error("dtape_thread_load_state_from_user() unimplemented for architecture: %d", task->architecture);
		return -LINUX_ENOSYS;
	}

	return 0;
};

int dtape_thread_save_state_to_user(dtape_thread_t* thread, dserver_rpc_architecture_t caller_architecture, uintptr_t thread_state_address, uintptr_t float_state_address) {
	dtape_task_t* task = dtape_task_for_thread(thread);

	if (!dtape_thread_user_state_matches_task(task, caller_architecture)) {
		return 0;
	}

#if __x86_64__ || __i386__
	if (task->architecture == dserver_rpc_architecture_x86_64) {
		x86_thread_state64_t tstate;
		x86_float_state64_t fstate;
		mach_msg_type_number_t count;

		count = x86_THREAD_STATE64_COUNT;
		thread_get_state(current_thread(), x86_THREAD_STATE64, (thread_state_t) &tstate, &count);

		count = x86_FLOAT_STATE64_COUNT;
		thread_get_state(current_thread(), x86_FLOAT_STATE64, (thread_state_t) &fstate, &count);

		if (copyout(&tstate, thread_state_address, sizeof(tstate)) || copyout(&fstate, float_state_address, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}
	} else if (task->architecture == dserver_rpc_architecture_i386) {
		x86_thread_state32_t tstate;
		x86_float_state32_t fstate;
		mach_msg_type_number_t count;

		count = x86_THREAD_STATE32_COUNT;
		thread_get_state(current_thread(), x86_THREAD_STATE32, (thread_state_t) &tstate, &count);

		count = x86_FLOAT_STATE32_COUNT;
		thread_get_state(current_thread(), x86_FLOAT_STATE32, (thread_state_t) &fstate, &count);

		if (copyout(&tstate, thread_state_address, sizeof(tstate)) || copyout(&fstate, float_state_address, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}
	} else
#endif
#if __aarch64__
	if (task->architecture == dserver_rpc_architecture_arm64) {
		arm_thread_state64_t tstate;
		arm_neon_state64_t fstate;
		mach_msg_type_number_t count;

		count = ARM_THREAD_STATE64_COUNT;
		thread_get_state(current_thread(), ARM_THREAD_STATE64, (thread_state_t) &tstate, &count);

		count = ARM_NEON_STATE64_COUNT;
		thread_get_state(current_thread(), ARM_NEON_STATE64, (thread_state_t) &fstate, &count);

		if (copyout(&tstate, thread_state_address, sizeof(tstate)) || copyout(&fstate, float_state_address, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}
	} else
#endif
	{
		dtape_log_error("dtape_thread_save_state_to_user() unimplemented for architecture: %d", task->architecture);
		return -LINUX_ENOSYS;
	}

	return 0;
};

void dtape_thread_process_signal(dtape_thread_t* thread, int bsd_signal_number, int linux_signal_number, int code, uintptr_t signal_address) {
	mach_exception_data_type_t codes[EXCEPTION_CODE_MAX] = { 0, 0 };
	dtape_task_t* task = dtape_task_for_thread(thread);

	// (juicebox: crash reports) a signal of its own; handle_ux_exception() records the exception it came from
	thread->crash_exception = 0;
	thread->crash_code = 0;
	thread->crash_subcode = 0;

	// the thread's user state has been captured and it parks before it returns to user code if it is suspended
	// (dtape_thread_wait_while_user_suspended()), so thread_wait() need not wait for it; see there
	dtape_mutex_lock(&thread->suspension_mutex);
	thread->processing_signal = true;
	dtape_mutex_unlock(&thread->suspension_mutex);
	dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);

	if (code == LINUX_SI_USER) {
		if (task->has_sigexc) {
			codes[0] = EXC_SOFT_SIGNAL;
			codes[1] = bsd_signal_number;
			bsd_exception(EXC_SOFTWARE, codes, 2);
		} else {
			dtape_hooks->thread_set_pending_signal(thread->context, bsd_signal_number);
		}

		goto out;
	}

	int mach_exception = 0;
	switch (linux_signal_number) {
		// as in XNU's page fault handling, the code is the reason the access failed and the subcode its address;
		// ux_exception() then gives SIGSEGV for KERN_INVALID_ADDRESS and SIGBUS for the others, as macOS does
		case LINUX_SIGSEGV:
			mach_exception = EXC_BAD_ACCESS;
			if (code == LINUX_SEGV_ACCERR || code == LINUX_SEGV_PKUERR) {
				codes[0] = KERN_PROTECTION_FAILURE;
			} else {
				codes[0] = KERN_INVALID_ADDRESS;
			}
			codes[1] = signal_address;
			break;
		case LINUX_SIGBUS:
			mach_exception = EXC_BAD_ACCESS;
			if (code == LINUX_BUS_ADRERR || code == LINUX_BUS_OBJERR) {
				// e.g. a file mapping accessed past the end of the file
				codes[0] = KERN_MEMORY_ERROR;
				codes[1] = signal_address;
			} else {
#if defined(__aarch64__)
				codes[0] = EXC_ARM_DA_ALIGN;
#else
				codes[0] = EXC_I386_ALIGNFLT;
#endif
			}
			break;
		case LINUX_SIGILL:
			mach_exception = EXC_BAD_INSTRUCTION;
#if defined(__aarch64__)
			codes[0] = EXC_ARM_UNDEFINED;
#else
			codes[0] = EXC_I386_INVOP;
#endif
			break;
		case LINUX_SIGFPE:
			mach_exception = EXC_ARITHMETIC;
			codes[0] = code;
			break;
		case LINUX_SIGTRAP:
			mach_exception = EXC_BREAKPOINT;
#if defined(__aarch64__)
			codes[0] = EXC_ARM_BREAKPOINT;
			codes[1] = signal_address; // a breakpoint's PC, as XNU gives it; 0 for a single step
#else
			codes[0] = (code == LINUX_SI_KERNEL) ? EXC_I386_BPT : EXC_I386_SGL;
#endif

			if (code == LINUX_TRAP_HWBKPT) {
#if 0
				codes[1] = thread->triggered_watchpoint_address;
#else
				dtape_stub("LINUX_TRAP_HWBKPT");
				codes[1] = 0;
#endif
			}
			break;
		/*
		case LINUX_SIGSYS:
			mach_exception = EXC_SOFTWARE;
			if (codes[0] == 0)
				codes[0] = EXC_UNIX_BAD_SYSCALL;
		case LINUX_SIGPIPE:
			mach_exception = EXC_SOFTWARE;
			if (codes[0] == 0)
				codes[0] = EXC_UNIX_BAD_PIPE;
		case LINUX_SIGABRT:
			mach_exception = EXC_SOFTWARE;
			if (codes[0] == 0)
				codes[0] = EXC_UNIX_ABORT;
		*/
		default:
			if (task->has_sigexc) {
				if (codes[0] == 0)
					codes[0] = EXC_SOFT_SIGNAL;
				codes[1] = bsd_signal_number;
				bsd_exception(EXC_SOFTWARE, codes, 2);
			} else {
				dtape_hooks->thread_set_pending_signal(thread->context, bsd_signal_number);
			}
			goto out;
	}

	dtape_log_debug("calling exception_triage_thread(%d, [%lld, %lld])", mach_exception, codes[0], codes[1]);

	exception_triage_thread(mach_exception, codes, EXCEPTION_CODE_MAX, &thread->xnu_thread);

	dtape_log_debug("exception_triage_thread returned");

out:
	dtape_mutex_lock(&thread->suspension_mutex);
	thread->processing_signal = false;
	dtape_mutex_unlock(&thread->suspension_mutex);
};

// (juicebox: crash reports) dtape_thread_crash_notify(): the crash information as XNU's populate_corpse_crashinfo()
// writes it (bsd/kern/kern_exit.c; types from osfmk/kern/kcdata.h): each item a 16-byte header (type, size padded to
// 16, flags: the padding | KCDATA_FLAGS_STRUCT_HAS_PADDING), between a crash-info begin and a buffer end
#define JB_KCDATA_BEGIN_CRASHINFO 0xDEADF157u
#define JB_KCDATA_BUFFER_END 0xF19158EDu
#define JB_KCDATA_HAS_PADDING 0x80u

static void crash_kc_put(uint8_t* buf, size_t cap, size_t* used, uint32_t type, const void* data, uint32_t size, uint64_t flags) {
	uint32_t padded = (size + 15) & ~15u;
	if (*used + 16 + padded > cap)
		return;
	uint8_t* item = buf + *used;
	memcpy(item, &type, 4);
	memcpy(item + 4, &padded, 4);
	memcpy(item + 8, &flags, 8);
	memset(item + 16, 0, padded);
	if (size > 0)
		memcpy(item + 16, data, size);
	*used += 16 + padded;
}

static void crash_kc_item(uint8_t* buf, size_t cap, size_t* used, uint32_t type, const void* data, uint32_t size) {
	crash_kc_put(buf, cap, used, type, data, size, (((size + 15) & ~15u) - size) | JB_KCDATA_HAS_PADDING);
}

// the send rights to a task's ports (control, read, inspect, name): those the reporter takes, it gives back when done
static unsigned int crash_task_send_rights(task_t task) {
	unsigned int rights = 0;
	for (int flavor = 0; flavor < TASK_SELF_PORT_COUNT; flavor++) {
		ipc_port_t port = task->itk_task_ports[flavor];
		if (IP_VALID(port))
			rights += port->ip_srights;
	}
	return rights;
}

// The time the crashing thread may wait for its reporter, as a deadline (absolute time) on the thread itself: the
// kernel's wait for the reporter's reply (mach_msg_rpc_from_kernel()) takes what is left of it as its receive timeout,
// and so do the waits here. (It was a thread_call that aborted the thread; with crashes coming in bursts its workers
// came and went, and darlingserver died now and then, of three different faults, only with crash reports on.)
mach_msg_timeout_t dtape_thread_rpc_timeout(thread_t xthread) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	if (thread == NULL || thread->crash_deadline == 0)
		return 0;
	uint64_t now = mach_absolute_time();
	if (now >= thread->crash_deadline)
		return 1;
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(thread->crash_deadline - now, &ns);
	return (mach_msg_timeout_t) (ns / 1000000 + 1);
}

static bool crash_deadline_passed(dtape_thread_t* thread) {
	return mach_absolute_time() >= thread->crash_deadline;
}

int dtape_thread_crash_notify(dtape_thread_t* thread, int bsd_signal, const dtape_crashinfo_t* info, uint32_t timeout_seconds) {
	thread_t xthread = &thread->xnu_thread;
	dtape_task_t* task = dtape_task_for_thread(thread);
	if (xthread != current_thread())
		return 0;

	// as proc_prepareexit(): what the crash reporter finds in code[0] (signal, exception type, the code's low 20 bits)
	mach_exception_data_type_t code[EXCEPTION_CODE_MAX];
	code[0] = ((bsd_signal & 0xff) << 24) | ((thread->crash_exception & 0x0f) << 20) | ((int) thread->crash_code & 0xfffff);
	code[1] = thread->crash_subcode;

	// the thread's state, as for a signal (dtape_thread_process_signal()): captured, so thread_get_state() answers it
	dtape_mutex_lock(&thread->suspension_mutex);
	thread->processing_signal = true;
	dtape_mutex_unlock(&thread->suspension_mutex);
	dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);
	// held, as a corpse's thread is stopped: a suspension asked for meanwhile (the reporter's sampler suspends every
	// thread it reads, this one too) is counted, not sent as the signal that stops a running thread, which reached the
	// thread in the middle of this call, a signal handler inside a signal handler
	libsimple_lock_lock(&thread->suspension_gate);
	xthread->suspend_count++;
	libsimple_lock_unlock(&thread->suspension_gate);

	clock_interval_to_deadline(timeout_seconds, NSEC_PER_SEC, &thread->crash_deadline);

	// the process's other threads held, as a corpse's are, each with its registers as it stopped (thread_suspend
	// waits for that): the reporter unwinds every thread, and from a running thread's stale registers its unwinder
	// went round for minutes (measured). They aren't let go: the process dies next.
	task_t xtask = xthread->task;
	thread_t held[256];
	int nheld = 0;
	thread_t other;
	task_lock(xtask);
	queue_iterate(&xtask->threads, other, thread_t, task_threads) {
		if (other != xthread && nheld < 256) {
			thread_reference(other);
			held[nheld++] = other;
		}
	}
	task_unlock(xtask);
	for (int i = 0; i < nheld && !crash_deadline_passed(thread); i++)
		thread_suspend(held[i]);

	int result = 0;
	unsigned int rights_before = crash_task_send_rights(xtask);
	kern_return_t kr = exception_triage_thread(EXC_CRASH, code, EXCEPTION_CODE_MAX, xthread);
	if (kr == KERN_SUCCESS) {
		result = 1;
	} else if (!crash_deadline_passed(thread)) {
		// the corpse's crash information (populate_corpse_crashinfo()), for task_map_corpse_info()
		size_t cap = 4096, used = 0;
		uint8_t* buf = malloc(cap);
		if (buf != NULL) {
			uint64_t threadid = xthread->thread_id;
			int32_t responsible = info->pid;
			struct {
				uint8_t uuid[16];
				uint64_t uniqueid, puniqueid, reserve2, reserve3, reserve4;
			} __attribute__((packed)) uniq = { .uniqueid = info->unique_id, .puniqueid = info->parent_unique_id };
			struct { int64_t sec, usec; } start = { info->start_sec, info->start_usec };
			uint64_t user_stack = 0;
			memcpy(uniq.uuid, info->uuid, 16);
			crash_kc_put(buf, cap, &used, JB_KCDATA_BEGIN_CRASHINFO, NULL, 0, JB_KCDATA_HAS_PADDING);
			crash_kc_item(buf, cap, &used, 0x80E /* EXCEPTION_CODES */, code, sizeof(code));
			crash_kc_item(buf, cap, &used, 0x805 /* PID */, &info->pid, 4);
			crash_kc_item(buf, cap, &used, 0x806 /* PPID */, &info->ppid, 4);
			crash_kc_item(buf, cap, &used, 0x81A /* CRASHED_THREADID */, &threadid, 8);
			crash_kc_item(buf, cap, &used, 0x802 /* BSDINFOWITHUNIQID */, &uniq, sizeof(uniq));
			crash_kc_item(buf, cap, &used, 0x810 /* PROC_CSFLAGS */, &info->cs_flags, 4);
			crash_kc_item(buf, cap, &used, 0x809 /* PROC_NAME */, info->name, sizeof(info->name));
			crash_kc_item(buf, cap, &used, 0x80B /* PROC_STARTTIME */, &start, sizeof(start));
			crash_kc_item(buf, cap, &used, 0x80C /* USERSTACK */, &user_stack, 8);
			crash_kc_item(buf, cap, &used, 0x80D /* ARGSLEN */, &info->argslen, 4);
			crash_kc_item(buf, cap, &used, 0x814 /* PROC_ARGC */, &info->argc, 4);
			crash_kc_item(buf, cap, &used, 0x80F /* PROC_PATH */, info->path, sizeof(info->path));
			crash_kc_item(buf, cap, &used, 0x815 /* PROC_FLAGS */, &info->proc_flags, 4);
			crash_kc_item(buf, cap, &used, 0x812 /* UID */, &info->uid, 4);
			crash_kc_item(buf, cap, &used, 0x813 /* GID */, &info->gid, 4);
			crash_kc_item(buf, cap, &used, 0x816 /* CPUTYPE */, &info->cpu_type, 4);
			crash_kc_item(buf, cap, &used, 0x818 /* RESPONSIBLE_PID */, &responsible, 4);
			struct {
				uint32_t ers_namespace;
				uint64_t ers_code;
				uint64_t ers_flags;
			} __attribute__((packed)) reason = { 2 /* OS_REASON_SIGNAL */, (uint64_t) bsd_signal, 0 };
			crash_kc_item(buf, cap, &used, 0x1001 /* EXIT_REASON_SNAPSHOT */, &reason, sizeof(reason));
			crash_kc_put(buf, cap, &used, JB_KCDATA_BUFFER_END, NULL, 0, 0);
			void* old = task->corpse_info;
			task->corpse_info_size = used;
			task->corpse_info = buf;
			free(old);
		}
		// task_deliver_crash_notification()
		mach_exception_data_type_t notify[EXCEPTION_CODE_MAX] = { EXC_CRASH, 0 };
		kr = exception_triage_thread(EXC_CORPSE_NOTIFY, notify, EXCEPTION_CODE_MAX, xthread);
		result = (kr == KERN_SUCCESS) ? 1 : 0;
		// XNU keeps a corpse until the last send right to its task port is gone (task_deliver_crash_notification arms
		// a no-senders request on it): ReportCrash answers once it has handed the crash to ReportCrashService, which
		// reads the corpse after that (measured: let go at the answer, the process was gone under the service, whose
		// unwinder then went round for a minute and more). So the process is held until the rights others took are
		// given back, or the time is up.
		while (result == 1 && !crash_deadline_passed(thread) && crash_task_send_rights(xtask) > rights_before) {
			assert_wait_timeout((event_t) &thread->crash_deadline, THREAD_ABORTSAFE, 100, 1000 * NSEC_PER_USEC);
			thread_block(THREAD_CONTINUE_NULL);
		}
		dtape_log_debug("crash report: pid %d signal %d: EXC_CORPSE_NOTIFY answered %d", info->pid, bsd_signal, kr);
	}
	for (int i = 0; i < nheld; i++)
		thread_deallocate(held[i]);
	if (crash_deadline_passed(thread) && result != 1)
		result = 2;
	thread->crash_deadline = 0;

	libsimple_lock_lock(&thread->suspension_gate);
	xthread->suspend_count--;
	libsimple_lock_unlock(&thread->suspension_gate);
	dtape_mutex_lock(&thread->suspension_mutex);
	thread->processing_signal = false;
	dtape_mutex_unlock(&thread->suspension_mutex);
	return result;
}

extern int ux_exception(int exception, mach_exception_code_t code, mach_exception_subcode_t subcode);

kern_return_t handle_ux_exception(thread_t xthread, int exception, mach_exception_code_t code, mach_exception_subcode_t subcode) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);

	// translate exception and code to signal type
	int ux_signal = ux_exception(exception, code, subcode);
	thread->crash_exception = exception; // (juicebox: crash reports)
	thread->crash_code = code;
	thread->crash_subcode = subcode;

	if (thread->processing_signal) {
		dtape_hooks->thread_set_pending_signal(thread->context, ux_signal);
	} else {
		// x86Sim: was dtape_stub_unsafe: an exception message sent to the kernel's (ux) handler for a thread that is
		// not in signal processing aborted the server. The signal is not introduced into the thread (not
		// implemented); the exception is dropped with a warning, as for an exception with no handler.
		dtape_log_warning("handle_ux_exception: dropping signal %d (exception %d) for a thread outside signal processing", ux_signal, exception);
	}

	return KERN_SUCCESS;
};

void dtape_thread_wait_while_user_suspended(dtape_thread_t* thread) {
	if (&thread->xnu_thread != current_thread()) {
		panic("Cannot wait with non-current thread");
	}

	// TODO: we need to somehow detect when the thread has a signal pending.
	//
	//       we can check `/proc/<pid>/task/<tid>/status` and look at `SigPnd`,
	//       but this would require us checking periodically (i.e. polling).
	//       not terrible, but not ideal. additionally, we wouldn't do this for ALL threads,
	//       only threads currently blocked here, so it's not so bad.
	//
	//       we could also use SA_NODEFER and immediately have the process notify us.
	//       this requires a lot more work to implement properly, however.
	//       but, it does mean that we avoid polling.
	//
	//       another possible approach is to take advantage of a strange epoll and signalfd interaction described here: https://stackoverflow.com/a/29751604/6620880
	//       essentially, we send a thread our epoll descriptor along with some data (for us to identify the new context) and have it register a signalfd for itself.
	//       when the thread receives a signal, our epoll context will be notified.
	//       unfortunately, this has downsides either way it's done:
	//         1. we can register the signalfd at the start of each thread, which saves us the delay of doing it on every signal,
	//            but this means each thread will use yet another descriptor (in addition to their individual RPC sockets).
	//         2. we can register the signalfd only when we receive a signal, since we only need to check for pending signals during sigprocess,
	//            but this means signal processing incurs an additional delay.

	for (;;) {
		libsimple_lock_lock(&thread->suspension_gate);
		bool park = thread->xnu_thread.suspend_count > 0 && !thread->suspension_dying;
		libsimple_lock_unlock(&thread->suspension_gate);
		if (!park) {
			break;
		}

		dtape_log_debug("sigexc: going to sleep");

		// (whoever waits for this thread's S2C handler may be the one that is to resume it)
		dtape_hooks->current_thread_take_s2c_in_call();

		dtape_mutex_lock(&thread->suspension_mutex);
		thread->waiting_suspended = true;
		dtape_mutex_unlock(&thread->suspension_mutex);
		dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);

		// a release or the thread's death between a check and our suspension would find nothing to resume.
		// both take the gate, which is held from the final check until we are suspended (the server unlocks it then)
		libsimple_lock_lock(&thread->suspension_gate);
		park = thread->xnu_thread.suspend_count > 0 && !thread->suspension_dying;
		if (park) {
			thread->parked_suspended = true;
			thread->xnu_thread.wait_result = THREAD_WAITING;
			dtape_hooks->thread_suspend(thread->context, NULL, NULL, &thread->suspension_gate);
			libsimple_lock_lock(&thread->suspension_gate);
			thread->parked_suspended = false;
		}
		bool dying = thread->suspension_dying;
		libsimple_lock_unlock(&thread->suspension_gate);

		dtape_log_debug("sigexc: woken up");

		dtape_mutex_lock(&thread->suspension_mutex);
		thread->waiting_suspended = false;
		dtape_mutex_unlock(&thread->suspension_mutex);
		dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);

		if (!park || dying) {
			break;
		}
	}
};

void dtape_thread_retain(dtape_thread_t* thread) {
	thread_reference(&thread->xnu_thread);
};

void dtape_thread_release(dtape_thread_t* thread) {
	thread_deallocate(&thread->xnu_thread);
};

// thread locked
//
// A wait that ends before its timer fires must cancel the timer. Otherwise the timer stays armed, fires later during an
// unrelated wait of the same thread, and ends that one with THREAD_TIMED_OUT: an untimed receive returns
// MACH_RCV_TIMED_OUT, and the server's own untimed semaphore waits (e.g. for an S2C reply) don't expect a timeout at all.
static void dtape_thread_cancel_wait_timer_locked(thread_t xthread) {
	if (xthread->wait_timer_is_set) {
		if (timer_call_cancel(&xthread->wait_timer)) {
			xthread->wait_timer_active--;
		}
		xthread->wait_timer_is_set = FALSE;
	}
};

void dtape_thread_sigexc_enter(dtape_thread_t* thread) {
	thread_lock(&thread->xnu_thread);
	// a wait that has already been ended by a wakeup keeps its result, as XNU's clear_wait() leaves a thread that is
	// no longer waiting alone. the waker may already have completed the operation for this thread (e.g. handed a
	// receive its message); reporting the wait as interrupted would lose that (the caller would receive again and
	// wait for a reply that has already been taken off the queue).
	// the call still has to return for the signal to be handled, so interrupt the next wait it starts instead
	// (as before, one wait is interrupted per signal).
	if (thread->wakeup_pending) {
		thread->interrupt_deferred = true;
	} else {
		// with TH_WAIT cleared, clear_wait_internal() only takes the thread off its wait queue (thread_unblock() isn't
		// called), so cancel the timer of a timed wait here
		dtape_thread_cancel_wait_timer_locked(&thread->xnu_thread);
		thread->xnu_thread.state &= ~(TH_UNINT | TH_WAIT);
		thread->xnu_thread.wait_result = THREAD_INTERRUPTED;
		clear_wait_internal(&thread->xnu_thread, THREAD_INTERRUPTED);
	}
	thread_unlock(&thread->xnu_thread);
};

void dtape_thread_sigexc_enter2(dtape_thread_t* thread) {
	dtape_thread_user_state_t* new_user_state = malloc(sizeof(dtape_thread_user_state_t));
	if (!new_user_state) {
		panic("ran out of memory");
	}

	memset(new_user_state, 0, sizeof(*new_user_state));

	thread_lock(&thread->xnu_thread);
	// the interrupted call is done; waits in the signal handler's own calls are not interrupted
	thread->interrupt_deferred = false;
	LIST_INSERT_HEAD(&thread->user_states, new_user_state, link);
	thread_unlock(&thread->xnu_thread);
};

void dtape_thread_sigexc_exit(dtape_thread_t* thread) {
	dtape_thread_user_state_t* user_state = NULL;

	thread_lock(&thread->xnu_thread);
	user_state = LIST_FIRST(&thread->user_states);
	if (user_state == NULL || user_state == &thread->default_state) {
		// (juicebox: crash reports; patch-crash.py) no signal frame to leave: an exit without its enter
		thread_unlock(&thread->xnu_thread);
		dtape_log_error("interrupt exit with no signal frame: thread %llu of pid %d (left alone)",
			(unsigned long long) thread->xnu_thread.thread_id, dtape_task_for_thread(thread)->saved_pid);
		return;
	}
	LIST_REMOVE(user_state, link);
	thread_unlock(&thread->xnu_thread);

	free(user_state);
};

void dtape_thread_dying(dtape_thread_t* thread) {
	// a thread that has not parked yet sees this and doesn't (see dtape_thread_wait_while_user_suspended());
	// one that has is resumed by the caller
	libsimple_lock_lock(&thread->suspension_gate);
	thread->suspension_dying = true;
	thread_lock(&thread->xnu_thread);
	// see dtape_thread_sigexc_enter()
	dtape_thread_cancel_wait_timer_locked(&thread->xnu_thread);
	thread->xnu_thread.state &= ~(TH_UNINT | TH_WAIT);
	thread->xnu_thread.state |= TH_TERMINATE;
	thread->xnu_thread.wait_result = THREAD_INTERRUPTED;
	clear_wait_internal(&thread->xnu_thread, THREAD_INTERRUPTED);
	thread_unlock(&thread->xnu_thread);
	libsimple_lock_unlock(&thread->suspension_gate);

	// a thread that waits in thread_wait() for this one to stop needn't anymore. taking the mutex makes sure that it has
	// either seen `suspension_dying` or is in the queue
	dtape_mutex_lock(&thread->suspension_mutex);
	dtape_mutex_unlock(&thread->suspension_mutex);
	dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);

	// x86Sim (willi/darlingserver#10): off its task's thread list, as XNU's thread_terminate_daemon() takes a terminated
	// thread: task_threads() no longer lists it. A dead thread kept until its process dies is released later, and
	// dtape_thread_destroy() then leaves the list alone.
	task_lock(thread->xnu_thread.task);
	if (!thread->off_task_list) {
		queue_remove(&thread->xnu_thread.task->threads, &thread->xnu_thread, thread_t, task_threads);
		thread->xnu_thread.task->thread_count--;
		thread->off_task_list = true;
	}
	task_unlock(thread->xnu_thread.task);
};

thread_t current_thread(void) {
	dtape_thread_t* thread = dtape_hooks->current_thread();
	return thread ? &thread->xnu_thread : NULL;
};

void (thread_reference)(thread_t thread) {
	os_ref_retain(&thread->ref_count);
};

void thread_deallocate(thread_t xthread) {
	// x86Sim: a null thread is a no-op, as in XNU (see task_deallocate)
	if (xthread == THREAD_NULL) {
		return;
	}
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	if (os_ref_release(&xthread->ref_count) > 0) {
		return;
	}
	dtape_thread_destroy(thread);
};

void thread_deallocate_safe(thread_t thread) {
	return thread_deallocate(thread);
};

static void thread_continuation_callback(void* context) {
	dtape_thread_t* thread = context;
	thread_continue_t continuation;
	void* parameter;
	wait_result_t wait_result;

	thread_lock(&thread->xnu_thread);
	continuation = thread->xnu_thread.continuation;
	thread->xnu_thread.continuation = NULL;

	parameter = thread->xnu_thread.parameter;
	thread->xnu_thread.parameter = NULL;

	wait_result = thread->xnu_thread.wait_result;

	if (wait_result == THREAD_WAITING) {
		// resumed although nobody ended the wait (see thread_block_parameter()); keep waiting
		thread->xnu_thread.state |= TH_WAIT;
		thread_unlock(&thread->xnu_thread);
		thread_block_parameter(continuation, parameter);
		__builtin_unreachable();
	}

	thread->wakeup_pending = false;
	thread_unlock(&thread->xnu_thread);

	continuation(parameter, wait_result);

	thread_terminate_self();
};

wait_result_t thread_block_parameter(thread_continue_t continuation, void* parameter) {
	dtape_thread_t* thread = dtape_hooks->current_thread();
	wait_result_t wait_result;

again:
	thread_lock(&thread->xnu_thread);

	thread->xnu_thread.continuation = continuation;
	thread->xnu_thread.parameter = parameter;

	bool waiting = thread->xnu_thread.state & TH_WAIT;

	// a thread_unblock() from another OS thread after we unlock but before we've suspended would find us not suspended
	// yet, and its resume would do nothing: we'd sleep through our wakeup. So take the wake lock, which thread_unblock()
	// resumes under, before unlocking, and have the suspension release it once we're suspended.
	if (waiting) {
		libsimple_lock_lock(&thread->block_suspend_gate);
	}

	thread_unlock(&thread->xnu_thread);

	if (waiting) {
		dtape_hooks->thread_suspend(thread->context, continuation ? thread_continuation_callback : NULL, thread, &thread->block_suspend_gate);
	}

	thread_lock(&thread->xnu_thread);
	wait_result = thread->xnu_thread.wait_result;

	if (waiting && wait_result == THREAD_WAITING) {
		// we were resumed although nobody ended the wait: a wakeup (thread_unblock() resumes the microthread) can be
		// left over from an earlier wait that a signal interrupted, and it resumes whatever wait the thread is in
		// when it runs. we're still on the wait queue, so just keep waiting (the next run clears TH_WAIT again).
		thread->xnu_thread.state |= TH_WAIT;
		thread_unlock(&thread->xnu_thread);
		goto again;
	}

	thread->wakeup_pending = false;
	thread_unlock(&thread->xnu_thread);

	if (continuation) {
		// TODO: we should add a thread hook to jump to a continuation without suspending
		continuation(parameter, wait_result);
		__builtin_unreachable();
	}

	return wait_result;
};

wait_result_t thread_block(thread_continue_t continuation) {
	return thread_block_parameter(continuation, NULL);
};

// thread locked
boolean_t thread_unblock(thread_t xthread, wait_result_t wresult) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);

	// wait until a thread that is about to suspend itself has finished doing so
	libsimple_lock_lock(&thread->block_suspend_gate);

	thread->xnu_thread.wait_result = wresult;
	thread->wakeup_pending = true;

	// Cancel any pending wait timer, like XNU's thread_unblock() does.
	dtape_thread_cancel_wait_timer_locked(&thread->xnu_thread);

	// like XNU, the thread is no longer waiting. this matters when the wakeup
	// comes before the thread reaches thread_block(): it must not suspend then.
	thread->xnu_thread.state &= ~(TH_WAIT | TH_UNINT);
	thread->xnu_thread.state |= TH_RUN;

	dtape_hooks->thread_resume(thread->context);

	libsimple_lock_unlock(&thread->block_suspend_gate);
	return TRUE;
};

// thread locked
kern_return_t thread_go(thread_t thread, wait_result_t wresult, waitq_options_t option) {
	return thread_unblock(thread, wresult) ? KERN_SUCCESS : KERN_FAILURE;
};

wait_result_t thread_mark_wait_locked(thread_t thread, wait_interrupt_t interruptible_orig) {
	// the abort handling is adapted from XNU's thread_mark_wait_locked() in osfmk/kern/sched_prim.c
	wait_interrupt_t interruptible = interruptible_orig & TH_OPT_INTMASK;
	boolean_t at_safe_point = (interruptible == THREAD_ABORTSAFE);

	// a new wait begins; any earlier wakeup has been consumed
	dtape_thread_t* dthread = dtape_thread_for_xnu_thread(thread);
	dthread->wakeup_pending = false;

	// a call that a signal arrived for after it had been woken up (see dtape_thread_sigexc_enter()) must not block again
	if (dthread->interrupt_deferred && interruptible != THREAD_UNINT) {
		dthread->interrupt_deferred = false;
		thread->pending_block_hint = kThreadWaitNone;
		return thread->wait_result = THREAD_INTERRUPTED;
	}

	if (interruptible == THREAD_UNINT ||
	    !(thread->sched_flags & TH_SFLAG_ABORT) ||
	    (!at_safe_point && (thread->sched_flags & TH_SFLAG_ABORTSAFELY))) {
		// TH_UNINT keeps clear_wait_internal(THREAD_INTERRUPTED) (e.g. from thread_abort()) from ending the wait
		thread->state = (interruptible == THREAD_UNINT) ? (TH_WAIT | TH_UNINT) : TH_WAIT;
		thread->at_safe_point = at_safe_point;
		thread->wait_result = THREAD_WAITING;
		thread->block_hint = thread->pending_block_hint;
		thread->pending_block_hint = kThreadWaitNone;
		return THREAD_WAITING;
	}

	if (thread->sched_flags & TH_SFLAG_ABORTSAFELY) {
		thread->sched_flags &= ~TH_SFLAG_ABORTED_MASK;
	}
	thread->pending_block_hint = kThreadWaitNone;
	return thread->wait_result = THREAD_INTERRUPTED;
};

kern_return_t thread_terminate(thread_t xthread) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	if (xthread->task != kernel_task && xthread == current_thread()) {
		// (juicebox: crash reports; patch-crash.py) a thread ending itself: XNU's call never returns, and the
		// thread runs no more. Here it waits in this call until its process ends (an interrupt's handling goes on
		// meanwhile, as for any long wait); the Linux thread can only be ended from inside itself.
		dtape_log_debug("thread_terminate of the calling thread %llu: it waits for its process's end",
			(unsigned long long) xthread->thread_id);
		while (!thread->suspension_dying) {
			assert_wait((event_t) &thread->suspension_dying, THREAD_INTERRUPTIBLE);
			thread_block(THREAD_CONTINUE_NULL);
		}
		return KERN_TERMINATED;
	}
	if (xthread->task != kernel_task) {
		// (juicebox: crash reports; patch-crash.py) the hook ends kernel threads only, and threw for this one
		bool held = thread->crash_deadline != 0;
		dtape_log_error("thread_terminate of thread %llu of pid %d: %s", (unsigned long long) xthread->thread_id,
			dtape_task_for_thread(thread)->saved_pid, held ? "held for its crash report, it dies next" : "not supported");
		return held ? KERN_SUCCESS : KERN_NOT_SUPPORTED;
	}
	dtape_hooks->thread_terminate(thread->context);
	return KERN_SUCCESS;
};

void thread_terminate_self(void) {
	thread_terminate(current_thread());
};

void thread_sched_call(thread_t thread, sched_call_t call) {
	thread->sched_call = call;
};

kern_return_t kernel_thread_create(thread_continue_t continuation, void* parameter, integer_t priority, thread_t* new_thread) {
	dtape_thread_t* thread = dtape_hooks->thread_create_kernel();
	if (!thread) {
		return KERN_FAILURE;
	}

	thread_reference(&thread->xnu_thread);
	*new_thread = &thread->xnu_thread;

	thread->xnu_thread.continuation = continuation;
	thread->xnu_thread.parameter = parameter;
	thread->xnu_thread.state = TH_WAIT | TH_UNINT;

	dtape_hooks->thread_setup(thread->context, thread_continuation_callback, thread);

	return KERN_SUCCESS;
};

void thread_set_thread_name(thread_t xthread, const char* name) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	thread->name = name;
};

__attribute__((noreturn))
void thread_syscall_return(kern_return_t ret) {
	dtape_hooks->current_thread_syscall_return(ret);
	__builtin_unreachable();
};

kern_return_t
thread_set_state(
    register thread_t       thread,
    int                     flavor,
    thread_state_t          state,
    mach_msg_type_number_t  state_count)
{
	dtape_thread_t* dthread = dtape_thread_for_xnu_thread(thread);
	dtape_task_t* dtask = dtape_task_for_thread(dthread);
	dtape_thread_user_state_t* user_state = LIST_FIRST(&dthread->user_states);

#if __x86_64__ || __i386__
	if (dtask->architecture == dserver_rpc_architecture_x86_64 || dtask->architecture == dserver_rpc_architecture_i386) {
		switch (flavor)
		{
			case x86_THREAD_STATE:
			{
				x86_thread_state_t* s = (x86_thread_state_t*) state;

				if (state_count < x86_THREAD_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (s->tsh.flavor == x86_THREAD_STATE32)
				{
					if (dtask->architecture == dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->tsh.count;
					state = (thread_state_t) &s->uts.ts32;
				}
				else if (s->tsh.flavor == x86_THREAD_STATE64)
				{
					if (dtask->architecture != dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->tsh.count;
					state = (thread_state_t) &s->uts.ts64;
				}
				else
					return KERN_INVALID_ARGUMENT;

				flavor = s->tsh.flavor;
				break;
			}
			case x86_FLOAT_STATE:
			{
				x86_float_state_t* s = (x86_float_state_t*) state;

				if (state_count < x86_FLOAT_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (s->fsh.flavor == x86_FLOAT_STATE32)
				{
					if (dtask->architecture == dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->fsh.count;
					state = (thread_state_t) &s->ufs.fs32;
				}
				else if (s->fsh.flavor == x86_FLOAT_STATE64)
				{
					if (dtask->architecture != dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->fsh.count;
					state = (thread_state_t) &s->ufs.fs64;
				}
				else
					return KERN_INVALID_ARGUMENT;

				flavor = s->fsh.flavor;
				break;
			}
			case x86_DEBUG_STATE:
			{
				x86_debug_state_t* s = (x86_debug_state_t*) state;

				if (state_count < x86_DEBUG_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (s->dsh.flavor == x86_DEBUG_STATE32)
				{
					if (dtask->architecture == dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->dsh.count;
					state = (thread_state_t) &s->uds.ds32;
				}
				else if (s->dsh.flavor == x86_DEBUG_STATE64)
				{
					if (dtask->architecture != dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->dsh.count;
					state = (thread_state_t) &s->uds.ds64;
				}
				else
					return KERN_INVALID_ARGUMENT;

				flavor = s->dsh.flavor;
				break;
			}
		}

		switch (flavor)
		{
			case x86_THREAD_STATE32:
			{
				if (state_count < x86_THREAD_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_thread_state32_t* s = (x86_thread_state32_t*) state;

				memcpy(&user_state->thread_state.uts.ts32, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case x86_THREAD_STATE64:
			{
				if (state_count < x86_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_thread_state64_t* s = (x86_thread_state64_t*) state;

				// printf("Saving RIP 0x%lx, FLG 0x%lx\n", s->rip, s->rflags);

				memcpy(&user_state->thread_state.uts.ts64, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case x86_FLOAT_STATE32:
			{
				if (state_count < x86_FLOAT_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_float_state32_t* s = (x86_float_state32_t*) state;

				memcpy(&user_state->float_state.ufs.fs32, s, sizeof(*s));
				return KERN_SUCCESS;
			}

			case x86_FLOAT_STATE64:
			{
				if (state_count < x86_FLOAT_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_float_state64_t* s = (x86_float_state64_t*) state;

				memcpy(&user_state->float_state.ufs.fs64, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case x86_DEBUG_STATE32:
			{
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;
				const x86_debug_state32_t* s = (x86_debug_state32_t*) state;
				x86_debug_state64_t s64;

				s64.dr0 = s->dr0;
				s64.dr1 = s->dr1;
				s64.dr2 = s->dr2;
				s64.dr3 = s->dr3;
				s64.dr4 = s->dr4;
				s64.dr5 = s->dr5;
				s64.dr6 = s->dr6;
				s64.dr7 = s->dr7;

				return thread_set_state(thread, x86_DEBUG_STATE64, (thread_state_t) &s64,
						x86_DEBUG_STATE64_COUNT);
			}
			case x86_DEBUG_STATE64:
			{
#if 0
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_debug_state64_t* s = (x86_debug_state64_t*) state;

				struct thread_struct *lthread = &ltask->thread;
				int i;

				for (i = 0; i < 4; i++)
				{
					__uint64_t addr = (&s->dr0)[i];

					if (lthread->ptrace_bps[i] != NULL)
					{
						struct perf_event* pevent = lthread->ptrace_bps[i];
						struct perf_event_attr attr = pevent->attr;

						if (s->dr7 & (1 << (2*i)))
						{
							// Possibly modify an existing watchpoint
							fill_breakpoint(&attr, s->dr7, i);
							attr.bp_addr = addr;

							if (memcmp(&attr, &pevent->attr, sizeof(attr)) == 0)
								continue; // no change
						}
						else
						{
							// Disable the watchpoint
							if (attr.disabled)
								continue; // already disabled

							attr.disabled = true;
						}

						modify_user_hw_breakpoint(pevent, &attr);
					}
					else if (s->dr7 & (1 << (2*i)))
					{
						// Create a new watchpoint
						struct perf_event_attr attr;
						struct perf_event* pevent;

						fill_breakpoint(&attr, s->dr7, i);
						attr.bp_addr = addr;

						pevent = register_user_hw_breakpoint(&attr, watchpoint_callback, NULL, ltask);
						lthread->ptrace_bps[i] = pevent;
					}
				}

				return KERN_SUCCESS;
#else
				// TODO
				dtape_stub("debug state");
				return KERN_NOT_SUPPORTED;
#endif
			}
			default:
				return KERN_INVALID_ARGUMENT;
		}
	}
#endif
#if __aarch64__
	if (dtask->architecture == dserver_rpc_architecture_arm64) {
		switch (flavor)
		{
			case ARM_THREAD_STATE64:
			{
				if (state_count < ARM_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				const arm_thread_state64_t* s = (arm_thread_state64_t*) state;

				memcpy(&user_state->thread_state.ts_64, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case ARM_NEON_STATE64:
			{
				if (state_count < ARM_NEON_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				const arm_neon_state64_t* s = (arm_neon_state64_t*) state;

				memcpy(&user_state->float_state, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case ARM_THREAD_STATE:
			{
				// Unified thread state: its header, then the 64-bit state (XNU's machine_thread_set_state)
				// (juicebox: crash reports; it was read as the bare state: patch-crash.py)
				const arm_unified_thread_state_t* unified = (const arm_unified_thread_state_t*) state;
				if (state_count < ARM_UNIFIED_THREAD_STATE_COUNT || unified->ash.flavor != ARM_THREAD_STATE64
						|| unified->ash.count != ARM_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				memcpy(&user_state->thread_state.ts_64, &unified->ts_64, sizeof(unified->ts_64));
				return KERN_SUCCESS;
			}
			case ARM_DEBUG_STATE64:
			{
				if (state_count < ARM_DEBUG_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				// No hardware debug registers can be installed yet. Restoring an
				// inactive state is valid; retain an explicit error for active ones.
				const unsigned char* bytes = (const unsigned char*) state;
				for (size_t i = 0; i < sizeof(arm_debug_state64_t); ++i)
					if (bytes[i] != 0)
						return KERN_NOT_SUPPORTED;
				return KERN_SUCCESS;
			}
			default:
				return KERN_INVALID_ARGUMENT;
		}
	}
#endif
	return KERN_FAILURE;
}

kern_return_t
thread_get_state_internal(
    register thread_t       thread,
    int                     flavor,
    thread_state_t          state,          /* pointer to OUT array */
    mach_msg_type_number_t  *state_count,   /*IN/OUT*/
    boolean_t               to_user)
{
	dtape_thread_t* dthread = dtape_thread_for_xnu_thread(thread);
	dtape_task_t* dtask = dtape_task_for_thread(dthread);
	dtape_thread_user_state_t* user_state = LIST_FIRST(&dthread->user_states);

	// to_user is used to indicate whether to perform any necessary conversions from kernel to user thread state representations
	// it currently only does something on ARM64 when the authenticated pointers (`ptrauth_calls`) feature is enabled,
	// so i think it's safe to say we can ignore it in Darling (even when we get ARM support)

#if __x86_64__ || __i386__
	if (dtask->architecture == dserver_rpc_architecture_x86_64 || dtask->architecture == dserver_rpc_architecture_i386) {
		switch (flavor)
		{
			// The following flavors automatically select 32 or 64-bit state
			// based on process type.
			case x86_THREAD_STATE:
			{
				x86_thread_state_t* s = (x86_thread_state_t*) state;

				if (*state_count < x86_THREAD_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
				{
					s->tsh.flavor = flavor = x86_THREAD_STATE64;
					s->tsh.count = x86_THREAD_STATE64_COUNT;
					state = (thread_state_t) &s->uts.ts64;
				}
				else
				{
					s->tsh.flavor = flavor = x86_THREAD_STATE32;
					s->tsh.count = x86_THREAD_STATE32_COUNT;
					state = (thread_state_t) &s->uts.ts32;
				}
				*state_count = x86_THREAD_STATE_COUNT;
				state_count = &s->tsh.count;

				break;
			}
			case x86_FLOAT_STATE:
			{
				x86_float_state_t* s = (x86_float_state_t*) state;

				if (*state_count < x86_FLOAT_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (dtask->architecture == dserver_rpc_architecture_x86_64)
				{
					s->fsh.flavor = flavor = x86_FLOAT_STATE64;
					s->fsh.count = x86_FLOAT_STATE64_COUNT;
					state = (thread_state_t) &s->ufs.fs64;
				}
				else
				{
					s->fsh.flavor = flavor = x86_FLOAT_STATE32;
					s->fsh.count = x86_FLOAT_STATE32_COUNT;
					state = (thread_state_t) &s->ufs.fs32;
				}
				*state_count = x86_FLOAT_STATE_COUNT;
				state_count = &s->fsh.count;
				break;
			}
			case x86_DEBUG_STATE:
			{
				x86_debug_state_t* s = (x86_debug_state_t*) state;

				if (*state_count < x86_DEBUG_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (dtask->architecture == dserver_rpc_architecture_x86_64)
				{
					s->dsh.flavor = flavor = x86_DEBUG_STATE64;
					s->dsh.count = x86_DEBUG_STATE64_COUNT;
					state = (thread_state_t) &s->uds.ds64;
				}
				else
				{
					s->dsh.flavor = flavor = x86_DEBUG_STATE32;
					s->dsh.count = x86_DEBUG_STATE32_COUNT;
					state = (thread_state_t) &s->uds.ds32;
				}
				*state_count = x86_DEBUG_STATE_COUNT;
				state_count = &s->dsh.count;
				break;
			}
		}

		switch (flavor)
		{
			case x86_THREAD_STATE32:
			{
				if (*state_count < x86_THREAD_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				x86_thread_state32_t* s = (x86_thread_state32_t*) state;

				*state_count = x86_THREAD_STATE32_COUNT;

				memcpy(s, &user_state->thread_state.uts.ts32, sizeof(*s));

				return KERN_SUCCESS;
			}
			case x86_FLOAT_STATE32:
			{
				if (*state_count < x86_FLOAT_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				x86_float_state32_t* s = (x86_float_state32_t*) state;

				*state_count = x86_FLOAT_STATE32_COUNT;
				memcpy(s, &user_state->float_state.ufs.fs32, sizeof(*s));

				return KERN_SUCCESS;
			}
			case x86_FLOAT_STATE64: // these two are practically identical
			{
				if (*state_count < x86_FLOAT_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				x86_float_state64_t* s = (x86_float_state64_t*) state;

				*state_count = x86_FLOAT_STATE64_COUNT;
				memcpy(s, &user_state->float_state.ufs.fs64, sizeof(*s));

				return KERN_SUCCESS;
			}
			case x86_THREAD_STATE64:
			{
				if (*state_count < x86_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				x86_thread_state64_t* s = (x86_thread_state64_t*) state;
				*state_count = x86_THREAD_STATE64_COUNT;

				memcpy(s, &user_state->thread_state.uts.ts64, sizeof(*s));

				// printf("Returning RIP 0x%x\n", s->rip);

				return KERN_SUCCESS;
			}
			case x86_DEBUG_STATE32:
			{
				if (*state_count < x86_DEBUG_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				// Hardware debug registers cannot be set (thread_set_state for this flavor is not supported),
				// so none is ever armed: report them as cleared.
				x86_debug_state32_t* s = (x86_debug_state32_t*) state;
				*state_count = x86_DEBUG_STATE32_COUNT;
				memset(s, 0, sizeof(*s));

				return KERN_SUCCESS;
			}
			case x86_EXCEPTION_STATE:
			{
				x86_exception_state_t* s = (x86_exception_state_t*) state;

				if (*state_count < x86_EXCEPTION_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				memset(s, 0, sizeof(*s));
				mach_msg_type_number_t count = x86_EXCEPTION_STATE64_COUNT;
				kern_return_t kr = thread_get_state_internal(thread, x86_EXCEPTION_STATE64, (thread_state_t) &s->ues.es64, &count, to_user);
				if (kr != KERN_SUCCESS)
					return kr;

				s->esh.flavor = x86_EXCEPTION_STATE64;
				s->esh.count = x86_EXCEPTION_STATE64_COUNT;
				*state_count = x86_EXCEPTION_STATE_COUNT;
				return KERN_SUCCESS;
			}
			case x86_EXCEPTION_STATE64:
			{
				if (*state_count < x86_EXCEPTION_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				// the thread's signal frame can end (and its user state be freed) meanwhile
				thread_lock(thread);
				dtape_thread_user_state_t* current = LIST_FIRST(&dthread->user_states);
				bool has_exception_state = current->has_exception_state;
				dtape_exception_state_t exception_state = current->exception_state;
				thread_unlock(thread);

				// known only for signal frames whose state libsystem_kernel supplies
				if (!has_exception_state)
					return KERN_INVALID_ARGUMENT;

				x86_exception_state64_t* s = (x86_exception_state64_t*) state;
				*state_count = x86_EXCEPTION_STATE64_COUNT;
				memset(s, 0, sizeof(*s));
				s->trapno = exception_state.trapno;
				s->err = exception_state.err;
				s->faultvaddr = exception_state.fault_address;

				return KERN_SUCCESS;
			}
			case x86_DEBUG_STATE64:
			{
				if (*state_count < x86_DEBUG_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				// see x86_DEBUG_STATE32
				x86_debug_state64_t* s = (x86_debug_state64_t*) state;
				*state_count = x86_DEBUG_STATE64_COUNT;
				memset(s, 0, sizeof(*s));

				return KERN_SUCCESS;
			}
			default:
				return KERN_INVALID_ARGUMENT;
		}
	}
#endif
#if __aarch64__
	if (dtask->architecture == dserver_rpc_architecture_arm64) {
		switch (flavor)
		{
			case ARM_THREAD_STATE64:
			{
				if (*state_count < ARM_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				arm_thread_state64_t* s = (arm_thread_state64_t*) state;
				*state_count = ARM_THREAD_STATE64_COUNT;

				memcpy(s, &user_state->thread_state.ts_64, sizeof(*s));

				return KERN_SUCCESS;
			}
			case ARM_NEON_STATE64:
			{
				if (*state_count < ARM_NEON_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				arm_neon_state64_t* s = (arm_neon_state64_t*) state;
				*state_count = ARM_NEON_STATE64_COUNT;

				memcpy(s, &user_state->float_state, sizeof(*s));

				return KERN_SUCCESS;
			}
			case ARM_THREAD_STATE:
			{
				// Unified thread state: its header, then the 64-bit state (XNU's machine_thread_get_state)
				// (juicebox: crash reports; it was given as the bare state: patch-crash.py)
				arm_unified_thread_state_t* unified = (arm_unified_thread_state_t*) state;
				if (*state_count < ARM_UNIFIED_THREAD_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				unified->ash.flavor = ARM_THREAD_STATE64;
				unified->ash.count = ARM_THREAD_STATE64_COUNT;
				*state_count = ARM_UNIFIED_THREAD_STATE_COUNT;
				memcpy(&unified->ts_64, &user_state->thread_state.ts_64, sizeof(unified->ts_64));

				return KERN_SUCCESS;
			}
			case ARM_PAGEIN_STATE:
			{
				// (juicebox: crash reports) no page-in fails here (XNU: the thread's t_pagein_error)
				if (*state_count < ARM_PAGEIN_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;
				memset(state, 0, ARM_PAGEIN_STATE_COUNT * sizeof(uint32_t));
				*state_count = ARM_PAGEIN_STATE_COUNT;
				return KERN_SUCCESS;
			}
			case ARM_EXCEPTION_STATE64:
			{
				// (juicebox: crash reports) the fault of the thread's signal frame, as for x86_EXCEPTION_STATE64
				if (*state_count < ARM_EXCEPTION_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				thread_lock(thread);
				dtape_thread_user_state_t* current = LIST_FIRST(&dthread->user_states);
				bool has_exception_state = current->has_exception_state;
				dtape_exception_state_t exception_state = current->exception_state;
				thread_unlock(thread);
				if (!has_exception_state)
					return KERN_INVALID_ARGUMENT;
				// { far, esr, exception }
				uint64_t far = exception_state.fault_address;
				uint32_t esr = exception_state.err, exception = 0;
				memcpy((char*) state, &far, 8);
				memcpy((char*) state + 8, &esr, 4);
				memcpy((char*) state + 12, &exception, 4);
				*state_count = ARM_EXCEPTION_STATE64_COUNT;
				return KERN_SUCCESS;
			}
			case ARM_DEBUG_STATE64:
			{
				if (*state_count < ARM_DEBUG_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				// XNU returns a zero debug state for threads with no DebugData.
				// Darling currently cannot install active ARM64 debug registers.
				memset(state, 0, sizeof(arm_debug_state64_t));
				*state_count = ARM_DEBUG_STATE64_COUNT;
				return KERN_SUCCESS;
			}
			default:
				return KERN_INVALID_ARGUMENT;
		}
	}
#endif
	return KERN_FAILURE;
}

kern_return_t
thread_get_state(
	thread_t                thread,
	int                     flavor,
	thread_state_t          state, /* pointer to OUT array */
	mach_msg_type_number_t  *state_count) /*IN/OUT*/
{
	return thread_get_state_internal(thread, flavor, state, state_count, FALSE);
}

thread_qos_t thread_get_requested_qos(thread_t thread, int* relpri) {
	dtape_stub_safe();
	*relpri = 0;
	return THREAD_QOS_DEFAULT;
};

thread_qos_t thread_user_promotion_qos_for_pri(int priority) {
	dtape_stub_safe();
	return THREAD_QOS_DEFAULT;
};

void thread_guard_violation(thread_t thread, mach_exception_data_type_t code, mach_exception_data_type_t subcode, boolean_t fatal) {
	dtape_stub();
};

void thread_port_with_flavor_notify(mach_msg_header_t* msg) {
	dtape_stub();
};

boolean_t thread_recompute_kernel_promotion_locked(thread_t thread) {
	dtape_stub_safe();
	return FALSE;
};

boolean_t thread_recompute_user_promotion_locked(thread_t thread) {
	dtape_stub_safe();
	return FALSE;
};

void thread_set_pending_block_hint(thread_t thread, block_hint_t block_hint) {
	thread->pending_block_hint = block_hint;
};

kern_return_t thread_set_state_from_user(thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t state_count) {
	return thread_set_state(thread, flavor, state, state_count);
};

void thread_set_eager_preempt(thread_t thread) {
	dtape_stub_safe();
};

void sched_thread_promote_reason(thread_t thread, uint32_t reason, uintptr_t trace_obj) {
	dtape_stub_safe();
};

void sched_thread_unpromote_reason(thread_t thread, uint32_t reason, uintptr_t trace_obj) {
	dtape_stub_safe();
};

void thread_poll_yield(thread_t self) {
	dtape_stub_safe();
};

kern_return_t act_get_state_to_user(thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t* count) {
	// x86Sim: guest-reachable through MIG; was dtape_stub_unsafe (a guest call aborted darlingserver and every process).
	// As XNU: thread_get_state_to_user() for another thread.
	if (thread == current_thread()) {
		return KERN_INVALID_ARGUMENT;
	}
	return thread_get_state_to_user(thread, flavor, state, count);
};

kern_return_t act_set_state_from_user(thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t count) {
	// x86Sim: guest-reachable through MIG; was dtape_stub_unsafe (a guest call aborted darlingserver and every process).
	// As XNU: thread_set_state_from_user() for another thread.
	if (thread == current_thread()) {
		return KERN_INVALID_ARGUMENT;
	}
	return thread_set_state_from_user(thread, flavor, state, count);
};

kern_return_t thread_abort(thread_t thread) {
	// adapted from XNU's thread_abort() and act_abort() in osfmk/kern/thread_act.c.
	// like thread_abort_safely(), this only interrupts waits inside darlingserver; a wait the thread makes
	// itself (e.g. a sleep, which is a Linux nanosleep in libsystem_kernel) continues.
	kern_return_t result = KERN_SUCCESS;

	if (thread == THREAD_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_lock(thread);
	if (!thread->active) {
		result = KERN_TERMINATED;
	} else {
		// an abort that is already pending becomes a full one
		thread->sched_flags |= TH_SFLAG_ABORT;
		thread->sched_flags &= ~TH_SFLAG_ABORTSAFELY;
		// AST_APC makes waits that retry after an interruption give up instead (e.g. the wait for an
		// exception handler's reply in mach_msg_rpc_from_kernel()). thread_abort_safely() doesn't set it,
		// so a promoted safe abort needs it too.
		thread_ast_set(thread, AST_APC);
		clear_wait_internal(thread, THREAD_INTERRUPTED);
	}
	thread_unlock(thread);

	return result;
};

kern_return_t thread_abort_safely(thread_t thread) {
	// this only interrupts waits inside darlingserver;
	// in the LKM, we used to call `kick_process` here
	// (which would presumably interrupt any syscalls).
	// to replicate that, we'd probably have to use another
	// real-time signal with SA_RESTART off.
	//
	// the rest is adapted from XNU's thread_abort_safely() in osfmk/kern/thread_act.c
	thread_lock(thread);
	if (!thread->at_safe_point || clear_wait_internal(thread, THREAD_INTERRUPTED) != KERN_SUCCESS) {
		if (!(thread->sched_flags & TH_SFLAG_ABORT)) {
			thread->sched_flags |= TH_SFLAG_ABORTED_MASK;
		}
	}
	thread_unlock(thread);
	return KERN_SUCCESS;
};

void dtape_thread_returning_to_user(dtape_thread_t* thread) {
	thread_t xthread = &thread->xnu_thread;

	// in XNU, an abort that did not interrupt a wait only lasts until the thread returns to user space,
	// where thread_apc_ast() clears it. our threads "return to user space" when a call replies.
	// (an abort set while the thread was already in user space instead lasts until its next call replies;
	// that covers the window between libsystem_kernel's TSD check and the call that starts the wait.)
	if (!(xthread->sched_flags & TH_SFLAG_ABORTED_MASK)) {
		return;
	}

	thread_lock(xthread);
	xthread->sched_flags &= ~TH_SFLAG_ABORTED_MASK;
	thread_ast_clear(xthread, AST_APC);
	thread_unlock(xthread);
};

kern_return_t thread_convert_thread_state(thread_t thread, int direction, thread_state_flavor_t flavor, thread_state_t in_state, mach_msg_type_number_t in_state_count, thread_state_t out_state, mach_msg_type_number_t* out_state_count) {
	// x86Sim: guest-reachable through MIG; was dtape_stub_unsafe (a guest call aborted darlingserver and every process).
	// XNU's checks; on x86 the state needs no conversion between threads (no pointer authentication).
	if (direction != THREAD_CONVERT_THREAD_STATE_TO_SELF && direction != THREAD_CONVERT_THREAD_STATE_FROM_SELF) {
		return KERN_INVALID_ARGUMENT;
	}
	if (thread == THREAD_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	if (in_state_count > *out_state_count) {
		return KERN_INSUFFICIENT_BUFFER_SIZE;
	}
	memcpy(out_state, in_state, in_state_count * sizeof(uint32_t));
	*out_state_count = in_state_count;
	return KERN_SUCCESS;
};

kern_return_t thread_create_from_user(task_t task, thread_t* new_thread) {
	// x86Sim: guest-reachable through MIG; was dtape_stub_unsafe (a guest call aborted darlingserver and every process).
	// Threads are Linux threads the process makes itself (bsdthread_create); one cannot be made from outside.
	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t thread_create_running_from_user(task_t task, int flavor, thread_state_t new_state, mach_msg_type_number_t new_state_count, thread_t* new_thread) {
	// x86Sim: guest-reachable through MIG; was dtape_stub_unsafe (a guest call aborted darlingserver and every process).
	// Threads are Linux threads the process makes itself (bsdthread_create); one cannot be made from outside.
	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t thread_depress_abort_from_user(thread_t thread) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t thread_info(thread_t xthread, thread_flavor_t flavor, thread_info_t thread_info_out, mach_msg_type_number_t* thread_info_count) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);

	switch (flavor) {
		case THREAD_IDENTIFIER_INFO: {
			if (*thread_info_count < THREAD_IDENTIFIER_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			*thread_info_count = THREAD_IDENTIFIER_INFO_COUNT;

			thread_identifier_info_t info = (thread_identifier_info_t)thread_info_out;

			thread_lock(xthread);

			info->thread_id = xthread->thread_id;
			info->thread_handle = thread->pthread_handle;
			info->dispatch_qaddr = thread->dispatch_qaddr;

			thread_unlock(xthread);

			return KERN_SUCCESS;
		};

		case THREAD_BASIC_INFO: {
			if (*thread_info_count < THREAD_BASIC_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			*thread_info_count = THREAD_BASIC_INFO_COUNT;

			thread_basic_info_t info = (thread_basic_info_t) thread_info_out;
			dtape_thread_state_t thread_state = -1;

			thread_lock(xthread);

			// sleep_time is not tracked: it stays 0
			info->cpu_usage = 0;
			info->flags = 0;
			// scheduled by Linux: a time-shared thread to XNU, as thread_policy_get() and the extended info say
			info->policy = POLICY_TIMESHARE;
			info->sleep_time = 0;
			// x86Sim issue #17: a thread that has already exited reads 0 (the Linux times below are left out)
			info->system_time.seconds = 0;
			info->system_time.microseconds = 0;
			info->user_time.seconds = 0;
			info->user_time.microseconds = 0;

			info->suspend_count = xthread->user_stop_count;

			thread_unlock(xthread);

			// the CPU time of the thread as Linux counts it
			{
				char name[MAXTHREADNAMESIZE];
				uint64_t user_ns;
				uint64_t system_ns;

				if (dtape_hooks->thread_get_stats(thread->context, name, sizeof(name), &user_ns, &system_ns)) {
					info->user_time.seconds = user_ns / NSEC_PER_SEC;
					info->user_time.microseconds = (user_ns % NSEC_PER_SEC) / NSEC_PER_USEC;
					info->system_time.seconds = system_ns / NSEC_PER_SEC;
					info->system_time.microseconds = (system_ns % NSEC_PER_SEC) / NSEC_PER_USEC;
				}
			}

			// (what `ps -o %cpu` adds up, and what a program asks to see whether it is busy)
			info->cpu_usage = dtape_hooks->thread_get_cpu_usage(thread->context);

			// check if the thread is currently waiting suspended; in that case, the `thread_get_state` hook will
			// report that it is waiting interruptibly (because that's what Linux sees), but we know that it's
			// actually "stopped" waiting for us to resume it.
			dtape_mutex_lock(&thread->suspension_mutex);
			if (thread->waiting_suspended) {
				thread_state = dtape_thread_state_stopped;
			}
			dtape_mutex_unlock(&thread->suspension_mutex);

			if (thread_state == -1 && xthread == current_thread()) {
				// the calling thread is running, even though Linux sees it blocked in its call to the server
				thread_state = dtape_thread_state_running;
			}

			if (thread_state == -1) {
				thread_state = dtape_hooks->thread_get_state(thread->context);
			}

			switch (thread_state) {
				case dtape_thread_state_dead:
					info->run_state = 0;
					break;
				case dtape_thread_state_running:
					info->run_state = TH_STATE_RUNNING;
					break;
				case dtape_thread_state_stopped:
					info->run_state = TH_STATE_STOPPED;
					break;
				case dtape_thread_state_interruptible:
					info->run_state = TH_STATE_WAITING;
					break;
				case dtape_thread_state_uninterruptible:
					info->run_state = TH_STATE_UNINTERRUPTIBLE;
					break;
				default:
					panic("invalid thread state: %d; this should be impossible", thread_state);
			}

			return KERN_SUCCESS;
		};

		// threads are scheduled by Linux: report them as XNU's default, time-shared at the default priority
		case THREAD_SCHED_TIMESHARE_INFO: {
			if (*thread_info_count < POLICY_TIMESHARE_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			*thread_info_count = POLICY_TIMESHARE_INFO_COUNT;

			policy_timeshare_info_t info = (policy_timeshare_info_t)thread_info_out;
			info->max_priority = MAXPRI_USER;
			info->base_priority = BASEPRI_DEFAULT;
			info->cur_priority = BASEPRI_DEFAULT;
			info->depressed = FALSE;
			info->depress_priority = -1;
			return KERN_SUCCESS;
		};

		case THREAD_SCHED_FIFO_INFO: {
			if (*thread_info_count < POLICY_FIFO_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			return KERN_INVALID_POLICY;
		};

		case THREAD_SCHED_RR_INFO: {
			if (*thread_info_count < POLICY_RR_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			return KERN_INVALID_POLICY;
		};

		case THREAD_EXTENDED_INFO: {
			if (*thread_info_count < THREAD_EXTENDED_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			thread_extended_info_t info = (thread_extended_info_t)thread_info_out;
			uint64_t user_ns = 0;
			uint64_t system_ns = 0;

			memset(info, 0, sizeof(*info));

			// the name and CPU times of the thread come from Linux; the thread's state is derived the same way as for THREAD_BASIC_INFO
			if (!dtape_hooks->thread_get_stats(thread->context, info->pth_name, sizeof(info->pth_name), &user_ns, &system_ns)) {
				// the thread has already exited
				return KERN_TERMINATED;
			}

			thread_basic_info_data_t basic;
			mach_msg_type_number_t basic_count = THREAD_BASIC_INFO_COUNT;
			kern_return_t kr = thread_info(xthread, THREAD_BASIC_INFO, (thread_info_t)&basic, &basic_count);
			if (kr != KERN_SUCCESS) {
				return kr;
			}

			info->pth_user_time = user_ns;
			info->pth_system_time = system_ns;
			info->pth_cpu_usage = basic.cpu_usage;
			info->pth_policy = POLICY_TIMESHARE;
			info->pth_run_state = basic.run_state;
			info->pth_flags = 0;
			info->pth_sleep_time = 0;

			// Darling keeps no per-thread scheduling state, so every thread reports the priorities of a default timeshare thread
			info->pth_curpri = BASEPRI_DEFAULT;
			info->pth_priority = BASEPRI_DEFAULT;
			info->pth_maxpriority = MAXPRI_USER;

			*thread_info_count = THREAD_EXTENDED_INFO_COUNT;
			return KERN_SUCCESS;
		};

		// as XNU: a flavor it doesn't know is an invalid argument
		default:
			// the flavor is guest-controlled: reject it as XNU does, never abort the server
			dtape_log_debug("%s: unsupported flavor %u", __FUNCTION__, flavor);
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t thread_policy(thread_t thread, policy_t policy, policy_base_t base, mach_msg_type_number_t count, boolean_t set_limit) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

// Darling keeps no per-thread scheduling policy (thread_policy_set accepts and ignores it), so every
// thread reports what a thread with nothing set reports on macOS. Each flavor fills in only its own
// count of integers; `get_default` is left as the caller passed it unless noted.
kern_return_t thread_policy_get(thread_t thread, thread_policy_flavor_t flavor, thread_policy_t policy_info, mach_msg_type_number_t* count, boolean_t* get_default) {
	if (!thread || !policy_info || !count || !get_default) {
		return KERN_INVALID_ARGUMENT;
	}

	switch (flavor) {
		case THREAD_EXTENDED_POLICY: {
			// QUIRK: a count smaller than THREAD_EXTENDED_POLICY_COUNT is not an error for this flavor:
			// the call succeeds and returns nothing, with the count unchanged (0 stays 0).
			// Not documented. Evidence: black-box observation on macOS 27, arm64 and x86_64 under
			// Rosetta (tier 2).
			// Test: tests/src/thread_policy_get.c (main tree), "EXTENDED with count 0".
			if (*count < THREAD_EXTENDED_POLICY_COUNT) {
				return KERN_SUCCESS;
			}
			((thread_extended_policy_t)policy_info)->timeshare = TRUE;
			*count = THREAD_EXTENDED_POLICY_COUNT;
			return KERN_SUCCESS;
		}

		case THREAD_TIME_CONSTRAINT_POLICY: {
			if (*count < THREAD_TIME_CONSTRAINT_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			// QUIRK: a thread that is not real-time reports period 0, computation 5 ms, constraint
			// 10 ms (both in absolute time units) and preemptible TRUE, and get_default is set to TRUE.
			// Not documented. Evidence: black-box observation on macOS 27, arm64 and x86_64 under
			// Rosetta (tier 2).
			// Test: tests/src/thread_policy_get.c (main tree), "TIME_CONSTRAINT".
			thread_time_constraint_policy_t info = (thread_time_constraint_policy_t)policy_info;
			uint64_t computation, constraint;
			nanoseconds_to_absolutetime(5 * NSEC_PER_MSEC, &computation);
			nanoseconds_to_absolutetime(10 * NSEC_PER_MSEC, &constraint);
			info->period = 0;
			info->computation = (uint32_t)computation;
			info->constraint = (uint32_t)constraint;
			info->preemptible = TRUE;
			*count = THREAD_TIME_CONSTRAINT_POLICY_COUNT;
			*get_default = TRUE;
			return KERN_SUCCESS;
		}

		case THREAD_PRECEDENCE_POLICY:
			if (*count < THREAD_PRECEDENCE_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			((thread_precedence_policy_t)policy_info)->importance = 0;
			*count = THREAD_PRECEDENCE_POLICY_COUNT;
			return KERN_SUCCESS;

		case THREAD_LATENCY_QOS_POLICY:
			if (*count < THREAD_LATENCY_QOS_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			((thread_latency_qos_policy_t)policy_info)->thread_latency_qos_tier = LATENCY_QOS_TIER_UNSPECIFIED;
			*count = THREAD_LATENCY_QOS_POLICY_COUNT;
			return KERN_SUCCESS;

		case THREAD_THROUGHPUT_QOS_POLICY:
			if (*count < THREAD_THROUGHPUT_QOS_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			((thread_throughput_qos_policy_t)policy_info)->thread_throughput_qos_tier = THROUGHPUT_QOS_TIER_UNSPECIFIED;
			*count = THREAD_THROUGHPUT_QOS_POLICY_COUNT;
			return KERN_SUCCESS;

		case THREAD_QOS_POLICY: {
			if (*count < THREAD_QOS_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			// QUIRK: a thread with no QoS set reports THREAD_QOS_LEGACY with relative priority 0, but
			// the default asked for with get_default TRUE is THREAD_QOS_UNSPECIFIED.
			// Not documented. Evidence: black-box observation on macOS 27, arm64 and x86_64 under
			// Rosetta (tier 2).
			// Test: tests/src/thread_policy_get.c (main tree), "QOS".
			thread_qos_policy_t info = (thread_qos_policy_t)policy_info;
			info->qos_tier = *get_default ? THREAD_QOS_UNSPECIFIED : THREAD_QOS_LEGACY;
			info->tier_importance = 0;
			*count = THREAD_QOS_POLICY_COUNT;
			return KERN_SUCCESS;
		}

		// QUIRK: affinity sets are not supported (KERN_NOT_SUPPORTED), and the private
		// THREAD_POLICY_STATE flavor is refused with KERN_PROTECTION_FAILURE for an ordinary caller.
		// Not documented. Evidence: black-box observation on macOS 27, arm64 and x86_64 under
		// Rosetta (tier 2).
		// Test: tests/src/thread_policy_get.c (main tree), "AFFINITY" and "POLICY_STATE".
		case THREAD_AFFINITY_POLICY:
			return KERN_NOT_SUPPORTED;
		case THREAD_POLICY_STATE:
			return KERN_PROTECTION_FAILURE;

		// THREAD_BACKGROUND_POLICY and THREAD_QOS_POLICY_OVERRIDE can be set but not read
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t thread_policy_set(thread_t thread, thread_policy_flavor_t flavor, thread_policy_t policy_info, mach_msg_type_number_t count) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t thread_set_mach_voucher(thread_t thread, ipc_voucher_t voucher) {
	// x86Sim: guest-reachable through MIG; was dtape_stub_unsafe (a guest call aborted darlingserver and every process).
	// XNU's thread_set_mach_voucher() without the bank ledger / thread group parts. XNU allows it for the current
	// thread or one not started yet; user threads here are never marked started, so only the current one.
	if (thread == THREAD_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	if (thread != current_thread()) {
		return KERN_INVALID_ARGUMENT;
	}
	ipc_voucher_reference(voucher);
	thread_mtx_lock(thread);
	ipc_voucher_t old_voucher = thread->ith_voucher;
	thread->ith_voucher = voucher;
	thread->ith_voucher_name = MACH_PORT_NULL;
	thread_mtx_unlock(thread);
	ipc_voucher_release(old_voucher);
	return KERN_SUCCESS;
};

kern_return_t thread_set_policy(thread_t thread, processor_set_t pset, policy_t policy, policy_base_t base, mach_msg_type_number_t base_count, policy_limit_t limit, mach_msg_type_number_t limit_count) {
	// x86Sim: guest-reachable through MIG; was dtape_stub_unsafe (a guest call aborted darlingserver and every process).
	// XNU's argument checks (osfmk/kern/mk_sp.c); the policy itself is not applied (Linux schedules the thread),
	// as thread_policy() / thread_policy_set() here.
	int max, bas;
	if (thread == THREAD_NULL || pset == PROCESSOR_SET_NULL || pset != &pset0) {
		return KERN_INVALID_ARGUMENT;
	}
	if (invalid_policy(policy)) {
		return KERN_INVALID_ARGUMENT;
	}
	switch (policy) {
		case POLICY_RR:
			if (base_count != POLICY_RR_BASE_COUNT || limit_count != POLICY_RR_LIMIT_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			bas = ((policy_rr_base_t)base)->base_priority;
			max = ((policy_rr_limit_t)limit)->max_priority;
			break;
		case POLICY_FIFO:
			if (base_count != POLICY_FIFO_BASE_COUNT || limit_count != POLICY_FIFO_LIMIT_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			bas = ((policy_fifo_base_t)base)->base_priority;
			max = ((policy_fifo_limit_t)limit)->max_priority;
			break;
		case POLICY_TIMESHARE:
			if (base_count != POLICY_TIMESHARE_BASE_COUNT || limit_count != POLICY_TIMESHARE_LIMIT_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			bas = ((policy_timeshare_base_t)base)->base_priority;
			max = ((policy_timeshare_limit_t)limit)->max_priority;
			break;
		default:
			return KERN_INVALID_POLICY;
	}
	if (invalid_pri(bas) || invalid_pri(max)) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t thread_wire(host_priv_t host_priv, thread_t thread, boolean_t wired) {
	// x86Sim: guest-reachable through MIG; was dtape_stub_unsafe (a guest call aborted darlingserver and every process).
	// XNU's thread_wire_internal(): only the current thread, and only a VM-privilege flag.
	if (host_priv == NULL || thread != current_thread()) {
		return KERN_INVALID_ARGUMENT;
	}
	if (wired) {
		thread->options |= TH_OPT_VMPRIV;
	} else {
		thread->options &= ~TH_OPT_VMPRIV;
	}
	return KERN_SUCCESS;
};

kern_return_t thread_getstatus_to_user(thread_t thread, int flavor, thread_state_t tstate, mach_msg_type_number_t* count) {
	return thread_get_state_to_user(thread, flavor, tstate, count);
};

kern_return_t thread_setstatus_from_user(thread_t thread, int flavor, thread_state_t tstate, mach_msg_type_number_t count) {
	return thread_set_state_from_user(thread, flavor, tstate, count);
};

boolean_t thread_should_abort(thread_t thread) {
	dtape_stub();
	return FALSE;
};

static wait_result_t thread_handoff_internal(thread_t thread, thread_continue_t continuation, void* parameter, thread_handoff_option_t option) {
	if (thread != THREAD_NULL) {
		if (continuation == NULL || (option & THREAD_HANDOFF_SETRUN_NEEDED)) {
			thread_deallocate_safe(thread);
		}

		// in the real thread_handoff_internal(), an attempt is made to grab the thread to handoff to.
		// if it could not be pulled from its runq, the current thread simply blocks with thread_block_parameter().
		// therefore, it's not necessary to actually handoff to the given thread, so we don't do that, in order to make our implementation easier.
	}

	return thread_block_parameter(continuation, parameter);
};

// Holds `xthread`; answers false, holding nothing, when its Linux thread is gone (it exited without darlingserver
// noticing yet): nothing would ever acknowledge the suspension, and thread_wait() would wait for ever.
static bool dtape_thread_hold(thread_t xthread) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	dtape_log_debug("sigexc: thread_hold(%p)\n", xthread);
	if (thread->suspension_dying) // (juicebox: crash reports) a dying thread isn't stopped (patch-crash.py)
		return false;
	// CHECKME: the LKM was always sending the signal whenever thread_hold got called;
	//          we mimic XNU here instead. check whether this actually works as expected.
	libsimple_lock_lock(&thread->suspension_gate);
	bool first = xthread->suspend_count++ == 0;
	libsimple_lock_unlock(&thread->suspension_gate);
	if (first) {
		// This signal leads to sigexc.c which will end up calling darlingserver;
		// darlingserver will hold the caller so long as the suspend_count > 0.
		if (dtape_hooks->thread_send_signal(thread->context, LINUX_SIGRTMIN) == -ESRCH) {
			xthread->suspend_count--;
			return false;
		}
	}
	return true;
};

void thread_hold(thread_t xthread) {
	(void)dtape_thread_hold(xthread);
};

void thread_release(thread_t xthread) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	dtape_log_debug("sigexc: thread_release(%p)\n", xthread);
	// see dtape_thread_wait_while_user_suspended(). only the park is woken: the thread may also wait for something
	// else, e.g. the reply to its exception, if it was suspended and resumed while it handled the exception.
	libsimple_lock_lock(&thread->suspension_gate);
	// (juicebox: crash reports) a dying thread's park was ended by its death, not resumed again (patch-crash.py)
	if (--xthread->suspend_count == 0 && thread->parked_suspended && !thread->suspension_dying) {
		dtape_hooks->thread_resume(thread->context);
	}
	libsimple_lock_unlock(&thread->suspension_gate);
};

void thread_wait(thread_t xthread, boolean_t until_not_runnable) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	// like XNU's, this returns once the thread no longer runs user code: once it waits suspended, or while it waits
	// for its exception to be handled. the latter matters for exception handlers that suspend the faulting thread
	// before they reply; the thread can't take the suspension signal before it has the reply.
	// and it returns when the thread ends, which it may do before it takes the signal.
	dtape_mutex_lock(&thread->suspension_mutex);
	while (!thread->waiting_suspended && !thread->processing_signal && !thread->suspension_dying) {
		dtape_condvar_wait(&thread->suspension_condvar, &thread->suspension_mutex);
	}
	dtape_mutex_unlock(&thread->suspension_mutex);
};

// task_suspend() doesn't wait for the threads to stop: each is sent a signal and runs on until it takes it. This waits
// for them, for whoever needs that none of them writes to its memory meanwhile: a thread is still when it is parked in the
// server or waits there for its exception to be handled, and asleep in Linux, or is gone. (It is parked from the moment its call
// is taken up, and has answered a server-to-client call once the answer is here, but it still writes to its stack then, on
// its way to the system call that it sleeps in. On a busy machine that can take a while. Once it sleeps, only a message of ours
// wakes it: the handlers it sleeps in have the signals blocked that programs send. That message goes to the same thread for all
// that is mapped meanwhile, whoever asks, and it writes its stack once more with each (dtape_memory_flag_own_copy).) True at once for a task that isn't suspended, whose
// threads run anyway; false if one hasn't stopped after a second (it may be in a system call that no signal ends).
bool dtape_task_wait_still(dtape_task_t* task) {
	uint64_t deadline;
	uint32_t pause_us = 50;
	clock_interval_to_deadline(1, NSEC_PER_SEC, &deadline);

	for (;;) {
		bool still = true;
		thread_t xthread;

		task_lock(&task->xnu_task);
		if (task->xnu_task.suspend_count > 0) {
			queue_iterate(&task->xnu_task.threads, xthread, thread_t, task_threads) {
				dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
				if (xthread == current_thread()) {
					continue;
				}
				libsimple_lock_lock(&thread->suspension_gate);
				still = thread->parked_suspended || thread->processing_signal || thread->suspension_dying || xthread->suspend_count == 0;
				const bool runs_anyway = thread->suspension_dying || xthread->suspend_count == 0;
				libsimple_lock_unlock(&thread->suspension_gate);
				if (still && !runs_anyway) {
					still = dtape_hooks->thread_is_receiving(thread->context);
				}
				if (!still) {
					break;
				}
			}
		}
		const bool last = !still && (task->not_still || mach_absolute_time() >= deadline);
		if (last) {
			task->not_still = true;
		}
		task_unlock(&task->xnu_task);

		if (still || last) {
			return still;
		}
		assert_wait_timeout((event_t) &deadline, THREAD_UNINT, pause_us, NSEC_PER_USEC);
		thread_block(THREAD_CONTINUE_NULL);
		if (pause_us < 1000) {
			pause_us *= 2;
		}
	}
};

// ignore the lock timeout
#define LockTimeOutUsec UINT32_MAX

// <copied from="xnu://7195.141.2/osfmk/kern/sched_prim.c">

/*
 *	thread_wakeup_prim:
 *
 *	Common routine for thread_wakeup, thread_wakeup_with_result,
 *	and thread_wakeup_one.
 *
 */
kern_return_t
thread_wakeup_prim(
	event_t          event,
	boolean_t        one_thread,
	wait_result_t    result)
{
	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	struct waitq *wq = global_eventq(event);

	if (one_thread) {
		return waitq_wakeup64_one(wq, CAST_EVENT64_T(event), result, WAITQ_ALL_PRIORITIES);
	} else {
		return waitq_wakeup64_all(wq, CAST_EVENT64_T(event), result, WAITQ_ALL_PRIORITIES);
	}
}

/*
 * Wakeup a specified thread if and only if it's waiting for this event
 */
kern_return_t
thread_wakeup_thread(
	event_t         event,
	thread_t        thread)
{
	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	if (__improbable(thread == THREAD_NULL)) {
		panic("%s() called with THREAD_NULL", __func__);
	}

	struct waitq *wq = global_eventq(event);

	return waitq_wakeup64_thread(wq, CAST_EVENT64_T(event), thread, THREAD_AWAKENED);
}

/*
 *	assert_wait:
 *
 *	Assert that the current thread is about to go to
 *	sleep until the specified event occurs.
 */
wait_result_t
assert_wait(
	event_t                         event,
	wait_interrupt_t        interruptible)
{
	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
	    MACHDBG_CODE(DBG_MACH_SCHED, MACH_WAIT) | DBG_FUNC_NONE,
	    VM_KERNEL_UNSLIDE_OR_PERM(event), 0, 0, 0, 0);

	struct waitq *waitq;
	waitq = global_eventq(event);
	return waitq_assert_wait64(waitq, CAST_EVENT64_T(event), interruptible, TIMEOUT_WAIT_FOREVER);
}

wait_result_t
assert_wait_timeout(
	event_t                         event,
	wait_interrupt_t        interruptible,
	uint32_t                        interval,
	uint32_t                        scale_factor)
{
	thread_t                        thread = current_thread();
	wait_result_t           wresult;
	uint64_t                        deadline;
	spl_t                           s;

	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	struct waitq *waitq;
	waitq = global_eventq(event);

	s = splsched();
	waitq_lock(waitq);

	clock_interval_to_deadline(interval, scale_factor, &deadline);

	KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
	    MACHDBG_CODE(DBG_MACH_SCHED, MACH_WAIT) | DBG_FUNC_NONE,
	    VM_KERNEL_UNSLIDE_OR_PERM(event), interruptible, deadline, 0, 0);

	wresult = waitq_assert_wait64_locked(waitq, CAST_EVENT64_T(event),
	    interruptible,
	    TIMEOUT_URGENCY_SYS_NORMAL,
	    deadline, TIMEOUT_NO_LEEWAY,
	    thread);

	waitq_unlock(waitq);
	splx(s);
	return wresult;
}

wait_result_t
assert_wait_deadline(
	event_t                         event,
	wait_interrupt_t        interruptible,
	uint64_t                        deadline)
{
	thread_t                        thread = current_thread();
	wait_result_t           wresult;
	spl_t                           s;

	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	struct waitq *waitq;
	waitq = global_eventq(event);

	s = splsched();
	waitq_lock(waitq);

	KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
	    MACHDBG_CODE(DBG_MACH_SCHED, MACH_WAIT) | DBG_FUNC_NONE,
	    VM_KERNEL_UNSLIDE_OR_PERM(event), interruptible, deadline, 0, 0);

	wresult = waitq_assert_wait64_locked(waitq, CAST_EVENT64_T(event),
	    interruptible,
	    TIMEOUT_URGENCY_SYS_NORMAL, deadline,
	    TIMEOUT_NO_LEEWAY, thread);
	waitq_unlock(waitq);
	splx(s);
	return wresult;
}

wait_result_t
assert_wait_deadline_with_leeway(
	event_t                         event,
	wait_interrupt_t        interruptible,
	wait_timeout_urgency_t  urgency,
	uint64_t                        deadline,
	uint64_t                        leeway)
{
	thread_t                        thread = current_thread();
	wait_result_t           wresult;
	spl_t                           s;

	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	struct waitq *waitq;
	waitq = global_eventq(event);

	s = splsched();
	waitq_lock(waitq);

	KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
	    MACHDBG_CODE(DBG_MACH_SCHED, MACH_WAIT) | DBG_FUNC_NONE,
	    VM_KERNEL_UNSLIDE_OR_PERM(event), interruptible, deadline, 0, 0);

	wresult = waitq_assert_wait64_locked(waitq, CAST_EVENT64_T(event),
	    interruptible,
	    urgency, deadline, leeway,
	    thread);
	waitq_unlock(waitq);
	splx(s);
	return wresult;
}

/*
 *	Routine: clear_wait_internal
 *
 *		Clear the wait condition for the specified thread.
 *		Start the thread executing if that is appropriate.
 *	Arguments:
 *		thread		thread to awaken
 *		result		Wakeup result the thread should see
 *	Conditions:
 *		At splsched
 *		the thread is locked.
 *	Returns:
 *		KERN_SUCCESS		thread was rousted out a wait
 *		KERN_FAILURE		thread was waiting but could not be rousted
 *		KERN_NOT_WAITING	thread was not waiting
 */
__private_extern__ kern_return_t
clear_wait_internal(
	thread_t                thread,
	wait_result_t   wresult)
{
	uint32_t        i = LockTimeOutUsec;
	struct waitq *waitq = thread->waitq;

	do {
		if (wresult == THREAD_INTERRUPTED && (thread->state & TH_UNINT)) {
			return KERN_FAILURE;
		}

		if (waitq != NULL) {
			if (!waitq_pull_thread_locked(waitq, thread)) {
				thread_unlock(thread);
				delay(1);
				if (i > 0 && !machine_timeout_suspended()) {
					i--;
				}
				thread_lock(thread);
				if (waitq != thread->waitq) {
					return KERN_NOT_WAITING;
				}
				continue;
			}
		}

		/* TODO: Can we instead assert TH_TERMINATE is not set?  */
		if ((thread->state & (TH_WAIT | TH_TERMINATE)) == TH_WAIT) {
			return thread_go(thread, wresult, WQ_OPTION_NONE);
		} else {
			return KERN_NOT_WAITING;
		}
	} while (i > 0);

	panic("clear_wait_internal: deadlock: thread=%p, wq=%p, cpu=%d\n",
	    thread, waitq, cpu_number());

	return KERN_FAILURE;
}


/*
 *	clear_wait:
 *
 *	Clear the wait condition for the specified thread.  Start the thread
 *	executing if that is appropriate.
 *
 *	parameters:
 *	  thread		thread to awaken
 *	  result		Wakeup result the thread should see
 */
kern_return_t
clear_wait(
	thread_t                thread,
	wait_result_t   result)
{
	kern_return_t ret;
	spl_t           s;

	s = splsched();
	thread_lock(thread);
	ret = clear_wait_internal(thread, result);
	thread_unlock(thread);
	splx(s);
	return ret;
}

/*
 *	Thread wait timer expiration.
 */
void
thread_timer_expire(
	void                    *p0,
	__unused void   *p1)
{
	thread_t                thread = p0;
	spl_t                   s;

	assert_thread_magic(thread);

	s = splsched();
	thread_lock(thread);
	if (--thread->wait_timer_active == 0) {
		if (thread->wait_timer_is_set) {
			thread->wait_timer_is_set = FALSE;
			clear_wait_internal(thread, THREAD_TIMED_OUT);
		}
	}
	thread_unlock(thread);
	splx(s);
}

/*
 *	assert_wait_queue:
 *
 *	Return the global waitq for the specified event
 */
struct waitq *
assert_wait_queue(
	event_t                         event)
{
	return global_eventq(event);
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/thread.c">

kern_return_t
thread_assign(
	__unused thread_t                       thread,
	__unused processor_set_t        new_pset)
{
	return KERN_FAILURE;
}

/*
 *	thread_assign_default:
 *
 *	Special version of thread_assign for assigning threads to default
 *	processor set.
 */
kern_return_t
thread_assign_default(
	thread_t                thread)
{
	return thread_assign(thread, &pset0);
}

/*
 *	thread_get_assignment
 *
 *	Return current assignment for this thread.
 */
kern_return_t
thread_get_assignment(
	thread_t                thread,
	processor_set_t *pset)
{
	if (thread == NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	*pset = &pset0;

	return KERN_SUCCESS;
}

/*
 *  thread_get_mach_voucher - return a voucher reference for the specified thread voucher
 *
 *  Conditions:  nothing locked
 *
 *  NOTE:       At the moment, there is no distinction between the current and effective
 *		vouchers because we only set them at the thread level currently.
 */
kern_return_t
thread_get_mach_voucher(
	thread_act_t            thread,
	mach_voucher_selector_t __unused which,
	ipc_voucher_t           *voucherp)
{
	ipc_voucher_t           voucher;

	if (THREAD_NULL == thread) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_mtx_lock(thread);
	voucher = thread->ith_voucher;

	if (IPC_VOUCHER_NULL != voucher) {
		ipc_voucher_reference(voucher);
		thread_mtx_unlock(thread);
		*voucherp = voucher;
		return KERN_SUCCESS;
	}

	thread_mtx_unlock(thread);

	*voucherp = IPC_VOUCHER_NULL;
	return KERN_SUCCESS;
}

/*
 *  thread_swap_mach_voucher - swap a voucher reference for the specified thread voucher
 *
 *  Conditions: callers holds a reference on the new and presumed old voucher(s).
 *		nothing locked.
 *
 *  This function is no longer supported.
 */
kern_return_t
thread_swap_mach_voucher(
	__unused thread_t               thread,
	__unused ipc_voucher_t          new_voucher,
	ipc_voucher_t                   *in_out_old_voucher)
{
	/*
	 * Currently this function is only called from a MIG generated
	 * routine which doesn't release the reference on the voucher
	 * addressed by in_out_old_voucher. To avoid leaking this reference,
	 * a call to release it has been added here.
	 */
	ipc_voucher_release(*in_out_old_voucher);
	return KERN_NOT_SUPPORTED;
}

kern_return_t
kernel_thread_start_priority(
	thread_continue_t       continuation,
	void                            *parameter,
	integer_t                       priority,
	thread_t                        *new_thread)
{
	kern_return_t   result;
	thread_t                thread;

	result = kernel_thread_create(continuation, parameter, priority, &thread);
	if (result != KERN_SUCCESS) {
		return result;
	}

	*new_thread = thread;

	thread_mtx_lock(thread);
	thread_start(thread);
	thread_mtx_unlock(thread);

	return result;
}

kern_return_t
kernel_thread_start(
	thread_continue_t       continuation,
	void                            *parameter,
	thread_t                        *new_thread)
{
	return kernel_thread_start_priority(continuation, parameter, -1, new_thread);
}

uint64_t
thread_tid(
	thread_t        thread)
{
	return thread != THREAD_NULL? thread->thread_id: 0;
}

/*
 *	thread_read_deallocate:
 *
 *	Drop a reference on thread read port.
 */
void
thread_read_deallocate(
	thread_read_t                thread_read)
{
	return thread_deallocate((thread_t)thread_read);
}

/*
 *	thread_inspect_deallocate:
 *
 *	Drop a thread inspection reference.
 */
void
thread_inspect_deallocate(
	thread_inspect_t                thread_inspect)
{
	return thread_deallocate((thread_t)thread_inspect);
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/syscall_subr.c">

void
thread_handoff_parameter(thread_t thread, thread_continue_t continuation,
    void *parameter, thread_handoff_option_t option)
{
	thread_handoff_internal(thread, continuation, parameter, option);
	panic("NULL continuation passed to %s", __func__);
	__builtin_unreachable();
}

wait_result_t
thread_handoff_deallocate(thread_t thread, thread_handoff_option_t option)
{
	return thread_handoff_internal(thread, NULL, NULL, option);
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/thread_act.c">

/*
 * Internal routine to mark a thread as waiting
 * right after it has been created.  The caller
 * is responsible to call wakeup()/thread_wakeup()
 * or thread_terminate() to get it going.
 *
 * Always called with the thread mutex locked.
 *
 * Task and task_threads mutexes also held
 * (so nobody can set the thread running before
 * this point)
 *
 * Converts TH_UNINT wait to THREAD_INTERRUPTIBLE
 * to allow termination from this point forward.
 */
void
thread_start_in_assert_wait(
	thread_t                        thread,
	event_t             event,
	wait_interrupt_t    interruptible)
{
	struct waitq *waitq = assert_wait_queue(event);
	wait_result_t wait_result;
	spl_t spl;

	spl = splsched();
	waitq_lock(waitq);

	/* clear out startup condition (safe because thread not started yet) */
	thread_lock(thread);
	assert(!thread->started);
	assert((thread->state & (TH_WAIT | TH_UNINT)) == (TH_WAIT | TH_UNINT));
	thread->state &= ~(TH_WAIT | TH_UNINT);
	thread_unlock(thread);

	/* assert wait interruptibly forever */
	wait_result = waitq_assert_wait64_locked(waitq, CAST_EVENT64_T(event),
	    interruptible,
	    TIMEOUT_URGENCY_SYS_NORMAL,
	    TIMEOUT_WAIT_FOREVER,
	    TIMEOUT_NO_LEEWAY,
	    thread);
	assert(wait_result == THREAD_WAITING);

	/* mark thread started while we still hold the waitq lock */
	thread_lock(thread);
	thread->started = TRUE;
	thread_unlock(thread);

	waitq_unlock(waitq);
	splx(spl);
}

void
thread_start(
	thread_t                        thread)
{
	clear_wait(thread, THREAD_AWAKENED);
	thread->started = TRUE;
}

kern_return_t
thread_get_state_to_user(
	thread_t                thread,
	int                                             flavor,
	thread_state_t                  state,                  /* pointer to OUT array */
	mach_msg_type_number_t  *state_count)   /*IN/OUT*/
{
	return thread_get_state_internal(thread, flavor, state, state_count, TRUE);
}

kern_return_t
thread_suspend(thread_t thread)
{
	kern_return_t result = KERN_SUCCESS;

	if (thread == THREAD_NULL || thread->task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_mtx_lock(thread);

	if (thread->active) {
		if (thread->user_stop_count++ == 0) {
#ifdef __DARLING__
			// a thread whose Linux thread is gone is as good as terminated
			if (!dtape_thread_hold(thread)) {
				thread->user_stop_count--;
				result = KERN_TERMINATED;
			}
#else
			thread_hold(thread);
#endif
		}
	} else {
		result = KERN_TERMINATED;
	}

	thread_mtx_unlock(thread);

	if (thread != current_thread() && result == KERN_SUCCESS) {
		thread_wait(thread, FALSE);
	}

	return result;
}

kern_return_t
thread_resume(thread_t thread)
{
	kern_return_t result = KERN_SUCCESS;

	if (thread == THREAD_NULL || thread->task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_mtx_lock(thread);

	if (thread->active) {
		if (thread->user_stop_count > 0) {
			if (--thread->user_stop_count == 0) {
				thread_release(thread);
			}
		} else {
			result = KERN_FAILURE;
		}
	} else {
		result = KERN_TERMINATED;
	}

	thread_mtx_unlock(thread);

	return result;
}

// </copied>

// <copied from="xnu://7195.141.2/bsd/uxkern/ux_exception.c">

/*
 * Translate Mach exceptions to UNIX signals.
 *
 * ux_exception translates a mach exception, code and subcode to
 * a signal.  Calls machine_exception (machine dependent)
 * to attempt translation first.
 */
#ifdef __DARLING__
int
#else
static int
#endif
ux_exception(int                        exception,
    mach_exception_code_t      code,
    mach_exception_subcode_t   subcode)
{
	int machine_signal = 0;

#ifndef __DARLING__
	/* Try machine-dependent translation first. */
	if ((machine_signal = machine_exception(exception, code, subcode)) != 0) {
		return machine_signal;
	}
#endif

	switch (exception) {
	case EXC_BAD_ACCESS:
		if (code == KERN_INVALID_ADDRESS) {
			return SIGSEGV;
		} else {
			return SIGBUS;
		}

	case EXC_BAD_INSTRUCTION:
		return SIGILL;

	case EXC_ARITHMETIC:
		return SIGFPE;

#ifndef __DARLING__
	case EXC_EMULATION:
		return SIGEMT;
#endif

	case EXC_SOFTWARE:
		switch (code) {
		case EXC_UNIX_BAD_SYSCALL:
			return SIGSYS;
		case EXC_UNIX_BAD_PIPE:
			return SIGPIPE;
		case EXC_UNIX_ABORT:
			return SIGABRT;
		case EXC_SOFT_SIGNAL:
			return SIGKILL;
		}
		break;

	case EXC_BREAKPOINT:
		return SIGTRAP;
	}

	return 0;
}

// </copied>
