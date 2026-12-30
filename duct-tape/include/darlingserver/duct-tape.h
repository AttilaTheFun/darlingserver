#ifndef _DARLINGSERVER_DUCT_TAPE_H_
#define _DARLINGSERVER_DUCT_TAPE_H_

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include <libsimple/lock.h>
#include <darlingserver/rpc.internal.h>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/rpc.h>

#include <darlingserver/duct-tape/types.h>
#include <darlingserver/duct-tape/hooks.h>
#include <darlingserver/duct-tape/csr.h>

#ifdef __cplusplus
extern "C" {
#endif

void dtape_init(const dtape_hooks_t* hooks);
void dtape_init_in_thread(void);
void dtape_deinit(void);

uint32_t dtape_task_self_trap(void);
uint32_t dtape_host_self_trap(void);
uint32_t dtape_thread_self_trap(void);
uint32_t dtape_mach_reply_port(void);
// x86Sim: the memfd behind [address, address + size) of the current task (see memory.c)
int dtape_memfd_for_region(uint64_t address, uint64_t size, int* out_fd, uint64_t* out_offset, uint32_t* out_shared);
int dtape_entry_copy_fd(uint32_t entry_name, uint64_t offset, uint64_t size, int32_t flags, int* out_fd, uint64_t* out_file_offset, uint64_t* out_map_size, uint64_t* out_data_adjust);
uint32_t dtape_thread_get_special_reply_port(void);
uint32_t dtape_mk_timer_create(void);

DSERVER_DTAPE_DECLS;

typedef void (*dtape_kqchan_mach_port_notification_callback_f)(void* context);

/**
 * The threshold beyond which thread IDs are considered IDs for kernel threads.
 * Thread IDs lower than this value are reserved for userspace threads.
 * Thread IDs greater than or equal to this value are reserved for kernelspace threads.
 *
 * This should NOT be used to differentiate kernelspace threads from userspace ones.
 * This is simply used as a convenient cutoff beyond which we do not expect Linux to actually assign
 * thread IDs within our namespace. In practice, there should be no difference between the way userspace
 * and kernelspace threads are handled in the duct-tape code.
 *
 * This is used as the starting offset for thread IDs for kernelspace threads (which do not have a "real" managed Darling thread backing them).
 */
#define DTAPE_KERNEL_THREAD_ID_THRESHOLD (1ULL << 22)

/**
 * Creates a new duct-tape task. The caller receives a reference on the new task.
 *
 * An @p nsid value of `0` indicates the task being created is the kernel task.
 */
dtape_task_t* dtape_task_create(dtape_task_t* parent_task, uint32_t nsid, void* context, dserver_rpc_architecture_t architecture);
dtape_thread_t* dtape_thread_create(dtape_task_t* task, uint64_t nsid, void* context);
dtape_kqchan_mach_port_t* dtape_kqchan_mach_port_create(dtape_task_t* owning_task, uint32_t port, uint64_t receive_buffer, uint64_t receive_buffer_size, uint64_t saved_filter_flags, dtape_kqchan_mach_port_notification_callback_f notification_callback, void* context);
dtape_semaphore_t* dtape_semaphore_create(dtape_task_t* owning_task, int initial_value);

/**
 * Creates a fileport for @p fd in @p task and stores the name of the task's new send right to it in @p out_port_name.
 * The fileport takes ownership of @p fd, even on failure. The descriptor is closed when the last send right is gone.
 *
 * Returns `dtape_fileport_result_no_resources` if the port could not be allocated
 * and `dtape_fileport_result_invalid_port` if the right could not be added to the task.
 */
dtape_fileport_result_t dtape_fileport_makeport(dtape_task_t* task, int fd, uint32_t* out_port_name);

/**
 * Stores a new descriptor (a `dup()` of the one held by the fileport named @p port_name in @p task) in @p out_fd.
 * The caller owns the new descriptor. The task's send right is not consumed.
 *
 * Returns `dtape_fileport_result_invalid_port` if @p port_name does not name a send right to a fileport
 * and `dtape_fileport_result_no_resources` if the descriptor could not be duplicated.
 */
dtape_fileport_result_t dtape_fileport_makefd(dtape_task_t* task, uint32_t port_name, int* out_fd);

void dtape_kqchan_mach_port_destroy(dtape_kqchan_mach_port_t* kqchan);
void dtape_semaphore_destroy(dtape_semaphore_t* semaphore);

void dtape_thread_entering(dtape_thread_t* thread);
void dtape_thread_exiting(dtape_thread_t* thread);
void dtape_thread_set_handles(dtape_thread_t* thread, uintptr_t pthread_handle, uintptr_t dispatch_qaddr);
/**
 * Returns the thread corresponding to the given thread port.
 *
 * @warning It is VERY important that the caller ensures the thread cannot die while we're looking it up.
 *          This can be accomplished, for example, by locking the global thread list before the call.
 */
dtape_thread_t* dtape_thread_for_port(uint32_t thread_port);
void* dtape_thread_context(dtape_thread_t* thread);
int dtape_thread_load_state_from_user(dtape_thread_t* thread, dserver_rpc_architecture_t caller_architecture, uintptr_t thread_state_address, uintptr_t float_state_address);
// sets the exception state of the thread's current user state (NULL: none known)
void dtape_thread_set_exception_state(dtape_thread_t* thread, const dtape_exception_state_t* state);
int dtape_thread_save_state_to_user(dtape_thread_t* thread, dserver_rpc_architecture_t caller_architecture, uintptr_t thread_state_address, uintptr_t float_state_address);
void dtape_thread_process_signal(dtape_thread_t* thread, int bsd_signal_number, int linux_signal_number, int code, uintptr_t signal_address);
void dtape_thread_wait_while_user_suspended(dtape_thread_t* thread);
void dtape_thread_retain(dtape_thread_t* thread);
void dtape_thread_release(dtape_thread_t* thread);
void dtape_thread_sigexc_enter(dtape_thread_t* thread);
void dtape_thread_sigexc_exit(dtape_thread_t* thread);
void dtape_thread_sigexc_enter2(dtape_thread_t* thread);
void dtape_thread_dying(dtape_thread_t* thread);
// takes the waits (for mutexes and condition variables) on the given stack out of their queues; for a stack that's given
// up in the middle of a call. must not be called while the thread runs or with a lock that resuming a thread takes.
void dtape_thread_forget_waits(dtape_thread_t* thread, const void* stack, size_t stack_size);
int dtape_thread_pthread_canceled(dtape_thread_t* thread, int action);
bool dtape_thread_pthread_testcancel(dtape_thread_t* thread);
bool dtape_thread_pthread_markcancel(dtape_thread_t* thread, bool* interrupt);
void dtape_thread_returning_to_user(dtape_thread_t* thread);

/**
 * Reads and optionally changes the task's uid and gid. Passing -1 as `new_uid` or `new_gid` leaves that id unchanged;
 * any other value, including other negative ones such as -2 (`nobody`), is stored as the new id.
 */
void dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid);
// juicebox: the task's effective user and group, and the real ones or -1 while they are the same. takes no lock and needs
// no microthread, so a process that is ending can be asked too.
void dtape_task_owner(dtape_task_t* task, int* uid, int* gid, int* real_uid, int* real_gid);
// juicebox: the task's audit token, all eight words of it; no lock and no microthread either
void dtape_task_token(dtape_task_t* task, uint32_t token[8]);
void dtape_task_real_ids(dtape_task_t* task, int set, int real_uid, int real_gid, int* kept_uid, int* kept_gid);
/**
 * (juicebox) Changes the task's user or group IDs as XNU's setuid(), seteuid() and setreuid() do, or refuses (EPERM): see
 * darlingserver/ids-rule.h for `how`. The IDs as they are after the call are given back either way, as dtape_task_owner() does.
 */
int dtape_task_change_ids(dtape_task_t* task, int how, int first, int second, int* uid, int* gid, int* real_uid, int* real_gid);
/** (juicebox) A program starts: the effective IDs it has become its saved ones. */
void dtape_task_save_ids(dtape_task_t* task);
void dtape_task_retain(dtape_task_t* task);

/**
 * Gives the task a shared message queue region (see darlingserver/mach-sq.h): `s_map` and `q_map` are the server's
 * read-write mappings of the region's two objects (DSQ_S_SIZE and DSQ_Q_SIZE bytes, zero-filled). From now on, plain
 * receive rights the task creates for itself keep their message queues in the region.
 * Returns false (and takes nothing) if the task already has a region. Otherwise the task owns the mappings and gives
 * them to the sq_region_release hook when it is destroyed.
 */
bool dtape_sq_attach(dtape_task_t* task, void* s_map, void* q_map);
void dtape_task_release(dtape_task_t* task);
void dtape_task_dying(dtape_task_t* task);
void dtape_task_set_dyld_info(dtape_task_t* task, uint64_t address, uint64_t length);
void dtape_task_set_sigexc_enabled(dtape_task_t* task, bool enabled);
bool dtape_task_try_resume(dtape_task_t* task);
// (juicebox) suspends the task, as task_suspend() (its suspend count, for task_resume() to lift)
void dtape_task_suspend_user(dtape_task_t* task);
// (juicebox) the task exec makes takes its predecessor's exception mode
void dtape_task_copy_sigexc(dtape_task_t* task, dtape_task_t* from);
// (juicebox: crash reports) what the server knows of a process that dies of a crash, for its crash information
typedef struct dtape_crashinfo {
	int32_t pid;
	int32_t ppid;
	uint32_t uid;
	uint32_t gid;
	int32_t argc;
	int32_t argslen;
	int64_t start_sec;
	int64_t start_usec;
	uint8_t uuid[16];
	uint64_t unique_id;
	uint64_t parent_unique_id;
	uint32_t proc_flags;
	uint32_t cs_flags;
	int32_t cpu_type;
	char name[17];
	char path[1024];
} dtape_crashinfo_t;
// (juicebox: crash reports) the current thread's process dies of `bsd_signal`: offers it as EXC_CRASH, then tells the
// EXC_CORPSE_NOTIFY handler, as XNU does for a corpse; 0: no one took it, 1: a handler answered, 2: the time ran out
int dtape_thread_crash_notify(dtape_thread_t* thread, int bsd_signal, const dtape_crashinfo_t* info, uint32_t timeout_seconds);

/**
 * Invoked when a timer armed by an earlier call to the timer_arm hook expires.
 *
 * It is allowed to be invoked spuriously.
 */
void dtape_timer_fired(void);

void dtape_kqchan_mach_port_modify(dtape_kqchan_mach_port_t* kqchan, uint64_t receive_buffer, uint64_t receive_buffer_size, uint64_t saved_filter_flags);
void dtape_kqchan_mach_port_disable_notifications(dtape_kqchan_mach_port_t* kqchan);
bool dtape_kqchan_mach_port_fill(dtape_kqchan_mach_port_t* kqchan, dserver_kqchan_reply_mach_port_read_t* reply, uint64_t default_buffer, uint64_t default_buffer_size);
bool dtape_kqchan_mach_port_has_events(dtape_kqchan_mach_port_t* kqchan);

void dtape_semaphore_up(dtape_semaphore_t* semaphore);
dtape_semaphore_wait_result_t dtape_semaphore_down(dtape_semaphore_t* semaphore);
bool dtape_semaphore_down_simple(dtape_semaphore_t* semaphore);
/**
 * x86Sim (willi/darlingserver#6): keeps a semaphore usable by a waiter that got it from somewhere it may be destroyed
 * meanwhile: a wait on a destroyed semaphore then fails instead of reading freed memory. Each retain needs a release.
 */
void dtape_semaphore_retain(dtape_semaphore_t* semaphore);
void dtape_semaphore_release(dtape_semaphore_t* semaphore);

/**
 * Makes `host_info()` report @p memory_size bytes of memory; 0 reports the host's memory again.
 */
void dtape_host_set_memory_size(uint64_t memory_size);

uint64_t dtape_debug_task_port_count(dtape_task_t* task);
uint64_t dtape_debug_task_list_ports(dtape_task_t* task, dtape_debug_task_list_ports_iterator_f iterator, void* context);
uint64_t dtape_debug_portset_list_members(dtape_task_t* task, uint32_t portset, dtape_debug_portset_list_members_iterator_f iterator, void* context);
uint64_t dtape_debug_port_list_messages(dtape_task_t* task, uint32_t port, dtape_debug_port_list_messages_iterator_f iterator, void* context);

#ifdef __cplusplus
};
#endif

#endif // _DARLINGSERVER_DUCT_TAPE_H_
