#ifndef _DARLINGSERVER_DUCT_TAPE_TASK_H_
#define _DARLINGSERVER_DUCT_TAPE_TASK_H_

#include <kern/task.h>

#include <darlingserver/rpc.h>
#include <darlingserver/duct-tape/condvar.h>
#include <darlingserver/duct-tape/types.h>

typedef struct dtape_task dtape_task_t;

struct proc_ident {
	dtape_eternal_id_t eid;
};

struct dtape_task {
	void* context;
	uint32_t saved_pid;
	dserver_rpc_architecture_t architecture;
	bool has_sigexc;
	void* p_pthhash;
	uint64_t dyld_info_addr;
	uint64_t dyld_info_length;
	dtape_mutex_t dyld_info_lock;
	dtape_condvar_t dyld_info_condvar;
	struct proc_ident p_ident;
	// role set with task_policy_set(TASK_CATEGORY_POLICY); TASK_UNSPECIFIED until set
	_Atomic int category_role;
	// the task's shared message queue region (see mach_sq.h); NULL until it asks for one
	struct dtape_sq_region* sq_region;
	// odd while the audit token changes (see dtape_task_audit_token())
	uint32_t audit_token_seq;
	// the real IDs kept while they differ from the effective ones (-1: none), under the task lock
	int32_t kept_real_uid;
	int32_t kept_real_gid;
	// the saved IDs: the effective ones as the program started, until a call sets them (see darlingserver/ids-rule.h)
	uint32_t saved_uid;
	uint32_t saved_gid;
	// (juicebox: crash reports) the crash information (kcdata) of the task as it dies of a crash, or NULL
	void* corpse_info;
	size_t corpse_info_size;
	// a thread didn't stop in time for this suspension, so nobody waits for it again (see dtape_task_wait_still())
	bool not_still;
	struct task xnu_task;
};

__attribute__((always_inline))
static dtape_task_t* dtape_task_for_xnu_task(task_t xnu_task) {
	if (!xnu_task) {
		return NULL;
	}
	return (dtape_task_t*)((char*)xnu_task - offsetof(dtape_task_t, xnu_task));
};

// The task's audit token, whole. It can change while another worker reads it, so it's read as a sequence lock's data:
// writers hold the task lock and bracket a change with dtape_task_audit_token_change_begin()/_end().
static inline audit_token_t dtape_task_audit_token(task_t xnu_task) {
	dtape_task_t* task = dtape_task_for_xnu_task(xnu_task);
	audit_token_t token;
	uint32_t before, after;
	do {
		before = __atomic_load_n(&task->audit_token_seq, __ATOMIC_ACQUIRE);
		for (int i = 0; i < 8; ++i) {
			token.val[i] = __atomic_load_n(&xnu_task->audit_token.val[i], __ATOMIC_RELAXED);
		}
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		after = __atomic_load_n(&task->audit_token_seq, __ATOMIC_RELAXED);
	} while ((before & 1) || before != after);
	return token;
};

static inline void dtape_task_audit_token_change_begin(task_t xnu_task) {
	dtape_task_t* task = dtape_task_for_xnu_task(xnu_task);
	__atomic_store_n(&task->audit_token_seq, task->audit_token_seq + 1, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
};

static inline void dtape_task_audit_token_set(task_t xnu_task, int index, unsigned int value) {
	__atomic_store_n(&xnu_task->audit_token.val[index], value, __ATOMIC_RELAXED);
};

static inline void dtape_task_audit_token_change_end(task_t xnu_task) {
	dtape_task_t* task = dtape_task_for_xnu_task(xnu_task);
	__atomic_store_n(&task->audit_token_seq, task->audit_token_seq + 1, __ATOMIC_RELEASE);
};

void dtape_task_init(void);

#endif // _DARLINGSERVER_DUCT_TAPE_TASK_H_
