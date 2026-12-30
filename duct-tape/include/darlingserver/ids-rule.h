#ifndef _DARLINGSERVER_DUCT_TAPE_IDS_RULE_H_
#define _DARLINGSERVER_DUCT_TAPE_IDS_RULE_H_

#include <stdbool.h>
#include <stdint.h>

// (juicebox) Which user or group IDs a process may take, as XNU's setuid(), seteuid() and setreuid() (and the same three
// for groups, bsd/kern/kern_prot.c) decide it. A function of its values alone, for the host test (tests/host/ids_rule_test.cpp).

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dtape_ids {
	uint32_t real;
	uint32_t effective;
	uint32_t saved;
} dtape_ids_t;

// the values of the `change_ids` call's `how`; the group's are the user's plus dtape_ids_group
enum {
	dtape_ids_set = 0,           // setuid(first)
	dtape_ids_set_effective = 1, // seteuid(first)
	dtape_ids_set_both = 2,      // setreuid(first: the real one, second: the effective one); -1 leaves one as it is
	dtape_ids_group = 3,
};

#define DTAPE_IDS_UNCHANGED ((uint32_t) -1)

// Whether the change is allowed; `ids` is changed only then. `privileged`: the effective user is root (for groups too).
static inline bool dtape_ids_change(dtape_ids_t* ids, int how, uint32_t first, uint32_t second, bool privileged) {
	const dtape_ids_t old = *ids;

	switch (how) {
		case dtape_ids_set:
			if (first != old.real && first != old.saved && !privileged) {
				return false;
			}
			ids->effective = first;
			if (privileged) {
				ids->real = ids->saved = first;
			}
			return true;

		case dtape_ids_set_effective:
			if (first != old.real && first != old.saved && !privileged) {
				return false;
			}
			ids->effective = first;
			return true;

		case dtape_ids_set_both: {
			const bool real_known = first == DTAPE_IDS_UNCHANGED || first == old.real || first == old.effective || first == old.saved;
			const bool effective_known = second == DTAPE_IDS_UNCHANGED || second == old.effective || second == old.real || second == old.saved;
			if (!(real_known && effective_known) && !privileged) {
				return false;
			}
			if (first != DTAPE_IDS_UNCHANGED) {
				ids->real = first;
			}
			if (second != DTAPE_IDS_UNCHANGED) {
				ids->effective = second;
			}
			// (XNU compares with the values as they were passed, -1 included)
			if (old.saved != first && old.saved != second) {
				ids->saved = ids->effective;
			}
			return true;
		}

		default:
			return false;
	}
}

#ifdef __cplusplus
}
#endif

#endif // _DARLINGSERVER_DUCT_TAPE_IDS_RULE_H_
