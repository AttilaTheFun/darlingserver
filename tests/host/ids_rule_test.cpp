// dtape_ids_change() (duct-tape/include/darlingserver/ids-rule.h) against what XNU's setuid(), seteuid() and setreuid()
// allow and leave behind. The expected values are written out by hand from bsd/kern/kern_prot.c, not computed by the rule.
#include <darlingserver/ids-rule.h>

#include <cstdio>

static int checks = 0, wrong = 0;

static void check(const char* what, dtape_ids_t ids, int how, uint32_t first, uint32_t second, bool allowed, dtape_ids_t after) {
	const dtape_ids_t before = ids;
	const bool got = dtape_ids_change(&ids, how, first, second, before.effective == 0);
	++checks;
	if (got != allowed || ids.real != after.real || ids.effective != after.effective || ids.saved != after.saved) {
		++wrong;
		printf("WRONG: %s: %s, now %u %u %u; expected %s, %u %u %u\n", what, got ? "allowed" : "refused", ids.real, ids.effective,
			ids.saved, allowed ? "allowed" : "refused", after.real, after.effective, after.saved);
	}
}

int main() {
	const uint32_t same = DTAPE_IDS_UNCHANGED, nobody = (uint32_t) -2;
	const dtape_ids_t user = { 501, 501, 501 }, root = { 0, 0, 0 };
	const dtape_ids_t setid = { 501, 0, 0 };     // a set-user-ID root program, started by a user
	const dtape_ids_t lowered = { 501, 501, 0 }; // ... after seteuid(getuid())

	// an ordinary user gets nothing new
	check("user: setuid(0)", user, dtape_ids_set, 0, 0, false, user);
	check("user: setuid(502)", user, dtape_ids_set, 502, 0, false, user);
	check("user: setuid(nobody)", user, dtape_ids_set, nobody, 0, false, user);
	check("user: setuid(501)", user, dtape_ids_set, 501, 0, true, user);
	check("user: seteuid(0)", user, dtape_ids_set_effective, 0, 0, false, user);
	check("user: seteuid(501)", user, dtape_ids_set_effective, 501, 0, true, user);
	check("user: setreuid(0, 0)", user, dtape_ids_set_both, 0, 0, false, user);
	check("user: setreuid(-1, 0)", user, dtape_ids_set_both, same, 0, false, user);
	check("user: setreuid(0, -1)", user, dtape_ids_set_both, 0, same, false, user);
	check("user: setreuid(501, 0)", user, dtape_ids_set_both, 501, 0, false, user);
	check("user: setreuid(-1, -1)", user, dtape_ids_set_both, same, same, true, user);
	check("user: setreuid(501, 501)", user, dtape_ids_set_both, 501, 501, true, user);

	// root may take any, and setuid() leaves no way back
	check("root: setuid(501)", root, dtape_ids_set, 501, 0, true, user);
	check("root: setuid(nobody)", root, dtape_ids_set, nobody, 0, true, { nobody, nobody, nobody });
	check("root: seteuid(501)", root, dtape_ids_set_effective, 501, 0, true, { 0, 501, 0 });
	check("root: setreuid(501, 501)", root, dtape_ids_set_both, 501, 501, true, user);
	check("root: setreuid(-1, 501)", root, dtape_ids_set_both, same, 501, true, { 0, 501, 501 });
	check("root: setreuid(0, 501)", root, dtape_ids_set_both, 0, 501, true, { 0, 501, 0 });

	// a daemon that works for a user a while, and comes back
	check("root as a user: seteuid(0)", { 0, 501, 0 }, dtape_ids_set_effective, 0, 0, true, root);
	check("root as a user: setuid(0)", { 0, 501, 0 }, dtape_ids_set, 0, 0, true, root);
	check("root as a user: seteuid(502)", { 0, 501, 0 }, dtape_ids_set_effective, 502, 0, false, { 0, 501, 0 });

	// a set-user-ID program
	check("set-user-ID: setuid(0)", setid, dtape_ids_set, 0, 0, true, root);
	check("set-user-ID: seteuid(501)", setid, dtape_ids_set_effective, 501, 0, true, lowered);
	check("set-user-ID: setuid(501)", setid, dtape_ids_set, 501, 0, true, user);
	check("set-user-ID, lowered: seteuid(0)", lowered, dtape_ids_set_effective, 0, 0, true, setid);
	check("set-user-ID, lowered: setuid(501)", lowered, dtape_ids_set, 501, 0, true, lowered);
	check("set-user-ID, lowered: setreuid(501, 501)", lowered, dtape_ids_set_both, 501, 501, true, user);
	check("set-user-ID, lowered: setreuid(0, 501)", lowered, dtape_ids_set_both, 0, 501, true, { 0, 501, 0 });
	check("set-user-ID, swapped: setreuid(0, 501)", setid, dtape_ids_set_both, 0, 501, true, { 0, 501, 0 });

	// groups follow the same rule, but being root is a matter of the user
	dtape_ids_t group = { 20, 20, 20 };
	++checks;
	if (dtape_ids_change(&group, dtape_ids_set, 0, 0, false) || group.effective != 20) {
		++wrong;
		printf("WRONG: a group of root's taken by a user\n");
	}
	group = { 0, 0, 0 };
	++checks;
	if (!dtape_ids_change(&group, dtape_ids_set, 20, 0, true) || group.real != 20 || group.saved != 20) {
		++wrong;
		printf("WRONG: root's setgid(20)\n");
	}
	group = { 20, 0, 0 }; // (an effective group 0 isn't root)
	++checks;
	if (dtape_ids_change(&group, dtape_ids_set, 80, 0, false)) {
		++wrong;
		printf("WRONG: group 80 taken with the effective group 0\n");
	}
	++checks;
	if (dtape_ids_change(&group, 7, 0, 0, true)) {
		++wrong;
		printf("WRONG: an unknown way was allowed\n");
	}

	printf("%d checks, %d wrong\n", checks, wrong);
	return wrong != 0;
}
