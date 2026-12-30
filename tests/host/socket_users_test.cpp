// The records of who used a Unix socket last (include/darlingserver/socket-users.h): a tag stays with the socket whoever
// has a descriptor for it, and only a socket that has one, whose record is still its own, says who its peer is. The
// processes write the records themselves, so the server (src/socket-peer.cpp) answers only where Linux names the same one.
#include <darlingserver/socket-peer.hpp>
#include <darlingserver/socket-users.h>

#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int checks = 0, wrong = 0;

static void check(const char* what, uint64_t got, uint64_t expected) {
	++checks;
	if (got != expected) {
		++wrong;
		printf("WRONG: %s: %llx, expected %llx\n", what, (unsigned long long) got, (unsigned long long) expected);
	}
}

static uint64_t tagOf(int fd) {
	uint64_t tag = 0;
	socklen_t length = sizeof(tag);
	return getsockopt(fd, SOL_SOCKET, SOCKET_USERS_OPTION, &tag, &length) == 0 && length == sizeof(tag) ? tag : 0;
}

// A process as the records have it
static uint64_t asRecorded(pid_t process) {
	std::ifstream file("/proc/" + std::to_string(process) + "/stat");
	std::string line, field;
	std::getline(file, line);
	std::istringstream fields(line.substr(line.rfind(')') + 1));
	for (int index = 3; index <= 22; ++index) {
		fields >> field;
	}
	return std::strtoull(field.c_str(), nullptr, 10) << 32 | static_cast<uint32_t>(process);
}

static FILE* records;
static const uint64_t newest = SOCKET_USERS_RECORDS + 9ull;

static void write(uint64_t number, uint64_t first, uint64_t second) {
	const struct socket_users_record record = { number, { first, second }, 0 };
	fseeko(records, offsetof(struct socket_users, record) + 9 * sizeof(record), SEEK_SET);
	fwrite(&record, sizeof(record), 1, records);
	fflush(records);
}

static void tag(int fd, int side) {
	const uint64_t tag = SOCKET_USERS_TAG(newest, side);
	setsockopt(fd, SOL_SOCKET, SOCKET_USERS_OPTION, &tag, sizeof(tag));
}

// The process confirmed at fd's other end; 0 if none is
static uint64_t confirmed(int fd) {
	const auto peer = DarlingServer::confirmedSocketPeer(fd, fileno(records));
	return peer ? static_cast<uint64_t>(*peer) : 0;
}

static void confirmedPeers() {
	const pid_t me = getpid();
	const uint64_t mine = asRecorded(me), parents = asRecorded(getppid());
	struct sockaddr_un address = { AF_UNIX, {} };
	snprintf(address.sun_path + 1, sizeof(address.sun_path) - 1, "socket-users-test-%d", me);
	int ready[2], go[2], pair[2];
	char byte;

	records = tmpfile();
	const int listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (!records || pipe(ready) < 0 || pipe(go) < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0
		|| bind(listener, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) < 0 || listen(listener, 1) < 0) {
		perror("setup");
		++wrong;
		return;
	}
	// one program listens by itself, the other connects by itself
	const pid_t child = fork();
	if (child == 0) {
		const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
		tag(fd, 0);
		_exit(connect(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) < 0 || ::write(ready[1], "", 1) != 1
			|| read(go[0], &byte, 1) != 1);
	}
	const int accepted = accept(listener, nullptr, nullptr);
	if (read(ready[0], &byte, 1) != 1) {
		++wrong;
	}
	tag(accepted, 1);
	const uint64_t childs = asRecorded(child);
	check("no record yet", confirmed(accepted), 0);
	write(newest, childs, mine);
	check("who connected by itself", confirmed(accepted), child);
	write(newest, mine, mine);
	check("a record that names another", confirmed(accepted), 0);
	write(newest, parents, mine);
	check("... and one that isn't there at all", confirmed(accepted), 0);
	write(newest, childs + (1ull << 32), mine);
	check("the number of a process that started later", confirmed(accepted), 0);
	write(newest + SOCKET_USERS_RECORDS, childs, mine);
	check("a record given to a newer connection", confirmed(accepted), 0);

	// (who listened: the child's end, looked at from here)
	const int client = socket(AF_UNIX, SOCK_STREAM, 0);
	tag(client, 0);
	write(newest, mine, mine);
	check("not connected", confirmed(client), 0);
	if (connect(client, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) < 0) {
		++wrong;
	}
	check("who listens by itself, not accepted yet", confirmed(client), me);
	write(newest, mine, childs);
	check("a listener that another process uses", confirmed(client), 0);

	// an end that was passed on: Linux names who made it, the record who used it
	tag(pair[0], 0);
	tag(pair[1], 1);
	write(newest, mine, mine);
	check("a pair of one's own", confirmed(pair[0]), me);
	write(newest, mine, childs);
	check("an end passed on", confirmed(pair[0]), 0);

	write(newest, childs, mine);
	check("still who connected", confirmed(accepted), child);
	if (::write(go[1], "", 1) != 1 || waitpid(child, nullptr, 0) != child) {
		++wrong;
	}
	check("who connected has ended", confirmed(accepted), 0);
	check("no records", DarlingServer::confirmedSocketPeer(pair[0], -1).has_value(), 0);
}

int main() {
	auto all = std::make_unique<struct socket_users>();
	const uint64_t number = SOCKET_USERS_RECORDS + 7ull;
	auto& record = all->record[7];
	int fds[2];

	record = { number, { 100, 200 }, 0 };
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0) {
		perror("socketpair");
		return 1;
	}
	check("a new socket has no tag", SOCKET_USERS_IS_TAG(tagOf(fds[0])), 0);
	check("a new socket's peer", socket_users_peer(all.get(), tagOf(fds[0])), 0);
	for (int side = 0; side < 2; ++side) {
		const uint64_t tag = SOCKET_USERS_TAG(number, side);
		check("a tag is taken", setsockopt(fds[side], SOL_SOCKET, SOCKET_USERS_OPTION, &tag, sizeof(tag)), 0);
	}
	const int copy = dup(fds[1]);
	check("the first's peer", socket_users_peer(all.get(), tagOf(fds[0])), 200);
	check("the second's peer", socket_users_peer(all.get(), tagOf(fds[1])), 100);
	check("... by another descriptor", socket_users_peer(all.get(), tagOf(copy)), 100);

	record.number = number + SOCKET_USERS_RECORDS; // (a newer connection has the record)
	check("a record given away", socket_users_peer(all.get(), tagOf(fds[0])), 0);
	check("no tag", socket_users_peer(all.get(), number), 0);
	check("Linux's own value", socket_users_peer(all.get(), ~0ull), 0);
	check("a tag without a number", socket_users_peer(all.get(), SOCKET_USERS_TAG(0ull, 0)), 0);

	confirmedPeers();

	printf("%d checks, %d wrong\n", checks, wrong);
	return wrong != 0;
}
