#include <darlingserver/socket-peer.hpp>
#include <darlingserver/socket-users.h>

#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <fstream>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

#ifndef SO_PEERPIDFD
	#define SO_PEERPIDFD 77
#endif

// A process as the records have it: its number where the container's processes see it (the last of NSpid), and above that
// when it started, in clock ticks (field 22 of its stat, counted from the name's bracket as a name can hold anything).
// 0 if there is none.
static uint64_t asRecorded(pid_t process) {
	std::ifstream status("/proc/" + std::to_string(process) + "/status");
	uint32_t number = 0;
	for (std::string line; std::getline(status, line);) {
		if (line.rfind("NSpid:", 0) == 0) {
			std::istringstream numbers(line.substr(6));
			while (numbers >> number) {}
			break;
		}
	}
	std::ifstream file("/proc/" + std::to_string(process) + "/stat");
	std::string line, field;
	if (!std::getline(file, line) || line.rfind(')') == std::string::npos) {
		return 0;
	}
	std::istringstream fields(line.substr(line.rfind(')') + 1));
	for (int index = 3; index <= 22; ++index) {
		if (!(fields >> field)) {
			return 0;
		}
	}
	return number == 0 ? 0 : std::strtoull(field.c_str(), nullptr, 10) << 32 | number;
};

// The record's word for who used the other end last; 0 if there is none
static uint64_t recordedPeer(int records, uint64_t tag) {
	const uint64_t number = SOCKET_USERS_NUMBER(tag);
	const off_t place = offsetof(struct socket_users, record) + (number % SOCKET_USERS_RECORDS) * sizeof(struct socket_users_record);
	struct socket_users_record record;
	uint64_t after;
	// (read, not mapped: whoever can write the file could also make it shorter. The number is read again, as the record may
	// have gone to a newer connection meanwhile)
	if (!SOCKET_USERS_IS_TAG(tag) || pread(records, &record, sizeof(record), place) != sizeof(record) || record.number != number
		|| pread(records, &after, sizeof(after), place) != sizeof(after) || after != number) {
		return 0;
	}
	return record.last[!SOCKET_USERS_SIDE(tag)];
};

std::optional<pid_t> DarlingServer::confirmedSocketPeer(int socket, int records) {
	uint64_t tag = 0;
	struct ucred opener;
	socklen_t tagLength = sizeof(tag), openerLength = sizeof(opener);
	if (getsockopt(socket, SOL_SOCKET, SOCKET_USERS_OPTION, &tag, &tagLength) < 0 || tagLength != sizeof(tag)
		|| getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &opener, &openerLength) < 0 || opener.pid <= 0) {
		return std::nullopt;
	}
	const uint64_t last = recordedPeer(records, tag);
	if (last == 0 || last != asRecorded(opener.pid)) {
		return std::nullopt;
	}

	// The opener has to be running still: its number could be another process's by now. (Asked last: running now, it had the
	// number above too. A kernel before 6.5 can't say, and the time it started has to do.)
	int process = -1;
	socklen_t processLength = sizeof(process);
	if (getsockopt(socket, SOL_SOCKET, SO_PEERPIDFD, &process, &processLength) == 0) {
		struct pollfd ended = { process, POLLIN, 0 };
		const int answer = poll(&ended, 1, 0);
		close(process);
		if (answer != 0) {
			return std::nullopt;
		}
	} else if (errno != ENOPROTOOPT) {
		return std::nullopt;
	}
	return opener.pid;
};
