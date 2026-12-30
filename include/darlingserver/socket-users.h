#ifndef _DARLINGSERVER_SOCKET_USERS_H_
#define _DARLINGSERVER_SOCKET_USERS_H_

// juicebox: who used each end of a Unix stream connection last, which XNU keeps with the socket (LOCAL_PEERPID,
// LOCAL_PEEREPID, LOCAL_PEERTOKEN). libsystem_kernel writes it (its helper/network/sockuser.c) at every call that uses a
// socket. The processes can write what they like here, so whoever trusts by it needs Linux's word too: the server gives a
// peer's token only then (socket-peer.hpp).
//
// Each connection has a record in a file that all processes map. Which record, and which of the two ends a socket is, the
// socket itself says, in SO_MAX_PACING_RATE: 64 bits that Linux keeps with any socket and reads only for network traffic.

#include <stdint.h>

#define SOCKET_USERS_PATH "/dev/shm/darling-socket-users"
#define SOCKET_USERS_RECORDS 131072
#define SOCKET_USERS_OPTION 47 // Linux's SO_MAX_PACING_RATE

// A tag: a mark, which of the two sockets (the one that connects, or a listener, is 0), and the record's number
#define SOCKET_USERS_NUMBER(tag) ((tag) & 0xffffffffffffull)
#define SOCKET_USERS_SIDE(tag) ((int) ((tag) >> 48) & 1)
#define SOCKET_USERS_TAG(number, side) (0x7bull << 56 | (uint64_t) (side) << 48 | (number))
#define SOCKET_USERS_IS_TAG(value) ((value) >> 56 == 0x7b && SOCKET_USERS_NUMBER(value) != 0)

struct socket_users_record {
	uint64_t number; // the one the record is for now
	uint64_t last[2]; // each socket's last user: its pid, and above it when it started
	uint64_t shut; // which ways each socket was shut down: 1 receiving, 2 sending, and 4 and 8 for the second
};
struct socket_users {
	uint64_t taken;
	uint64_t unused[3];
	struct socket_users_record record[SOCKET_USERS_RECORDS];
};

// The last user of the socket at the other end of the one that says `tag`: 0 if that isn't known
static inline uint64_t socket_users_peer(const struct socket_users* all, uint64_t tag) {
	const uint64_t number = SOCKET_USERS_NUMBER(tag);
	if (!SOCKET_USERS_IS_TAG(tag)) {
		return 0;
	}
	const struct socket_users_record* record = &all->record[number % SOCKET_USERS_RECORDS];
	if (__atomic_load_n(&record->number, __ATOMIC_ACQUIRE) != number) {
		return 0;
	}
	const uint64_t last = __atomic_load_n(&record->last[!SOCKET_USERS_SIDE(tag)], __ATOMIC_ACQUIRE);
	// (the record may have gone to a newer connection meanwhile)
	return __atomic_load_n(&record->number, __ATOMIC_ACQUIRE) == number ? last : 0;
}

#endif // _DARLINGSERVER_SOCKET_USERS_H_
