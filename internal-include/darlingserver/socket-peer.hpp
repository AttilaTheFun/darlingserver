#ifndef _DARLINGSERVER_SOCKET_PEER_HPP_
#define _DARLINGSERVER_SOCKET_PEER_HPP_

// juicebox: which process is at a Unix socket's other end, as far as Linux itself confirms it (LOCAL_PEERTOKEN).

#include <optional>
#include <sys/types.h>

namespace DarlingServer {
	// The process that opened the socket at the other end and also used it last. The first is Linux's word, the second the
	// record's (darlingserver/socket-users.h), which the processes write themselves: it can't name anyone Linux doesn't.
	// Nothing where the two differ (an end that was passed on or inherited), where the record went to a newer connection,
	// and where the process that opened that end is gone.
	// `records` is the records' file.
	std::optional<pid_t> confirmedSocketPeer(int socket, int records);
};

#endif // _DARLINGSERVER_SOCKET_PEER_HPP_
