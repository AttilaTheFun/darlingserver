/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _DARLINGSERVER_SHARED_FILE_HPP_
#define _DARLINGSERVER_SHARED_FILE_HPP_

#include <cstdint>
#include <functional>
#include <sys/types.h>

namespace DarlingServer::SharedFile {
	// A descriptor of our own, to read and write, for the file that process `pid` has mapped shared at [start, end), told by its
	// device (major << 32 | minor) and inode; -1, with errno, if there is none.
	//
	// The process may have closed the file since it mapped it, so it is reached by the mapping itself. Linux keeps that way for those
	// with a right in the machine's first user namespace, which the root of any other namespace never has. Where it is refused for
	// that (EPERM, EACCES), and only there, the file is looked for among the descriptors of `keeper()`, a process that holds such
	// memory open (0 or less: there is none). What comes back then is the very same file, looked at again once it is open; otherwise
	// errno is the first way's.
	int open(pid_t pid, uint64_t start, uint64_t end, uint64_t device, uint64_t inode, const std::function<pid_t()>& keeper);

	// Whether the process has code of the file that is at `path` now mapped to run: this very file, whatever its program calls itself.
	bool runs(pid_t pid, const char* path);
};

#endif // _DARLINGSERVER_SHARED_FILE_HPP_
