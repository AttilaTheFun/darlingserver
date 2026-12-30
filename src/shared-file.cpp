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

#include <darlingserver/shared-file.hpp>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

namespace {

bool isFile(const struct stat& st, uint64_t device, uint64_t inode) {
	return S_ISREG(st.st_mode) && st.st_ino == inode && (((uint64_t) major(st.st_dev) << 32) | minor(st.st_dev)) == device;
}

int openFromProcess(pid_t pid, uint64_t device, uint64_t inode) {
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/fd", (int) pid);
	DIR* directory = opendir(path);
	if (!directory) {
		return -1;
	}
	std::vector<int> numbers;
	while (struct dirent* entry = readdir(directory)) {
		if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') {
			numbers.push_back(atoi(entry->d_name));
		}
	}
	closedir(directory);
	// the newest numbers first: what is shared was mostly opened a moment ago
	std::sort(numbers.rbegin(), numbers.rend());
	for (int number : numbers) {
		struct stat st;
		snprintf(path, sizeof(path), "/proc/%d/fd/%d", (int) pid, number);
		// (looked at before it is opened: to open a pipe or a device can wait, or do something)
		if (stat(path, &st) < 0 || !isFile(st, device, inode)) {
			continue;
		}
		int fd = ::open(path, O_RDWR | O_CLOEXEC);
		if (fd < 0) {
			continue;
		}
		// (the number, or the process's, may have become another's meanwhile)
		if (fstat(fd, &st) == 0 && isFile(st, device, inode)) {
			return fd;
		}
		close(fd);
	}
	return -1;
}

} // namespace

int DarlingServer::SharedFile::open(pid_t pid, uint64_t start, uint64_t end, uint64_t device, uint64_t inode, const std::function<pid_t()>& keeper) {
	char path[96];
	snprintf(path, sizeof(path), "/proc/%d/map_files/%llx-%llx", (int) pid, (unsigned long long) start, (unsigned long long) end);
	int fd = ::open(path, O_RDWR | O_CLOEXEC);
	if (fd >= 0 || (errno != EPERM && errno != EACCES)) {
		return fd;
	}
	int refused = errno;
	pid_t holder = keeper();
	if (holder > 0) {
		fd = openFromProcess(holder, device, inode);
	}
	errno = refused;
	return fd;
}
