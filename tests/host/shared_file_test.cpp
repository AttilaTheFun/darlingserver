// Runs the real DarlingServer::SharedFile::open() of src/shared-file.cpp. Its calls of open() come through __wrap_open here
// (ld --wrap), which refuses the way through the mapping as Linux does in a user namespace, or puts another file under a descriptor's
// number after it was looked at.
#include <darlingserver/shared-file.hpp>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

static int failures = 0;
static int checks = 0;

static void check(bool ok, const char* what) {
	checks++;
	if (!ok) {
		failures++;
		printf("FAIL: %s (errno %d)\n", what, errno);
	}
}

static int mappingError = 0; // what the way through the mapping answers; 0: a descriptor of `mappingFile`
static int mappingFile = -1;
static int swapNumber = -1; // this descriptor's number is given to `swapFile` just before it is opened through /proc
static int swapFile = -1;
static int opened = 0; // files opened through /proc/<pid>/fd

extern "C" int __real_open(const char* path, int flags, ...);
extern "C" int __wrap_open(const char* path, int flags, ...) {
	if (strstr(path, "/map_files/")) {
		if (mappingError) {
			errno = mappingError;
			return -1;
		}
		return fcntl(mappingFile, F_DUPFD_CLOEXEC, 0);
	}
	if (strstr(path, "/fd/")) {
		opened++;
		if (swapNumber >= 0) {
			dup2(swapFile, swapNumber);
		}
	}
	return __real_open(path, flags);
}

struct File {
	int fd;
	uint64_t device, inode;
	explicit File(const char* text): fd(memfd_create("test", MFD_CLOEXEC)) {
		struct stat st;
		if (fd < 0 || write(fd, text, strlen(text)) < 0 || fstat(fd, &st) < 0)
			abort();
		device = ((uint64_t) major(st.st_dev) << 32) | minor(st.st_dev);
		inode = st.st_ino;
	}
};

static bool holds(int fd, const char* text) {
	char have[32] = {};
	return pread(fd, have, sizeof(have) - 1, 0) == (ssize_t) strlen(text) && !strcmp(have, text);
}

static int descriptors() {
	int count = 0;
	DIR* directory = opendir("/proc/self/fd");
	while (readdir(directory))
		count++;
	closedir(directory);
	return count;
}

static int asked = 0;
static pid_t keeper() {
	asked++;
	return getpid();
}
static pid_t noKeeper() {
	asked++;
	return 0;
}

// opens the file that `device` and `inode` name; the descriptor, or -1 with `error`
static int get(uint64_t device, uint64_t inode, pid_t (*who)(), int* error) {
	asked = opened = 0;
	errno = 0;
	int fd = DarlingServer::SharedFile::open(getpid(), 0x1000, 0x2000, device, inode, who);
	*error = errno;
	return fd;
}

int main() {
	File wanted("wanted"), other("other");
	int error, fd;

	mappingFile = wanted.fd;
	fd = get(wanted.device, wanted.inode, keeper, &error);
	check(fd >= 0 && holds(fd, "wanted"), "the way through the mapping is used where Linux allows it");
	check(asked == 0, "and nobody else's descriptors are looked at then");
	close(fd);

	for (int refused : { EPERM, EACCES }) {
		mappingError = refused;
		int before = descriptors();
		fd = get(wanted.device, wanted.inode, keeper, &error);
		check(fd >= 0 && fd != wanted.fd && holds(fd, "wanted"), "refused: the same file from the keeper's descriptors");
		check(pwrite(fd, "W", 1, 0) == 1 && holds(wanted.fd, "Wanted") && pwrite(wanted.fd, "w", 1, 0) == 1, "it is the very same memory, to write too");
		check((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0, "closed in programs started from here");
		close(fd);

		fd = get(wanted.device, wanted.inode + 1000000, keeper, &error);
		check(fd == -1 && error == refused && opened == 0, "no file with this inode: the first error, and nothing opened");
		fd = get(wanted.device + 1, wanted.inode, keeper, &error);
		check(fd == -1 && error == refused && opened == 0, "the inode of another device's file: the first error, and nothing opened");
		fd = get(wanted.device, wanted.inode, noKeeper, &error);
		check(fd == -1 && error == refused && opened == 0, "no keeper: the first error");

		// the number is another file's by the time it is opened
		swapNumber = dup(wanted.fd);
		swapFile = other.fd;
		int only = swapNumber;
		int kept = wanted.fd;
		wanted.fd = fcntl(kept, F_DUPFD_CLOEXEC, 500); // (out of the way: found last, then swapped as well)
		close(kept);
		int two = descriptors();
		struct stat st;
		fd = get(wanted.device, wanted.inode, [] { asked++; close(500); return getpid(); }, &error);
		check(fd == -1 && error == refused, "a file swapped in between look and open: the first error, not the other file");
		check(opened == 1, "it had been opened, so it was the second look that told");
		check(descriptors() == two - 1, "and it isn't left open");
		check(fstat(only, &st) == 0 && st.st_ino == other.inode && holds(other.fd, "other"), "the other file is as it was");
		swapNumber = -1;
		close(only);
		wanted = File("wanted");
		check(descriptors() == before, "no descriptor is left open");
	}

	int ends[2];
	struct stat st;
	if (pipe(ends) < 0 || fstat(ends[0], &st) < 0)
		abort();
	fd = get(((uint64_t) major(st.st_dev) << 32) | minor(st.st_dev), st.st_ino, keeper, &error);
	check(fd == -1 && error == EACCES && opened == 0, "a pipe is never opened");

	mappingError = ENOENT;
	fd = get(wanted.device, wanted.inode, keeper, &error);
	check(fd == -1 && error == ENOENT && asked == 0, "any other error is given back, and nobody's descriptors are looked at");

	// which program a process runs: told by the file it has mapped, not by a name
	using DarlingServer::SharedFile::runs;
	char mine[4096] = {}, folder[] = "/tmp/shared-file.XXXXXX";
	if (readlink("/proc/self/exe", mine, sizeof(mine) - 1) < 0 || !mkdtemp(folder))
		abort();
	const std::string copy = std::string(folder) + "/" + (strrchr(mine, '/') + 1), linked = std::string(folder) + "/link";
	std::filesystem::copy_file(mine, copy);
	std::filesystem::create_symlink(mine, linked);
	check(runs(getpid(), mine), "this program's own file");
	check(runs(getpid(), linked.c_str()), "by a link to it");
	check(!runs(getpid(), copy.c_str()), "not a copy with the same name");
	int data = __real_open(copy.c_str(), O_RDONLY | O_CLOEXEC);
	void* seen = mmap(nullptr, 4096, PROT_READ, MAP_PRIVATE, data, 0);
	check(seen != MAP_FAILED && !runs(getpid(), copy.c_str()), "not a file that it has only mapped to read");
	std::filesystem::remove(copy);
	check(!runs(getpid(), copy.c_str()), "not one that isn't there");
	check(!runs(0x7ffffffe, mine), "no such process");
	std::filesystem::remove_all(folder);

	printf("%d checks, %d failures\n", checks, failures);
	return failures != 0;
}
