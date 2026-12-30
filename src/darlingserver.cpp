/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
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

#define _GNU_SOURCE 1
#include <sys/personality.h>
#include <stdio.h>
#include <unistd.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <errno.h>
#include <string.h>
#include <stdbool.h>
#include <sys/prctl.h>
#include <sys/utsname.h>
#include <dirent.h>
#include <sys/stat.h>
#include <pwd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <iostream>
#include <linux/sched.h>
#include <sys/syscall.h>
#include <sys/signal.h>
#include <sys/socket.h>
#include <filesystem>
#include <climits>
#include <string>
#include <sys/wait.h>
#include <sysexits.h>
#include <grp.h>
#include <vector>
#include <algorithm>

#include <darling-config.h>

#include <darlingserver/server.hpp>
#include <darlingserver/config.hpp>
#include <darlingserver/platform-identity.hpp>
#include <darlingserver/prefix-setup.hpp>
#include <darlingserver/run-mode.hpp>

#ifndef DARLINGSERVER_INIT_PROCESS
	#define DARLINGSERVER_INIT_PROCESS "/sbin/launchd"
#endif

#if DSERVER_ASAN
	#include <sanitizer/lsan_interface.h>
#endif

// TODO: most of the code here was ported over from startup/darling.c; we should C++-ify it.

// How this process was started. Root until main() has looked at the kernel's facts about the process;
// only Root has privileges to take care with.
static DarlingServer::RunMode::Mode runMode = DarlingServer::RunMode::Mode::Root;

static bool runningAsRoot() {
	return runMode == DarlingServer::RunMode::Mode::Root;
}

// The user's directory of this kind (an xdg-user-dirs name such as "DOWNLOAD"), exactly as
// xdg-user-dir prints it, including its fallback to $HOME (or $HOME/Desktop) when the file or the
// entry is missing. The configuration file is read and parsed here rather than by running
// xdg-user-dir, a shell script that sources it: this runs with the user's ids only, and nothing the
// user configures gets to run. An empty result (xdg-user-dir printing an empty line) means no link.
static bool xdgDirectory(const std::string& config, const char* name, const char* home, std::string& dir)
{
	dir = DarlingServer::PrefixSetup::userDirOrDefault(config, name, home);
	return !dir.empty();
}

// Reads the user's user-dirs.dirs, from $XDG_CONFIG_HOME or else ~/.config. Without one, contents
// stays empty and every directory gets xdg-user-dir's fallback.
static bool readUserDirsConfig(const char* home, std::string& contents)
{
	const char* configHome = getenv("XDG_CONFIG_HOME");
	std::string path = (configHome && configHome[0] == '/') ? std::string(configHome) : std::string(home) + "/.config";
	path += "/user-dirs.dirs";

	int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return false;

	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
	{
		close(fd);
		return false;
	}

	char buffer[4096];
	ssize_t got;
	while (contents.size() < 65536 && (got = read(fd, buffer, sizeof(buffer))) > 0)
		contents.append(buffer, got);
	close(fd);
	return true;
}

void setupUserHome(const char* prefix, uid_t originalUID)
{
	char buf[4096], buf2[4096];

	snprintf(buf, sizeof(buf), "%s/Users", prefix);

	// Remove the old /Users symlink that may exist
	unlink(buf);

	// mkdir /Users
	mkdir(buf, 0777);

	// mkdir /Users/Shared
	strcat(buf, "/Shared");
	mkdir(buf, 0777);

	const char* home = getenv("HOME");

	const char* login = NULL;
	struct passwd* pw = getpwuid(originalUID);

	if (pw != NULL)
		login = pw->pw_name;

	if (!login)
		login = getlogin();

	if (!login)
	{
		fprintf(stderr, "Cannot determine your user name\n");
		exit(1);
	}
	if (!home)
	{
		fprintf(stderr, "Cannot determine your home directory\n");
		exit(1);
	}

	snprintf(buf, sizeof(buf), "%s/Users/%s", prefix, login);

	// mkdir /Users/$LOGIN
	mkdir(buf, 0755);

	snprintf(buf2, sizeof(buf2), "/Volumes/SystemRoot%s", home);

	strcat(buf, "/LinuxHome");
	unlink(buf);

	// symlink /Users/$LOGIN/LinuxHome -> $HOME
	symlink(buf2, buf);

	std::string userDirsConfig;
	readUserDirsConfig(home, userDirsConfig);

	static const char* xdgmap[][2] = {
		{ "DESKTOP", "Desktop" },
		{ "DOWNLOAD", "Downloads" },
		{ "PUBLICSHARE", "Public" },
		{ "DOCUMENTS", "Documents" },
		{ "MUSIC", "Music" },
		{ "PICTURES", "Pictures" },
		{ "VIDEOS", "Movies" },
	};

	for (int i = 0; i < sizeof(xdgmap) / sizeof(xdgmap[0]); i++)
	{
		std::string dir;
		if (!xdgDirectory(userDirsConfig, xdgmap[i][0], home, dir))
			continue;

		snprintf(buf2, sizeof(buf2), "/Volumes/SystemRoot%s", dir.c_str());
		snprintf(buf, sizeof(buf), "%s/Users/%s/%s", prefix, login, xdgmap[i][1]);

		unlink(buf);
		symlink(buf2, buf);
	}

	// Give the home what a new macOS account gets: what it lacks of the user template. This is where
	// Library/Preferences comes from, which applications write into without checking it exists.
	snprintf(buf, sizeof(buf), "%s/Users/%s", prefix, login);
	int homeFd = open(buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	std::string templatePath = DarlingServer::Config::libexecPath() + "/System/Library/User Template";
	int templateFd = open(templatePath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (homeFd >= 0 && templateFd >= 0) {
		DarlingServer::PrefixSetup::fillTree(templateFd, homeFd);
	}
	if (homeFd >= 0) {
		close(homeFd);
	}
	if (templateFd >= 0) {
		close(templateFd);
	}
}

void setupCoredumpPattern(void)
{
	FILE* f = fopen("/proc/sys/kernel/core_pattern", "w");
	if (f != NULL)
	{
		// This is how macOS saves core dumps
		fputs("/cores/core.%p\n", f);
		fclose(f);
	}
}

static void wipeDir(const char* dirpath)
{
	char path[4096];
	struct dirent* ent;
	DIR* dir = opendir(dirpath);

	if (!dir)
		return;

	while ((ent = readdir(dir)) != NULL)
	{
		if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
			continue;

		snprintf(path, sizeof(path), "%s/%s", dirpath, ent->d_name);

		if (ent->d_type == DT_DIR)
		{
			wipeDir(path);
			rmdir(path);
		}
		else if (ent->d_type == DT_SOCK)
		{
			/* Leave sockets alone. wipeDir runs on every container start, and
			 * /var/run is where out-of-container services put their
			 * listeners - a host service binding a socket under the prefix has
			 * it deleted out from under it at every boot, so a guest can never
			 * connect to it. Nothing here owns a socket: the container's own
			 * state in this directory is files and directories, and the one
			 * socket the container itself needs (shellspawn.sock) is created
			 * after this runs. */
		}
		else
			unlink(path);
	}

	closedir(dir);
}

static void darlingPreInit(const char* prefix)
{
	// TODO: Run /usr/libexec/makewhatis
	// Clear runtime state, not /var/tmp files that applications may need
	// across separate server invocations using the same prefix.
	const char* dirs[] = {
		"/var/run"
	};

	char fullpath[4096];
	strcpy(fullpath, prefix);
	const size_t prefixLen = strlen(fullpath);

	for (size_t i = 0; i < sizeof(dirs)/sizeof(dirs[0]); i++)
	{
		fullpath[prefixLen] = 0;
		strcat(fullpath, dirs[i]);
		wipeDir(fullpath);
	}
}

static void detachStdio(void)
{
	int fd = open("/dev/null", O_RDWR);

	if (fd < 0)
		return;

	dup2(fd, STDIN_FILENO);
	const char* log = getenv("DSERVER_INIT_LOG");
	int out = (log && log[0] == '/') ? open(log, O_WRONLY | O_CREAT | O_APPEND, 0644) : -1;
	dup2(out >= 0 ? out : fd, STDOUT_FILENO);
	dup2(out >= 0 ? out : fd, STDERR_FILENO);
	if (out > STDERR_FILENO)
		close(out);

	if (fd > STDERR_FILENO)
		close(fd);
}

void spawnLaunchd(const char* prefix)
{
	puts("Bootstrapping the container with launchd...");

	// putenv("KQUEUE_DEBUG=1");

	auto tmp = (std::string(prefix) + "/.darlingserver.sock");

	const char* initPath = getenv("DSERVER_INIT");

	if (!initPath) {
		initPath = DARLINGSERVER_INIT_PROCESS;
	}

	const std::string& libexec = DarlingServer::Config::libexecPath();
	setenv("__mldr_DYLD_ROOT_PATH", libexec.c_str(), 1);
	setenv("__mldr_sockpath", tmp.c_str(), 1);

	// Without a PID namespace launchd is not process 1 and has no procfs of its own; it is told so.
	// This is the server's own finding about itself, not a setting taken from anyone's environment.
	if (runMode == DarlingServer::RunMode::Mode::NonRoot) {
		setenv("DARLING_NONROOT", "1", 1);
	} else {
		unsetenv("DARLING_NONROOT");
	}

	// These describe the host user and its host paths. launchd sets them for
	// each job from the job's own account, but never replaces inherited ones.
	static const char* const hostIdentityVars[] = { "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR" };
	for (const char* var: hostIdentityVars) {
		unsetenv(var);
	}

	// inherited by every process of the container
	personality(personality(0xffffffff) | ADDR_COMPAT_LAYOUT);
	detachStdio();
	std::string mldrPath = DarlingServer::Config::defaultMldrPath();
	std::string vchrootArg0 = "mldr!" + libexec + "/usr/libexec/darling/vchroot";
	execl(mldrPath.c_str(), vchrootArg0.c_str(), "vchroot", prefix, initPath, NULL);

	fprintf(stderr, "Failed to exec launchd: %s\n", strerror(errno));
	abort();
}

static bool testEnvVar(const char* var_name) {
	const char* var = getenv(var_name);

	if (!var) {
		return false;
	}

	auto len = strlen(var);

	if (len > 0 && (var[0] == '1' || var[0] == 't' || var[0] == 'T')) {
		return true;
	}

	return false;
};

static bool isOnWsl1() {
	static bool initialized = false;
	static bool result = false;
	if (!initialized) {
		initialized = true;
		// WSL1 kernels report a release such as "4.4.0-19041-Microsoft"; WSL2 uses "-microsoft-standard".
		// The match is case-sensitive on purpose: a case-insensitive one would also match WSL2,
		// which does not need the WSL1 workarounds.
		struct utsname name;
		result = uname(&name) == 0 && strstr(name.release, "Microsoft") != NULL;
	}

	return result;
}

static void temp_drop_privileges(uid_t uid, gid_t gid) {
	// without root there is nothing to drop; the ids are already the user's
	if (!runningAsRoot()) {
		return;
	}
	// it's important to drop GID first, because non-root users can't change their GID
	if (setresgid(gid, gid, 0) < 0) {
		fprintf(stderr, "Failed to temporarily drop group privileges\n");
		exit(1);
	}
	if (setresuid(uid, uid, 0) < 0) {
		fprintf(stderr, "Failed to temporarily drop user privileges\n");
		exit(1);
	}
};

// The launcher formats these with %d, so an id above INT_MAX arrives negative and must round-trip.
// Anything else is rejected rather than left at a default, because (uid_t)-1 makes
// setresuid()/setresgid() leave the id unchanged.
static long long parseNumericArgument(const char* what, const char* str, long long min, long long max) {
	char* end;
	errno = 0;
	bool negative = (str[0] == '-');
	const char* digits = negative ? str + 1 : str;
	if (digits[0] < '0' || digits[0] > '9') {
		fprintf(stderr, "darlingserver: invalid %s argument \"%s\"\n", what, str);
		exit(1);
	}
	long long value = strtoll(str, &end, 10);
	if (*end != '\0' || errno != 0 || value < min || value > max) {
		fprintf(stderr, "darlingserver: invalid %s argument \"%s\"\n", what, str);
		exit(1);
	}
	return value;
};

static uint32_t parseIdArgument(const char* what, const char* str) {
	uint32_t id = (uint32_t)parseNumericArgument(what, str, INT_MIN, UINT_MAX);
	if (id == UINT_MAX) {
		fprintf(stderr, "darlingserver: invalid %s argument \"%s\"\n", what, str);
		exit(1);
	}
	return id;
};

static bool dropIdsMatch(uid_t uid, gid_t gid, uid_t ruid, uid_t euid, uid_t suid, gid_t rgid, gid_t egid, gid_t sgid) {
	return ruid == uid && euid == uid && suid == uid && rgid == gid && egid == gid && sgid == gid;
};

static bool dropTookEffect(uid_t uid, gid_t gid) {
	uid_t ruid, euid, suid;
	gid_t rgid, egid, sgid;
	return getresuid(&ruid, &euid, &suid) == 0 && getresgid(&rgid, &egid, &sgid) == 0 &&
	       dropIdsMatch(uid, gid, ruid, euid, suid, rgid, egid, sgid);
};

// one byte over the socket pair between the server and launchd's process says "ready"
static bool sendReadyByte(int fd) {
	ssize_t ret;
	do {
		ret = write(fd, ".", 1);
	} while (ret < 0 && errno == EINTR);
	return ret == 1;
};

// false when the other side exited (or closed its end) without saying it is ready
static bool readReadyByte(int fd) {
	char byte;
	ssize_t ret;
	do {
		ret = read(fd, &byte, 1);
	} while (ret < 0 && errno == EINTR);
	return ret == 1;
};

static void perma_drop_privileges(uid_t uid, gid_t gid) {
	if (!runningAsRoot()) {
		return;
	}
	if (setresgid(gid, gid, gid) < 0) {
		fprintf(stderr, "Failed to drop group privileges\n");
		exit(1);
	}
	if (setresuid(uid, uid, uid) < 0) {
		fprintf(stderr, "Failed to drop user privileges\n");
		exit(1);
	}
	if (!dropTookEffect(uid, gid)) {
		fprintf(stderr, "Privilege drop did not take effect\n");
		exit(1);
	}
};

static void regain_privileges() {
	if (!runningAsRoot()) {
		return;
	}
	if (seteuid(0) < 0) {
		fprintf(stderr, "Failed to regain root EUID\n");
		exit(1);
	}
	if (setegid(0) < 0) {
		fprintf(stderr, "Failed to regain root EGID\n");
		exit(1);
	}

	if (setresuid(0, 0, 0) < 0) {
		fprintf(stderr, "Failed to regain root privileges\n");
		exit(1);
	}
	if (setresgid(0, 0, 0) < 0) {
		fprintf(stderr, "Failed to regain root privileges\n");
		exit(1);
	}
};

// Closes every descriptor from 3 up, except the ones to keep.
static void closeInheritedFds(int keep, int alsoKeep = -1) {
#ifdef SYS_close_range
	bool closed = true;
	int next = 3; // the first descriptor that isn't dealt with yet
	for (int kept : { std::min(keep, alsoKeep), std::max(keep, alsoKeep) }) {
		if (kept > next) {
			closed = closed && syscall(SYS_close_range, next, kept - 1, 0) == 0;
		}
		next = std::max(next, kept + 1);
	}
	if (closed && syscall(SYS_close_range, next, ~0U, 0) == 0) {
		return;
	}
#endif
	// kernels before 5.9
	std::vector<int> fds;
	DIR* dir = opendir("/proc/self/fd");
	if (!dir) {
		fprintf(stderr, "Cannot list the inherited file descriptors: %s\n", strerror(errno));
		exit(1);
	}
	while (struct dirent* ent = readdir(dir)) {
		char* end;
		long fd = strtol(ent->d_name, &end, 10);
		if (*end == '\0' && end != ent->d_name && fd > STDERR_FILENO && fd != keep && fd != alsoKeep && fd != dirfd(dir)) {
			fds.push_back(fd);
		}
	}
	closedir(dir);
	for (int fd: fds) {
		close(fd);
	}
};

// The umask the user started darling with; the user's own processes get it back.
static mode_t userUmask = 022;

// The launcher starts us as root, but with the process state the user started the launcher with.
// Reset what could make the root part of the start-up act differently or stop half-way, or leave a
// core file of a root process somewhere the user chose.
static void sanitizeProcessState(int pipefd) {
	// Missing standard descriptors would be taken by the files and directories opened as root below.
	for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; fd++) {
		if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) {
			int null = open("/dev/null", O_RDWR);
			if (null != fd) {
				exit(1);
			}
		}
	}

	// The pipe to the launcher is the only other descriptor meant for us.
	closeInheritedFds(pipefd);

	// Ignored and blocked signals survive exec. An ignored SIGCHLD would make the waits for our own
	// helper processes fail; others would change how a failure ends.
	for (int sig = 1; sig < NSIG; sig++) {
		if (sig != SIGKILL && sig != SIGSTOP) {
			signal(sig, SIG_DFL);
		}
	}
	sigset_t none;
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);

	// No core file while we are root; the user's limit is restored (and raised) after the drop.
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	struct rlimit core;
	if (getrlimit(RLIMIT_CORE, &core) == 0) {
		core.rlim_cur = 0;
		setrlimit(RLIMIT_CORE, &core);
	}

	// Files root makes get the modes it asks for, and no relative path means the user's directory.
	userUmask = umask(022);
	if (chdir("/") != 0) {
		fprintf(stderr, "Cannot change to /: %s\n", strerror(errno));
		exit(1);
	}
};

// The invoking user's supplementary groups, as the launcher passed them on.
static std::vector<gid_t> userGroups;

// Whether the process's supplementary groups are already userGroups. In an unprivileged user
// namespace (x86Sim's userns mode, unshare -r) setgroups() is denied for good, but there the list
// never changed from the user's, so it is left alone.
static bool groupsAreUsers() {
	int count = getgroups(0, nullptr);
	if (count < 0 || (size_t)count != userGroups.size())
		return false;
	std::vector<gid_t> current(count);
	return count == 0 || (getgroups(count, current.data()) == count && current == userGroups);
}

// Runs fn in a child process that has given up root for good, and waits for it. Work in the user's
// prefix that root is not needed for runs like this, so that nothing it does can get root back.
template<typename Fn>
static bool runAsUser(uid_t uid, gid_t gid, Fn&& fn) {
	fflush(stdout);
	fflush(stderr);
	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "Cannot fork: %s\n", strerror(errno));
		return false;
	} else if (pid == 0) {
		// Without root the process already has only the user's ids (or, in a user namespace, ids that
		// stand for the user), and may not change the groups there; the separate process still keeps
		// whatever fn does to its own state away from the server.
		// the groups and gids first, while the uid can still change them
		if (runningAsRoot() && ((!groupsAreUsers() && setgroups(userGroups.size(), userGroups.data()) != 0) || setresgid(gid, gid, gid) != 0 ||
			setresuid(uid, uid, uid) != 0 || !dropTookEffect(uid, gid) || (uid != 0 && setresuid(-1, 0, -1) == 0)))
		{
			fprintf(stderr, "Cannot switch to your user and group ids\n");
			_exit(1);
		}
		umask(userUmask);
		_exit(fn() ? 0 : 1);
	}

	int status = 0;
	while (waitpid(pid, &status, 0) != pid) {
		if (errno != EINTR) {
			fprintf(stderr, "Cannot wait for a child process: %s\n", strerror(errno));
			return false;
		}
	}
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
};

// Opens a path in or next to the user's prefix with the user's ids, so that it resolves exactly as
// it would for the user, and nowhere the user could not go.
static int openAsUser(int dirFd, const char* path, int flags, uid_t uid, gid_t gid) {
	temp_drop_privileges(uid, gid);
	int fd = openat(dirFd, path, flags | O_CLOEXEC);
	int error = errno;
	regain_privileges();
	errno = error;
	return fd;
};

static std::string procFdPath(int fd) {
	return "/proc/self/fd/" + std::to_string(fd);
};

// The prefix is a directory the user owns and can change at any time, also while root works in it.
// So it is opened once, as the user, and checked; everything root does inside it from then on is
// done relative to this descriptor, one name at a time and without following symbolic links, and the
// prefix is mounted on through the descriptor rather than its path.
struct PinnedPrefix {
	std::string parent; // the directory holding the prefix
	std::string name;   // the prefix's name in it
	int fd = -1;
};

static PinnedPrefix pinPrefix(const char* prefix, uid_t uid, gid_t gid) {
	PinnedPrefix pinned;

	// Paths built from the prefix go into fixed-size buffers; the launcher allows far less than this.
	if (strlen(prefix) > PATH_MAX / 2 || !DarlingServer::PrefixSetup::splitPath(prefix, pinned.parent, pinned.name)) {
		fprintf(stderr, "darlingserver: the prefix must be an absolute path other than / and shorter than %d bytes: %s\n", PATH_MAX / 2, prefix);
		exit(1);
	}

	// A symbolic link as the prefix's last component is resolved with the user's ids, and what it
	// leads to is checked like any other prefix.
	pinned.fd = openAsUser(AT_FDCWD, prefix, O_RDONLY | O_DIRECTORY, uid, gid);
	if (pinned.fd < 0) {
		fprintf(stderr, "Cannot open the prefix %s: %s\n", prefix, strerror(errno));
		exit(1);
	}

	struct stat st;
	if (fstat(pinned.fd, &st) != 0 || !DarlingServer::PrefixSetup::prefixDirAcceptable(st, uid, gid)) {
		fprintf(stderr, "The prefix %s must be a directory that you own and that nobody else can write to\n", prefix);
		exit(1);
	}

	return pinned;
};

// The overlay's work directory, in the "<prefix>.workdir" directory the launcher creates next to the
// prefix. overlayfs and fuse-overlayfs create, empty and rename entries in it as root, so they get a
// directory inside it that only root can use. Returns -1, after a message, if that is not possible.
static int openOverlayWorkDir(const PinnedPrefix& prefix, uid_t uid, gid_t gid) {
	static const char privateName[] = "private";
	std::string workName = prefix.name + ".workdir";
	struct stat st;

	int parentFd = openAsUser(AT_FDCWD, prefix.parent.c_str(), O_PATH | O_DIRECTORY, uid, gid);
	if (parentFd < 0) {
		fprintf(stderr, "Cannot open %s: %s\n", prefix.parent.c_str(), strerror(errno));
		return -1;
	}
	int workFd = openAsUser(parentFd, workName.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW, uid, gid);
	int error = errno;
	close(parentFd);
	if (workFd < 0) {
		fprintf(stderr, "Cannot open the work directory %s: %s\n", workName.c_str(), strerror(error));
		return -1;
	}
	if (fstat(workFd, &st) != 0 || !DarlingServer::PrefixSetup::workDirAcceptable(st, uid)) {
		fprintf(stderr, "The work directory %s must be a directory that you own and that nobody else can write to\n", workName.c_str());
		close(workFd);
		return -1;
	}

	if (mkdirat(workFd, privateName, 0700) != 0 && errno != EEXIST) {
		fprintf(stderr, "Cannot create %s/%s: %s\n", workName.c_str(), privateName, strerror(errno));
		close(workFd);
		return -1;
	}
	int privateFd = openat(workFd, privateName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	error = errno;
	close(workFd);
	if (privateFd < 0 || fstat(privateFd, &st) != 0 || !DarlingServer::PrefixSetup::privateRootDirAcceptable(st)) {
		fprintf(stderr, "%s/%s must be a directory that only root can use: %s\n", workName.c_str(), privateName, privateFd < 0 ? strerror(error) : "it is not");
		if (privateFd >= 0) {
			close(privateFd);
		}
		return -1;
	}
	return privateFd;
};

// Root's own directory for assembling the prefix, on the new /dev/shm that only this mount namespace
// sees: nothing in a path below it can be renamed or replaced by the user.
static const char setupDir[] = "/dev/shm/.darlingserver-setup";

static bool makeSetupDir(const std::string& path) {
	if (mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) {
		fprintf(stderr, "Cannot create %s: %s\n", path.c_str(), strerror(errno));
		return false;
	}
	struct stat st;
	if (lstat(path.c_str(), &st) != 0 || !DarlingServer::PrefixSetup::privateRootDirAcceptable(st)) {
		fprintf(stderr, "%s is not a directory that only root can use\n", path.c_str());
		return false;
	}
	return true;
};

static bool optionPathsArePlain(std::initializer_list<std::string> paths) {
	for (const auto& path: paths) {
		if (!DarlingServer::PrefixSetup::isPlainOptionPath(path)) {
			fprintf(stderr, "Cannot use an overlay: overlay mount options cannot carry the path %s, which has ',', ':', '\\' or control characters\n", path.c_str());
			return false;
		}
	}
	return true;
};

// Opens the assembled prefix where it was mounted in the setup directory, then moves that mount onto
// the prefix directory (named through its descriptor). Returns the descriptor of the assembled
// prefix's root, or -1 after a message.
static int moveOntoPrefix(const std::string& mountPoint, int prefixFd) {
	int mergedFd = open(mountPoint.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (mergedFd < 0) {
		fprintf(stderr, "Cannot open %s: %s\n", mountPoint.c_str(), strerror(errno));
		return -1;
	}
	if (mount(mountPoint.c_str(), procFdPath(prefixFd).c_str(), NULL, MS_MOVE, NULL) != 0) {
		fprintf(stderr, "Cannot move the assembled prefix into place: %s\n", strerror(errno));
		close(mergedFd);
		return -1;
	}
	return mergedFd;
};

// How the prefix is assembled on top of the read-only system image.
enum class FsMode {
	Overlayfs,
	FuseOverlayfs,
	Copy,
};

// The mode chosen for a prefix is recorded in this file at the root of the prefix by the darling client
// (the plain-text values are "overlayfs", "fuse-overlayfs" and "copy").
static const char fsModeFileName[] = ".darling-fsmode";

static bool readRecordedFsMode(const char* prefix, int prefixFd, uid_t uid, gid_t gid, FsMode& mode) {
	// The file is the user's: read it as the user, and only if it is a regular file.
	int fd = openAsUser(prefixFd, fsModeFileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK, uid, gid);
	if (fd < 0) {
		return false;
	}
	struct stat st;
	FILE* file = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) ? fdopen(fd, "r") : NULL;
	if (!file) {
		close(fd);
		return false;
	}

	char buffer[32] = {0};
	bool haveLine = fgets(buffer, sizeof(buffer), file) != NULL;
	fclose(file);
	if (!haveLine) {
		return false;
	}

	buffer[strcspn(buffer, "\r\n")] = '\0';

	if (strcmp(buffer, "overlayfs") == 0) {
		mode = FsMode::Overlayfs;
	} else if (strcmp(buffer, "fuse-overlayfs") == 0) {
		mode = FsMode::FuseOverlayfs;
	} else if (strcmp(buffer, "copy") == 0) {
		mode = FsMode::Copy;
	} else {
		fprintf(stderr, "Ignoring unknown filesystem mode \"%s\" recorded in %s/%s\n", buffer, prefix, fsModeFileName);
		return false;
	}
	return true;
};

// The prefix's lower layer: Darling's own tree, or (DARLING_LOWER_PATH) another root, such as Apple's system volume. Several
// have colons between them, the uppermost first: such as what a first start wrote, kept read-only over that volume.
static std::string lowerPath() {
	const char* lower = getenv("DARLING_LOWER_PATH");
	return (lower && lower[0] == '/') ? std::string(lower) : DarlingServer::Config::libexecPath();
}

static bool lowerLayersArePlain() {
	if (!DarlingServer::PrefixSetup::arePlainLowerLayers(lowerPath())) {
		fprintf(stderr, "Cannot use an overlay: its lower layers must be absolute paths without ',', '\\' or control characters: %s\n", lowerPath().c_str());
		return false;
	}
	return true;
}

static FsMode resolveFsMode(const char* prefix, int prefixFd, uid_t uid, gid_t gid) {
	// an explicit environment setting wins over everything else
	if (testEnvVar("DARLING_NOOVERLAYFS")) {
		return FsMode::Copy;
	} else if (getenv("DARLING_NOOVERLAYFS")) {
		return FsMode::Overlayfs;
	}

	FsMode recorded;
	if (readRecordedFsMode(prefix, prefixFd, uid, gid, recorded)) {
		return recorded;
	}

	// https://github.com/microsoft/WSL/issues/8748
	// Microsoft is being dumb with its overlayfs implementation and they don't seem to be willing to be fix WSL1-related bugs.
	// We therefore have to enable this hack on WSL1.
	if (isOnWsl1()) {
		return FsMode::Copy;
	}

	return FsMode::Overlayfs;
};

// Mounts the kernel's overlayfs with the prefix as its upper directory. The upper and work
// directories are named through their descriptors, so the option string holds no path the user chose.
static int mountOverlayfs(int prefixFd, int workFd) {
	std::string merged = std::string(setupDir) + "/merged";
	std::string upper = procFdPath(prefixFd);
	std::string work = procFdPath(workFd);
	if (!makeSetupDir(setupDir) || !makeSetupDir(merged) || !lowerLayersArePlain() || !optionPathsArePlain({ upper, work })) {
		return -1;
	}

	std::string opts = "lowerdir=" + lowerPath() + ",upperdir=" + upper + ",workdir=" + work;
	// In a user namespace, overlayfs may keep its marks (what is deleted, a directory that hides the lower one) only as
	// user.* attributes.
	std::ifstream map("/proc/self/uid_map");
	std::stringstream uidMap;
	uidMap << map.rdbuf();
	if (!DarlingServer::RunMode::isInitialUserNamespace(uidMap.str())) {
		opts += ",userxattr";
	}
	if (mount("overlay", merged.c_str(), "overlay", 0, (opts + ",index=off").c_str()) != 0 &&
		(errno != EINVAL || mount("overlay", merged.c_str(), "overlay", 0, opts.c_str()) != 0))
	{
		fprintf(stderr, "Cannot mount overlay: %s\n", strerror(errno));
		return -1;
	}

	int mergedFd = moveOntoPrefix(merged, prefixFd);
	if (mergedFd >= 0) {
		rmdir(merged.c_str());
		rmdir(setupDir);
	}
	return mergedFd;
};

// Unlike the kernel's overlayfs, fuse-overlayfs does not place restrictions on the filesystem holding the upper layer.
// It takes paths, and resolves them again after starting, so it gets paths in root's setup directory,
// where the prefix and the work directory are bind-mounted (through their descriptors) for as long as
// the container runs.
static int mountFuseOverlayfs(int prefixFd, int workFd) {
	std::string upper = std::string(setupDir) + "/upper";
	std::string work = std::string(setupDir) + "/work";
	std::string merged = std::string(setupDir) + "/merged";
	if (!makeSetupDir(setupDir) || !makeSetupDir(upper) || !makeSetupDir(work) || !makeSetupDir(merged) ||
		!lowerLayersArePlain() || !optionPathsArePlain({ upper, work }))
	{
		return -1;
	}
	if (mount(procFdPath(prefixFd).c_str(), upper.c_str(), NULL, MS_BIND, NULL) != 0 ||
		mount(procFdPath(workFd).c_str(), work.c_str(), NULL, MS_BIND, NULL) != 0)
	{
		fprintf(stderr, "Cannot bind-mount the prefix for fuse-overlayfs: %s\n", strerror(errno));
		return -1;
	}

	std::string opts = "lowerdir=" + lowerPath() + ",upperdir=" + upper + ",workdir=" + work + ",allow_other";

	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "Failed to fork to run fuse-overlayfs: %s\n", strerror(errno));
		return -1;
	} else if (pid == 0) {
		// It runs as root: only a PATH of root's directories, as the launcher gives us.
		static char* env[] = { (char*) "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };
		environ = env;
		execlp("fuse-overlayfs", "fuse-overlayfs", "-o", opts.c_str(), merged.c_str(), NULL);
		fprintf(stderr, "Failed to run fuse-overlayfs: %s\n", strerror(errno));
		_exit(127);
	}

	int status = 0;
	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "Failed to wait for fuse-overlayfs: %s\n", strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "fuse-overlayfs failed\n");
		return -1;
	}

	return moveOntoPrefix(merged, prefixFd);
};

// Copies the system image into the prefix, as root so that the files keep their owners. Without root
// the files cannot be given other owners, and belong to the user.
// Returns the prefix's descriptor again, or -1.
static int copyIntoPrefix(int prefixFd) {
	const std::string& libexec = DarlingServer::Config::libexecPath();
	int lowerFd = open(libexec.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (lowerFd < 0) {
		fprintf(stderr, "Cannot open %s: %s\n", libexec.c_str(), strerror(errno));
		return -1;
	}
	bool ok = DarlingServer::PrefixSetup::copyTree(lowerFd, prefixFd, runningAsRoot());
	close(lowerFd);
	if (!ok) {
		fprintf(stderr, "Cannot copy %s into the prefix\n", libexec.c_str());
		return -1;
	}
	return fcntl(prefixFd, F_DUPFD_CLOEXEC, 0);
};

// Gives the user their own copy of every directory of the system image, so that the directories of
// the assembled prefix are theirs. Done once, when the prefix is created.
static bool mirrorDirectoriesIntoPrefix(int prefixFd, uid_t uid, gid_t gid) {
	// (another root has its own directories: nothing of Darling's tree is mirrored over them)
	if (getenv("DARLING_LOWER_PATH") != NULL)
		return true;
	return runAsUser(uid, gid, [prefixFd]() {
		const std::string& libexec = DarlingServer::Config::libexecPath();
		int lowerFd = open(libexec.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (lowerFd < 0) {
			fprintf(stderr, "Cannot open %s: %s\n", libexec.c_str(), strerror(errno));
			return false;
		}
		DarlingServer::PrefixSetup::mirrorDirectories(lowerFd, prefixFd);
		close(lowerFd);
		return true;
	});
};

// What the prefix's /proc is in the unprivileged modes without a PID namespace of their own. launchd's
// processes then share the host's process table, and the guest's /proc is the host's, reached through
// the host root that every prefix links in as /Volumes/SystemRoot.
static const char hostProcLinkTarget[] = "/Volumes/SystemRoot/proc";

// NonRoot: makes the prefix's /proc a link to the host's. The prefix is the user's own copy and no
// mount takes its place, so this is the whole setup. Everything is relative to the descriptor.
static bool linkHostProc(int prefixFd) {
	struct stat st;
	if (fstatat(prefixFd, "proc", &st, AT_SYMLINK_NOFOLLOW) == 0) {
		char current[sizeof(hostProcLinkTarget) + 1];
		if (S_ISLNK(st.st_mode)) {
			ssize_t len = readlinkat(prefixFd, "proc", current, sizeof(current) - 1);
			if (len == (ssize_t)(sizeof(hostProcLinkTarget) - 1) && memcmp(current, hostProcLinkTarget, len) == 0) {
				return true;
			}
		}
		// an empty directory (what the copy brings along) or another link is replaced; a directory with
		// contents is not the mount point the image holds, so it stays and the failure is reported
		if (unlinkat(prefixFd, "proc", S_ISDIR(st.st_mode) ? AT_REMOVEDIR : 0) != 0) {
			fprintf(stderr, "Cannot replace the prefix's /proc: %s\n", strerror(errno));
			return false;
		}
	} else if (errno != ENOENT) {
		fprintf(stderr, "Cannot look at the prefix's /proc: %s\n", strerror(errno));
		return false;
	}
	if (symlinkat(hostProcLinkTarget, prefixFd, "proc") != 0) {
		fprintf(stderr, "Cannot link the prefix's /proc to the host's: %s\n", strerror(errno));
		return false;
	}
	return true;
};

// Root and Rootless: a prefix that was last run in the NonRoot mode has a link where the PID namespace's
// procfs is to be mounted. Put the mount point back, as the user and before anything is mounted on
// the prefix, so that the link cannot be followed by what root does next.
static bool restoreProcMountPoint(int prefixFd, uid_t uid, gid_t gid) {
	return runAsUser(uid, gid, [prefixFd]() {
		struct stat st;
		if (fstatat(prefixFd, "proc", &st, AT_SYMLINK_NOFOLLOW) != 0) {
			return errno == ENOENT;
		}
		if (!S_ISLNK(st.st_mode)) {
			return true;
		}
		if (unlinkat(prefixFd, "proc", 0) != 0 || mkdirat(prefixFd, "proc", 0555) != 0) {
			fprintf(stderr, "Cannot restore the prefix's /proc directory: %s\n", strerror(errno));
			return false;
		}
		return true;
	});
};

// What launchd's process does once its namespaces and its /proc are there.
[[noreturn]] static void becomeLaunchd(const char* prefix, uid_t uid, gid_t gid, struct rlimit core_limit, struct rlimit default_limit, int waitFd) {
	// drop our privileges now
	perma_drop_privileges(uid, gid);
	prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
	umask(userUmask);
	if (setrlimit(RLIMIT_CORE, &core_limit) != 0) {
		fprintf(stderr, "Warning: failed to increase core limit for launchd: %s\n", strerror(errno));
	}

	// decrease the FD limit back to the default
	if (setrlimit(RLIMIT_NOFILE, &default_limit) != 0) {
		fprintf(stderr, "Warning: failed to decrease FD limit back down for launchd: %s\n", strerror(errno));
		//exit(1);
	}

	// launchd is the first process of the container's pid namespace; when it dies, the kernel
	// kills every other process in the container. Tie its life to ours, so that the container
	// does not outlive the server that every process in it talks to.
	// This has to come after the privilege drop above: changing ids clears the parent-death signal.
	// There is no getppid() check for a server that died before this point: our parent is outside
	// the namespace and getppid() returns 0 here. The end-of-file check on the socket pair below
	// covers that case.
	if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) {
		fprintf(stderr, "Warning: failed to tie launchd to the server's life: %s\n", strerror(errno));
	}

	// tell the parent that our namespace is set up
	if (!sendReadyByte(waitFd)) {
		exit(1);
	}

	// wait for the parent to give us the green light; without it, the server is not there
	if (!readReadyByte(waitFd)) {
		fprintf(stderr, "darlingserver did not start; not starting launchd\n");
		exit(1);
	}
	close(waitFd);

	// Without a PID namespace, daemons that detach from their parents would be adopted by the host's
	// init and escape the container. As the subreaper they stay below launchd in the process tree,
	// which is how the launcher finds the container's processes to end. The setting survives exec.
	if (runMode == DarlingServer::RunMode::Mode::NonRoot && prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "Warning: cannot make launchd a subreaper: %s\n", strerror(errno));
	}

	spawnLaunchd(prefix);
	__builtin_unreachable();
}

// A sandbox whose /proc has covered parts can't mount another /proc (the kernel refuses one that would show more). Its
// maker then makes launchd's PID namespace and its /proc together with the sandbox: the namespace's first process waits
// here, at a socket in this directory, to become launchd; the /proc is beside it.
static const char initPlacePath[] = "/run/box/second";

struct InitPlaceMessage {
	uint32_t uid, gid, umask, groupCount, textLength;
	struct rlimit core, files;
};

static bool transferAll(int fd, void* data, size_t length, bool sending) {
	char* p = (char*)data;
	while (length > 0) {
		ssize_t n = sending ? send(fd, p, length, MSG_NOSIGNAL) : recv(fd, p, length, 0);
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n <= 0) {
			return false;
		}
		p += n;
		length -= n;
	}
	return true;
}

static struct sockaddr_un initPlaceAddress() {
	struct sockaddr_un address = {};
	address.sun_family = AF_UNIX;
	snprintf(address.sun_path, sizeof(address.sun_path), "%s/socket", initPlacePath);
	return address;
}

// darlingserver --init-place: the waiting process. It serves one server, once.
[[noreturn]] static void waitInInitPlace() {
	auto address = initPlaceAddress();
	prctl(PR_SET_NAME, "init-place"); // (who ends a left-over darlingserver by its name doesn't mean this one)
	for (int sig = 1; sig < NSIG; sig++) {
		if (sig != SIGKILL && sig != SIGSTOP) {
			signal(sig, SIG_DFL);
		}
	}
	int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	umask(077);
	if (getpid() != 1 || listener < 0 || bind(listener, (struct sockaddr*)&address, sizeof(address)) != 0 || listen(listener, 1) != 0) {
		fprintf(stderr, "Cannot wait at %s: %s\n", address.sun_path, strerror(errno));
		exit(1);
	}
	int fd;
	while ((fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC)) < 0 && errno == EINTR) {}
	unlink(address.sun_path);
	close(listener);

	InitPlaceMessage message;
	int fds[2] = { -1, -1 };
	union { char bytes[CMSG_SPACE(sizeof(fds))]; struct cmsghdr align; } control;
	struct iovec iov = { &message, sizeof(message) };
	struct msghdr header = {};
	header.msg_iov = &iov;
	header.msg_iovlen = 1;
	header.msg_control = control.bytes;
	header.msg_controllen = sizeof(control.bytes);
	ssize_t got = recvmsg(fd, &header, MSG_CMSG_CLOEXEC | MSG_WAITALL);
	struct cmsghdr* c = CMSG_FIRSTHDR(&header);
	if (got != (ssize_t)sizeof(message) || !c || c->cmsg_type != SCM_RIGHTS || c->cmsg_len != CMSG_LEN(sizeof(fds))) {
		fprintf(stderr, "the init place got no start message\n");
		exit(1);
	}
	memcpy(fds, CMSG_DATA(c), sizeof(fds));
	std::vector<gid_t> groups(message.groupCount);
	std::vector<char> text(message.textLength + 1, '\0');
	if (!transferAll(fd, groups.data(), groups.size() * sizeof(gid_t), false) || !transferAll(fd, text.data(), message.textLength, false)) {
		exit(1);
	}
	close(fd);

	std::vector<std::string> strings;
	for (const char* p = text.data(); p < text.data() + message.textLength; p += strlen(p) + 1) {
		strings.push_back(p);
	}
	setsid();
	if (strings.size() < 2 || setns(fds[0], CLONE_NEWNS) != 0 || setgroups(groups.size(), groups.data()) != 0) {
		fprintf(stderr, "Cannot enter darlingserver's mounts: %s\n", strerror(errno));
		exit(1);
	}
	clearenv();
	for (size_t i = 2; i < strings.size(); i++) {
		putenv(strdup(strings[i].c_str()));
	}
	runMode = DarlingServer::RunMode::Mode::Root;
	DarlingServer::Config::setLibexecPath(strings[1]);
	userUmask = message.umask;
	becomeLaunchd(strings[0].c_str(), message.uid, message.gid, message.core, message.files, fds[1]);
}

// The server's side: the waiting process becomes launchd. Answers its process id, or -1.
static pid_t useInitPlace(const char* prefix, int mergedFd, uid_t uid, gid_t gid, struct rlimit core, struct rlimit files, int waitFd) {
	auto address = initPlaceAddress();
	int procFd = openat(mergedFd, "proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (procFd < 0 || mount((std::string(initPlacePath) + "/proc").c_str(), procFdPath(procFd).c_str(), NULL, MS_BIND | MS_REC, NULL) != 0) {
		fprintf(stderr, "Cannot use the prepared procfs: %s\n", strerror(errno));
		return -1;
	}
	close(procFd);

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct ucred peer;
	socklen_t peerLength = sizeof(peer);
	if (fd < 0 || connect(fd, (struct sockaddr*)&address, sizeof(address)) != 0 || getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peerLength) != 0) {
		fprintf(stderr, "Cannot reach the process that is to be launchd: %s\n", strerror(errno));
		return -1;
	}
	// Linux says 0 for a process outside our PID namespace, which our caller would take for "you are the child"
	if (peer.pid <= 0 || peer.uid != geteuid()) {
		fprintf(stderr, "The process that is to be launchd isn't ours (process %d, user %u)\n", (int)peer.pid, (unsigned int)peer.uid);
		return -1;
	}

	// launchd isn't our child here, so our death doesn't reach it by itself: a small process waits for our end of a
	// pipe to close, and ends it then. It is there before launchd is: without it, launchd would outlive us. (Its
	// descriptor stays the waiting process's own when the number is used again.)
	int alive[2];
	int place = syscall(SYS_pidfd_open, peer.pid, 0);
	if (place < 0 || pipe2(alive, O_CLOEXEC) != 0) {
		fprintf(stderr, "Cannot watch over the process that is to be launchd: %s\n", strerror(errno));
		return -1;
	}
	pid_t watcher = fork();
	if (watcher == 0) {
		setsid();
		close(alive[1]);
		closeInheritedFds(alive[0], place);
		readReadyByte(alive[0]);
		syscall(SYS_pidfd_send_signal, place, SIGKILL, NULL, 0);
		_exit(0);
	}
	if (watcher < 0) {
		fprintf(stderr, "Cannot watch over the process that is to be launchd: %s\n", strerror(errno));
		return -1;
	}
	close(alive[0]);
	close(place);

	std::string text = std::string(prefix) + '\0' + DarlingServer::Config::libexecPath() + '\0';
	for (char** e = environ; *e; e++) {
		text += std::string(*e) + '\0';
	}
	std::vector<gid_t> groups(NGROUPS_MAX);
	int groupCount = getgroups(groups.size(), groups.data());
	groups.resize(groupCount < 0 ? 0 : groupCount);
	InitPlaceMessage message = { uid, gid, userUmask, (uint32_t)groups.size(), (uint32_t)text.size(), core, files };
	int fds[2] = { open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC), waitFd };
	union { char bytes[CMSG_SPACE(sizeof(fds))]; struct cmsghdr align; } control = {};
	struct iovec iov = { &message, sizeof(message) };
	struct msghdr header = {};
	header.msg_iov = &iov;
	header.msg_iovlen = 1;
	header.msg_control = control.bytes;
	header.msg_controllen = sizeof(control.bytes);
	struct cmsghdr* c = CMSG_FIRSTHDR(&header);
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	c->cmsg_len = CMSG_LEN(sizeof(fds));
	memcpy(CMSG_DATA(c), fds, sizeof(fds));
	if (fds[0] < 0 || sendmsg(fd, &header, MSG_NOSIGNAL) != (ssize_t)sizeof(message) ||
		!transferAll(fd, groups.data(), groups.size() * sizeof(gid_t), true) || !transferAll(fd, &text[0], text.size(), true)) {
		fprintf(stderr, "Cannot start launchd in its place: %s\n", strerror(errno));
		return -1;
	}
	close(fds[0]);
	close(fd);

	return peer.pid;
}

#if DSERVER_ASAN
static void handle_sigusr1(int signum) {
	__lsan_do_recoverable_leak_check();
};
#endif

int main(int argc, char** argv) {
	const char* prefix = NULL;
	uid_t originalUID = -1;
	gid_t originalGID = -1;
	int pipefd = -1;
	bool fix_permissions = false;
	pid_t launchdGlobalPID = -1;
	struct rlimit default_limit;
	struct rlimit increased_limit;
	FILE* nr_open_file = NULL;
	int childWaitFDs[2];
	struct rlimit core_limit;

	int mergedFd = -1;

	if (argc == 2 && strcmp(argv[1], "--init-place") == 0) {
		waitInInitPlace();
	}

	if (argc < 6) {
		fprintf(stderr, "darlingserver is not meant to be started manually\n");
		exit(1);
	}

#if DSERVER_EXTENDED_DEBUG
	if (getenv("DSERVER_WAIT4DEBUGGER")) {
		volatile bool debugged = false;
		while (!debugged);
	}
#endif

	prefix = argv[1];
	static_assert(sizeof(uid_t) == sizeof(unsigned int) && sizeof(gid_t) == sizeof(unsigned int));
	originalUID = parseIdArgument("uid", argv[2]);
	originalGID = parseIdArgument("gid", argv[3]);
	pipefd = parseNumericArgument("pipe fd", argv[4], 0, INT_MAX);

	if (argv[5][0] == '1') {
		fix_permissions = true;
	}

	// What the kernel says this process may do decides the mode. Neither the arguments nor the
	// environment can make it other than what it is, so a process with root's power is always in Root
	// mode, whatever it is told. The user and group given only have to match the namespace's map for
	// Rootless; given wrongly, they lead to Root, which needs root ids and drops to them.
	runMode = DarlingServer::RunMode::detect(originalUID, originalGID);

	if (runningAsRoot() && (getuid() != 0 || getgid() != 0)) {
		fprintf(stderr, "darlingserver needs to start as root\n");
		exit(1);
	}

	// A directory other than the compiled-in one for the system image is taken only from a process
	// that has no privileges of its own. Root mode, which assembles a prefix as root from that
	// directory, always uses the installed one, so a user cannot make it load files of their choosing.
	{
		std::string libexec, libexecError;
		if (!DarlingServer::RunMode::resolveLibexecPath(runMode, getenv("DARLING_LIBEXEC_PATH"), libexec, libexecError)) {
			fprintf(stderr, "darlingserver: %s\n", libexecError.c_str());
			exit(1);
		}
		DarlingServer::Config::setLibexecPath(libexec);
		unsetenv("DARLING_LIBEXEC_PATH");
	}

	// The ids that own the user's files as this process sees them. In a user namespace the launcher
	// maps the user to a single id, and the ids passed on the command line (the user's on the host) mean
	// nothing there; without root the process has the user's own ids.
	const uid_t userUID = runningAsRoot() ? originalUID : getuid();
	const gid_t userGID = runningAsRoot() ? originalGID : getgid();

	sanitizeProcessState(pipefd);

	// the launcher starts us with the user's supplementary groups
	int groupCount = getgroups(0, NULL);
	if (groupCount >= 0) {
		userGroups.resize(groupCount);
		groupCount = getgroups(groupCount, userGroups.data());
	}
	if (groupCount < 0) {
		fprintf(stderr, "Cannot read your supplementary groups: %s\n", strerror(errno));
		exit(1);
	}
	userGroups.resize(groupCount);

	// Set up /Users in the prefix. It needs no privileges and reads the user's own configuration, so
	// it runs in a child that has dropped root for good.
	if (!runAsUser(userUID, userGID, [prefix, originalUID]() { setupUserHome(prefix, originalUID); return true; })) {
		exit(1);
	}
	//setupCoredumpPattern();

	// read the default rlimit so we can restore it for our children
	if (getrlimit(RLIMIT_NOFILE, &default_limit) != 0) {
		fprintf(stderr, "Failed to read default FD rlimit: %s\n", strerror(errno));
		//exit(1);
	} else {
		// ASAN uses a rather obtuse way of closing descriptors for child processes it spawns,
		// and increasing the FD limit screws with it (it tries to close every single descriptor up to the FD limit).
#if !DSERVER_ASAN
		// read the system maximum
		nr_open_file = fopen("/proc/sys/fs/nr_open", "r");
		if (nr_open_file == NULL) {
			fprintf(stderr, "Warning: failed to open /proc/sys/fs/nr_open: %s\n", strerror(errno));
			increased_limit.rlim_cur = increased_limit.rlim_max = default_limit.rlim_max;
			//exit(1);
		} else {
			if (fscanf(nr_open_file, "%lu", &increased_limit.rlim_max) != 1) {
				fprintf(stderr, "Failed to read /proc/sys/fs/nr_open: %s\n", strerror(errno));
				exit(1);
			}
			increased_limit.rlim_cur = increased_limit.rlim_max;
			if (fclose(nr_open_file) != 0) {
				fprintf(stderr, "Failed to close /proc/sys/fs/nr_open: %s\n", strerror(errno));
				exit(1);
			}
		}

		// now set our increased rlimit
		if (setrlimit(RLIMIT_NOFILE, &increased_limit) != 0) {
			// In a rootless user namespace, raising the hard limit can fail.
			// Still raise the soft limit to the inherited hard limit so
			// processes holding numerous descriptors/memfds don't fail with EMFILE.
			increased_limit.rlim_cur = increased_limit.rlim_max = default_limit.rlim_max;
			if (setrlimit(RLIMIT_NOFILE, &increased_limit) != 0) {
				fprintf(stderr, "Warning: failed to increase FD rlimit: %s\n", strerror(errno));
				//exit(1);
			}
		}

#endif
	}

	// the core limit is raised to the maximum once we are no longer root
	if (getrlimit(RLIMIT_CORE, &core_limit) != 0) {
		fprintf(stderr, "Failed to read default core rlimit: %s\n", strerror(errno));
		core_limit.rlim_cur = core_limit.rlim_max = 0;
	} else {
		core_limit.rlim_cur = core_limit.rlim_max;
	}

	// NonRoot has no namespaces and cannot mount anything: the prefix is a copy and /dev/shm is the host's.
	if (runMode != DarlingServer::RunMode::Mode::NonRoot)
	{
		// Since overlay cannot be mounted inside user namespaces, we have to setup a new mount namespace
		// and do the mount while we can be root
		if (unshare(CLONE_NEWNS) != 0)
		{
			fprintf(stderr, "Cannot unshare PID and mount namespaces: %s\n", strerror(errno));
			exit(1);
		}

		// systemd marks / as MS_SHARED and the new namespace inherits that, so without this the
		// /dev/shm tmpfs and overlay mounts below would propagate back into the host's namespace.
		if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0)
		{
			fprintf(stderr, "Cannot remount / as slave: %s\n", strerror(errno));
			exit(1);
		}

		int shmMountFlags = MS_NOSUID | MS_NODEV;
		// Workaround for dumb Microsoft bug: https://github.com/microsoft/WSL/issues/8777
		if (!isOnWsl1())
		{
			shmMountFlags |= MS_NOEXEC;
		}

		umount("/dev/shm");
		if (mount("tmpfs", "/dev/shm", "tmpfs", shmMountFlags, NULL) != 0)
		{
			fprintf(stderr, "Cannot mount new /dev/shm: %s\n", strerror(errno));
			exit(1);
		}
	}

	// Pin the prefix only now, inside the new mount namespace. A descriptor opened before unshare()
	// refers to a mount of the host's namespace, and the kernel takes an overlay upper directory and
	// an MS_MOVE target named through /proc/self/fd only from the caller's own namespace. Nothing
	// above follows a path the user controls as root: unshare() and the / and /dev/shm mounts name
	// root-owned host paths only, and /Users is set up with the user's ids.
	PinnedPrefix pinnedPrefix = pinPrefix(prefix, userUID, userGID);
	const int prefixFd = pinnedPrefix.fd;

	// Without a mount namespace there is nothing to overlay the prefix with.
	FsMode fsMode = (runMode == DarlingServer::RunMode::Mode::NonRoot) ? FsMode::Copy : resolveFsMode(prefix, prefixFd, userUID, userGID);

	// This is executed once at prefix creation. The directories are created in the prefix itself, which
	// is the upper layer of the overlay modes, before anything is mounted on it.
	if (fix_permissions && !mirrorDirectoriesIntoPrefix(prefixFd, userUID, userGID)) {
		fprintf(stderr, "Cannot create the prefix's directories\n");
		exit(1);
	}

	if (runMode != DarlingServer::RunMode::Mode::NonRoot && !restoreProcMountPoint(prefixFd, userUID, userGID)) {
		exit(1);
	}

	// Failing to assemble the prefix exits with EX_UNAVAILABLE, which lets the darling client offer a different mode.
	if (fsMode == FsMode::Overlayfs || fsMode == FsMode::FuseOverlayfs) {
		int workFd = openOverlayWorkDir(pinnedPrefix, userUID, userGID);
		if (workFd < 0) {
			exit(EX_UNAVAILABLE);
		}
		mergedFd = (fsMode == FsMode::Overlayfs) ? mountOverlayfs(prefixFd, workFd) : mountFuseOverlayfs(prefixFd, workFd);
		close(workFd);
		if (mergedFd < 0) {
			fprintf(stderr, "Cannot mount %s onto %s\n", (fsMode == FsMode::Overlayfs) ? "an overlay" : "fuse-overlayfs", prefix);
			exit(EX_UNAVAILABLE);
		}
	} else if (runMode == DarlingServer::RunMode::Mode::NonRoot && getenv("DARLING_LOWER_PATH") != NULL) {
		// A prefix over another root without a mount namespace: the prefix is that root, whole and writable, as
		// whoever made it made it (rules_applejuice's toolchain: Apple's root, the user's own). Nothing of Darling's
		// tree is copied over it: its files would take the places of Apple's.
		mergedFd = fcntl(prefixFd, F_DUPFD_CLOEXEC, 0);
		if (mergedFd < 0 || !linkHostProc(mergedFd)) {
			exit(1);
		}
	} else {
		mergedFd = copyIntoPrefix(prefixFd);
		if (mergedFd < 0) {
			exit(1);
		}
		if (runMode == DarlingServer::RunMode::Mode::NonRoot && !linkHostProc(mergedFd)) {
			exit(1);
		}
	}

	// temporarily drop privileges and do some prefix work
	temp_drop_privileges(originalUID, originalGID);
	darlingPreInit(prefix);
	regain_privileges();

	// Tell the parent we're ready
	write(pipefd, ".", 1);
	close(pipefd);

	setsid();

	// launchd's process reports through [0] that its setup is done; the server gives it the green light through [1].
	// Either side sees end-of-file instead if the other one exits first.
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, childWaitFDs) != 0) {
		std::cerr << "Failed to create the socket pair for launchd's process: " << strerror(errno) << std::endl;
		exit(1);
	}

	// we have to use `clone` rather than `fork` to create the process in its own PID namespace
	// and still be able to spawn new processes and threads of our own
	// NonRoot cannot create namespaces: launchd's process is then an ordinary child, and shares the host's
	// process table.
	if (runMode == DarlingServer::RunMode::Mode::NonRoot) {
		launchdGlobalPID = fork();
	} else if (access(initPlaceAddress().sun_path, F_OK) == 0) {
		launchdGlobalPID = useInitPlace(prefix, mergedFd, originalUID, originalGID, core_limit, default_limit, childWaitFDs[0]);
	} else {
		launchdGlobalPID = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, NULL, NULL, NULL, 0);
	}

	if (launchdGlobalPID < 0) {
		fprintf(stderr, "Failed to fork to start launchd: %s\n", strerror(errno));
		exit(1);
	} else if (launchdGlobalPID == 0) {
		// this is the child
		close(childWaitFDs[1]);

		// Detach launchd into its own session + process group, so that any
		// signals it (or its children) broadcast via kill(0/-1, ...) or
		// killpg(0, ...) do not propagate back up to darlingserver / darling /
		// timeout (which all share the same pgrp by default). On ARM64 we
		// observed launchd's startup broadcasting SIGTRAP, killing the parents.
		if (setsid() == (pid_t)-1) {
			fprintf(stderr, "Warning: setsid() failed before launchd: %s\n", strerror(errno));
			// continue anyway
		}

		// mount procfs for our new PID namespace, on the assembled prefix's /proc (through descriptors);
		// NonRoot has no namespace of its own, and the prefix's /proc is the link to the host's
		if (runMode != DarlingServer::RunMode::Mode::NonRoot)
		{
			int procFd = openat(mergedFd, "proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			if (procFd < 0 || mount("proc", procFdPath(procFd).c_str(), "proc", 0, "") != 0)
			{
				fprintf(stderr, "Cannot mount procfs: %s\n", strerror(errno));
				exit(1);
			}
			close(procFd);

			// process ids end where macOS' do (PID_MAX, 99999): its programs may refuse a larger one, as `ps` does
			// ("process id too large"). The limit is a PID namespace's own from Linux 6.14; before that it is the
			// host's, and is left alone.
			struct utsname host;
			int major = 0, minor = 0;
			if (uname(&host) == 0 && sscanf(host.release, "%d.%d", &major, &minor) == 2 && (major > 6 || (major == 6 && minor >= 14)))
			{
				int limitFd = open("/proc/sys/kernel/pid_max", O_WRONLY | O_CLOEXEC);
				if (limitFd < 0 || write(limitFd, "100000", 6) != 6)
					fprintf(stderr, "Warning: process ids may pass 99999: %s\n", strerror(errno));
				if (limitFd >= 0)
					close(limitFd);
			}
		}
		close(mergedFd);
		close(prefixFd);

		becomeLaunchd(prefix, originalUID, originalGID, core_limit, default_limit, childWaitFDs[0]);
	}

	// this is the parent
	close(childWaitFDs[0]);
	close(mergedFd);
	close(prefixFd);

	// without launchd there is nothing to serve: every launcher call would wait for it in vain
	if (!readReadyByte(childWaitFDs[1])) {
		fprintf(stderr, "launchd's process failed to set up its namespace\n");
		exit(1);
	}

	// drop our privileges
	// x86Sim (willi/darlingserver#20): run at nice -10 while we're still root. Every Mach call and trap of every Darling
	// process waits on darlingserver, so at nice 0 a call queued behind the work of the very processes waiting for it.
	// On Linux this sets this thread's nice value and the Server's workers (made below) inherit it; launchd, cloned
	// above, and every process it starts keep the nice value we started with. DSERVER_NICE=<n> overrides (0: unchanged).
	{
		const char* niceEnv = getenv("DSERVER_NICE");
		int niceValue = niceEnv ? atoi(niceEnv) : -10;
		if (niceValue != 0 && setpriority(PRIO_PROCESS, 0, niceValue) != 0) {
			fprintf(stderr, "Warning: failed to set darlingserver's nice value to %d: %s\n", niceValue, strerror(errno));
		}
	}

	perma_drop_privileges(originalUID, originalGID);
	prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
	umask(userUmask);
	if (setrlimit(RLIMIT_CORE, &core_limit) != 0) {
		fprintf(stderr, "Warning: failed to increase core limit: %s\n", strerror(errno));
	}

	// a client can exit while we are writing to one of its pipes or sockets;
	// that must fail with EPIPE instead of killing the server.
	// this is done only here, after launchd's process has been created, because an ignored
	// SIGPIPE survives execve() and launchd (and every process it spawns) must start with the default.
	signal(SIGPIPE, SIG_IGN);

#if DSERVER_ASAN
	// set up a signal handler to print leak info
	struct sigaction leak_info_action;
	leak_info_action.sa_handler = handle_sigusr1;
	leak_info_action.sa_flags = SA_RESTART;
	sigemptyset(&leak_info_action.sa_mask);
	sigaction(SIGUSR1, &leak_info_action, NULL);
#endif

	// our IDs no longer change, so the credentials sent with every message can be cached
	DarlingServer::Message::initializeServerCredentials();

	// create the server
	DarlingServer::PlatformIdentity::prefixMachineIDPath = std::string(prefix) + "/.darling-machine-id";
	auto server = new DarlingServer::Server(prefix);

	detachStdio();

	// tell the child to go ahead; the socket has been created
	sendReadyByte(childWaitFDs[1]);
	close(childWaitFDs[1]);

	// start the main loop
	server->start();

	// this should never happen
	std::cerr << "Server exited main loop!" << std::endl;
	delete server;

	return 1;
};
