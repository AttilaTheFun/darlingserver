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

#include <signal.h>
#include <darlingserver/process.hpp>
#include <darlingserver/registry.hpp>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/uio.h>
#include <darlingserver/logging.hpp>
#include <darlingserver/code-signing.hpp>
#include <darlingserver/system-config.hpp>
#include <darlingserver/iosurface.hpp>
#include <kern/cs_blobs.h>

#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <utility> // x86Sim
#include <vector> // x86Sim
#include <dirent.h>
#include <cstdio>
#include <cstring>

#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <cstdlib>
#include <linux/fs.h>
#include <atomic>
#include <algorithm>
#include <string>

#include "procmap-query.h"
#include <string_view> // x86Sim

static DarlingServer::Log processLog("process");

DarlingServer::Process::Process(ID id, NSID nsid, Architecture architecture, int pipe, bool forkChild):
	_pid(id),
	_nspid(nsid),
	_architecture(architecture)
{
	int pidfd = (pipe >= 0) ? pipe : syscall(SYS_pidfd_open, _pid, 0);
	if (pidfd < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to open pidfd for process");
	}

	_pidfd = std::make_shared<FD>(pidfd);

	// we could use stat instead of status, but it's more complicated with comm potentially getting in the way of parsing (it can include whitespace and parentheses)
	std::ifstream statusFile("/proc/" + std::to_string(id) + "/status");
	std::string line;

	std::shared_ptr<Process> parentProcess = nullptr;

	while (std::getline(statusFile, line)) {
		if (line.substr(0, sizeof("PPid") - 1) == "PPid") {
			auto pos = line.find_last_of('\t');
			std::string id;

			if (pos != line.npos) {
				id = line.substr(pos + 1);
			}

			if (id.empty()) {
				throw std::runtime_error("Failed to parse parent process ID");
			}

			if (auto maybeParentProcess = processRegistry().lookupEntryByID(std::stoi(id))) {
				parentProcess = *maybeParentProcess;
				_parentProcess = parentProcess;
			}

			break;
		}
	}

	if (parentProcess) {
		std::shared_lock parentLock(parentProcess->_rwlock);

		// inherit vchroot from parent process
		_vchrootDescriptor = parentProcess->_vchrootDescriptor;
		_cachedVchrootPath = parentProcess->_cachedVchrootPath;

		// inherit groups from parent process
		_groups = parentProcess->_groups;

		// a forked process runs the same code as its parent, in the same sandbox,
		// but has not denied attachment itself
		_csState = parentProcess->_csState;
		_csState.darling_flags = CodeSigning::darlingFlagsInheritedByFork(_csState.darling_flags);
		_csImage = parentProcess->_csImage;
		_executableFile = parentProcess->_executableFile;
		_executableFileSaid = parentProcess->_executableFileSaid;
		_programName = parentProcess->_programName;
		_startedBy = parentProcess->_startedBy;

		// (launchd answers for nobody)
		if (parentProcess->_nspid != 1) {
			_answeredBy = parentProcess->_answeredBy;
			if (!_answeredBy) {
				_answeredBy = parentProcess->_ownAnswer;
				std::lock_guard answerLock(_answeredBy->mutex);
				_answeredBy->process = parentProcess;
			}
		}

		// fork does not change a task's architecture, only exec does. The task of a program run
		// under an emulator was registered by the host-native loader, so its fork child reports a
		// different architecture than its parent's task has.
		if (forkChild) {
			_architecture = parentProcess->_architecture;
		}
	} else {
		_resetCodeSigningState();

		// the first process has no parent to inherit from, so it may register once
		_csMayRegister = (_nspid == 1);
	}

	// NOTE: see thread.cpp for why it's okay to use `this` here
	_dtapeTask = dtape_task_create(parentProcess ? parentProcess->_dtapeTask : nullptr, _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
	_dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0);

	processLog.info() << "New process created with ID " << _pid << " and NSID " << _nspid;
};

DarlingServer::Process::Process(KernelProcessConstructorTag tag):
	_pid(-1),
	_nspid(0)
{
#if __x86_64__
	_architecture = Architecture::x86_64;
#elif __i386__
	_architecture = Architecture::i386;
#elif __aarch64__
	_architecture = Architecture::ARM64;
#elif __arm__
	_architecture = Architecture::ARM32;
#else
	#error Unknown architecture
#endif
	_resetCodeSigningState();
	_dtapeTask = dtape_task_create(nullptr, _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
};

DarlingServer::Process::~Process() {
	processLog.info() << *this << ": process being destroyed" << processLog.endLog;
	_closeMapsDescriptor();
	_closeSmapsDescriptor();
};

DarlingServer::Process::ID DarlingServer::Process::id() const {
	return _pid;
};

DarlingServer::Process::NSID DarlingServer::Process::nsid() const {
	return _nspid;
};

DarlingServer::EternalID DarlingServer::Process::eternalID() const {
	return _eid;
};

void DarlingServer::Process::_setEternalID(EternalID eid) {
	_eid = eid;
};

std::vector<std::shared_ptr<DarlingServer::Thread>> DarlingServer::Process::threads() const {
	std::vector<std::shared_ptr<DarlingServer::Thread>> result;
	std::shared_lock lock(_rwlock);

	for (auto& [nsid, maybeThread]: _threads) {
		if (auto thread = maybeThread.lock()) {
			result.push_back(thread);
		}
	}

	return result;
};

std::string DarlingServer::Process::vchrootPath() const {
	std::shared_lock lock(_rwlock);
	return _cachedVchrootPath;
};

void DarlingServer::Process::setVchrootDirectory(std::shared_ptr<FD> directoryDescriptor) {
	std::unique_lock lock(_rwlock);
	_vchrootDescriptor = directoryDescriptor;

	char* tmp = new char[4096];

	auto fdPath = "/proc/self/fd/" + std::to_string(_vchrootDescriptor->fd());
	auto len = readlink(fdPath.c_str(), tmp, 4095);

	if (len < 0) {
		throw std::system_error(errno, std::generic_category(), "readlink");
	}

	tmp[len] = '\0';

	_cachedVchrootPath = std::string(tmp);
	delete[] tmp;
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::currentProcess() {
	auto thread = Thread::currentThread();
	if (!thread) {
		return nullptr;
	}

	return thread->process();
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::parentProcess() const {
	return _parentProcess.lock();
};

DarlingServer::Process::Responsible DarlingServer::Process::responsible() const {
	std::shared_ptr<Answer> answer;
	{
		std::shared_lock lock(_rwlock);
		if (_nspid == 1) {
			return { 0, 0, false, nullptr };
		}
		answer = _answeredBy;
	}
	if (answer) {
		// (an answer's lock is taken under a process's, never the other way round)
		std::shared_ptr<Process> its;
		{
			std::lock_guard lock(answer->mutex);
			its = answer->process.lock();
		}
		auto token = its ? its->auditToken() : std::nullopt;
		if (token) {
			return { its->nsid(), (*token)[7], false, its->executableFile() };
		}
		std::lock_guard lock(answer->mutex);
		if (answer->ended) {
			return { nsid(), answer->version, true, answer->file };
		}
		// (it ends at this moment, and has not said yet what it was: nobody's rights)
		return { nsid(), 0, true, nullptr };
	}
	auto own = auditToken();
	return { nsid(), own ? (*own)[7] : 0, false, executableFile() };
};

void DarlingServer::Process::answerForItself() {
	std::unique_lock lock(_rwlock);
	_answeredBy = nullptr;
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::kernelProcess() {
	static std::shared_ptr<Process> process = [&]() {
		auto proc = std::make_shared<Process>(KernelProcessConstructorTag());
		processRegistry().registerEntry(proc, true);
		return proc;
	}();
	return process;
};

bool DarlingServer::Process::startSuspended() const {
	std::shared_lock lock(_rwlock);
	return _startSuspended;
};

void DarlingServer::Process::setStartSuspended(bool startSuspended) {
	std::unique_lock lock(_rwlock);
	_startSuspended = startSuspended;
};

bool DarlingServer::Process::takeStartSuspension() {
	std::unique_lock lock(_rwlock);
	if (!_startSuspended) {
		return false;
	}
	_startSuspended = false;
	_startStopped = true;
	// stopped under the lock, so that a resume (resumeStartSuspension) comes wholly before or after it
	kill(id(), SIGSTOP);
	return true;
};

bool DarlingServer::Process::resumeStartSuspension() {
	std::unique_lock lock(_rwlock);
	if (_startSuspended) {
		// resumed before it reached its start: it won't stop
		_startSuspended = false;
		return true;
	}
	if (_startStopped) {
		_startStopped = false;
		kill(id(), SIGCONT);
		return true;
	}
	return false;
};

// Kernels built without CONFIG_CROSS_MEMORY_ATTACH (Apple's containerization kernel, for one) have no
// process_vm_readv/writev: read and write the process through /proc/<pid>/mem instead.
bool DarlingServer::Process::_procMemFallback(bool isWrite, uintptr_t remoteAddress, void* localBuffer, size_t length) const {
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/mem", (int)id());
	int fd = open(path, (isWrite ? O_RDWR : O_RDONLY) | O_CLOEXEC);
	if (fd < 0) {
		return false;
	}
	size_t done = 0;
	while (done < length) {
		ssize_t n = isWrite
			? pwrite(fd, (const char*)localBuffer + done, length - done, (off_t)(remoteAddress + done))
			: pread(fd, (char*)localBuffer + done, length - done, (off_t)(remoteAddress + done));
		if (n <= 0) {
			int code = n < 0 ? errno : EFAULT;
			close(fd);
			errno = code;
			return false;
		}
		done += n;
	}
	close(fd);
	return true;
};

// x86Sim: posix_spawn returns once the child has exec'd on macOS, so nobody can see that exec as NOTE_EXEC.
// Here the parent's posix_spawn returns at the Linux execve of mldr and the child registers the exec with us
// later, after the parent may have attached an EVFILT_PROC source: launchd_sim then took xpcproxy_sim's own
// start for the exec of the service and marked the job running before xpcproxy_sim had exec'd the real
// program, and runningboardd read the bundle properties of xpcproxy_sim for every extension ("could not find
// extension point", so PosterKit's rendering assertions were refused and the wallpaper never drew).
void DarlingServer::Process::setSpawnExec(bool spawnExec) {
	std::unique_lock lock(_rwlock);
	_spawnExec = spawnExec;
};

bool DarlingServer::Process::_readOrWriteMemory(bool isWrite, uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode) const {
	struct iovec local;
	struct iovec remote;
	const auto func = isWrite ? process_vm_writev : process_vm_readv;
	static DarlingServer::Log processMemoryAccessLog("procmem");

	if (isDead()) {
		processMemoryAccessLog.error()
			<< "Failed to "
			<< (isWrite ? "write " : "read ")
			<< length
			<< " byte(s) at 0x"
			<< std::hex << remoteAddress << std::dec
			<< " in process "
			<< id()
			<< " ("
			<< nsid()
			<< "): process dead"
			<< processMemoryAccessLog.endLog;
		if (errorCode) {
			*errorCode = ESRCH;
		}
		return false;
	}

	local.iov_base = localBuffer;
	local.iov_len = length;

	remote.iov_base = (void*)remoteAddress;
	remote.iov_len = length;

	if (func(id(), &local, 1, &remote, 1, 0) < 0 && !(errno == ENOSYS && _procMemFallback(isWrite, remoteAddress, localBuffer, length))) {
		int code = errno;
		processMemoryAccessLog.error()
			<< "Failed to "
			<< (isWrite ? "write " : "read ")
			<< length
			<< " byte(s) at 0x"
			<< std::hex << remoteAddress << std::dec
			<< " in process "
			<< id()
			<< " ("
			<< nsid()
			<< "): "
			<< code
			<< " ("
			<< strerror(code)
			<< ")"
			<< processMemoryAccessLog.endLog;
		if (errorCode) {
			*errorCode = code;
		}
		return false;
	} else {
		processMemoryAccessLog.debug()
			<< "Successfully "
			<< (isWrite ? "wrote " : "read ")
			<< length
			<< " byte(s) at 0x"
			<< std::hex << remoteAddress << std::dec
			<< " in process "
			<< id()
			<< " ("
			<< nsid()
			<< ")"
			<< processMemoryAccessLog.endLog;
		if (errorCode) {
			*errorCode = 0;
		}
		return true;
	}
};

bool DarlingServer::Process::readMemory(uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode) const {
	return _readOrWriteMemory(false, remoteAddress, localBuffer, length, errorCode);
};

bool DarlingServer::Process::writeMemory(uintptr_t remoteAddress, const void* localBuffer, size_t length, int* errorCode) const {
	// the const_cast is safe; when writing to a process' memory, localBuffer is not modified
	return _readOrWriteMemory(true, remoteAddress, const_cast<void*>(localBuffer), length, errorCode);
};

void DarlingServer::Process::notifyCheckin(Architecture architecture, bool isFork, bool fromMainThread) {
	std::unique_lock lock(_rwlock);

	// x86Sim: an exec'd image checks in on its main thread before it makes any other thread, so that check-in, and only
	// that one, completes an exec announced at its checkout. Before, the exec pipe's hangup set a flag that the next
	// check-in took as the exec; when the new image's main-thread check-in was handled before that hangup (the epoll
	// thread drains every queued message first, and takes at most 16 events per wait), the flag outlived it and the
	// image's first new thread's check-in ran this exec branch: it declared every other thread dead, the caller too,
	// whose reply Thread::pushCallReply then dropped. That thread waited for ever in its check-in and its creator spun
	// in mldr's __darling_thread_create (seen: SurfBoard's boot wedge on cov-vision, 2026-11-14).
	bool didExec = !isFork && fromMainThread && _execsInFlight > 0;

	if (didExec) {
		// exec case

		processLog.info() << *this << ": replacing process with a new task (with architecture \"" << architectureToString(architecture) << "\")" << processLog.endLog;

		// clear all threads except the main thread
		std::shared_ptr<Thread> mainThread = nullptr;
		while (!_threads.empty()) {
			auto it = _threads.begin();
			auto thread = it->second.lock();
			lock.unlock();
			if (thread) {
				if (thread->_nstid == _nspid) {
					mainThread = thread;
				} else {
					thread->_process = nullptr;
					thread->notifyDead();
				}
			}
			lock.lock();
			_threads.erase(it);
		}
		if (!mainThread) {
			throw std::runtime_error("Main thread for process died?");
		}
		_threads[mainThread->nsid()] = mainThread;

		// update the process architecture
		_architecture = architecture;

		// the old `/proc/<pid>/maps` and smaps descriptors refer to the address space that the exec replaced
		_closeMapsDescriptor();
		_closeSmapsDescriptor();

		// (juicebox) the emulation's part is done without this process's lock: creating and destroying tasks, threads
		// and semaphores can suspend the microthread, and no native lock may be held across that (lockcheck.cpp). The
		// new task, thread and semaphores are made first, put in place under the lock, and the old ones destroyed after.
		// What the window without the lock can meet: the process's death (Process::_notifyDead's kernel microthread
		// releases `_dtapeTask` and clears it, without this lock). The old task is held by a reference of our own across
		// the window, and the new objects go in only if the process is not dead and still has that task; otherwise its
		// death has the old task, and the new objects are given back.
		auto oldTask = _dtapeTask;
		const auto newArchitecture = _architecture; // (the check-in's, set above under the lock)
		dtape_task_retain(oldTask);
		lock.unlock();
		auto newTask = dtape_task_create(oldTask, _nspid, this, static_cast<dserver_rpc_architecture_t>(newArchitecture));
		dtape_task_copy_sigexc(newTask, oldTask); // (juicebox: exception mode lasts across exec, as XNU's P_LSIGEXC)
		dtape_task_save_ids(newTask);
		auto newThread = dtape_thread_create(newTask, mainThread->_nstid, mainThread.get());
		auto newForkWaitSemaphore = dtape_semaphore_create(newTask, 0);
		dtape_semaphore_t* newS2C[4] = { dtape_semaphore_create(newTask, 1), dtape_semaphore_create(newTask, 0),
			dtape_semaphore_create(newTask, 0), dtape_semaphore_create(newTask, 0) };
		lock.lock();

		if (_dead || _dtapeTask != oldTask) {
			lock.unlock();
			for (auto semaphore : newS2C)
				dtape_semaphore_destroy(semaphore);
			dtape_semaphore_destroy(newForkWaitSemaphore);
			dtape_thread_release(newThread);
			dtape_task_release(newTask);
			dtape_task_release(oldTask); // (our own reference)
			lock.lock();
		} else {
			_dtapeTask = newTask;
			auto oldThread = std::exchange(mainThread->_dtapeThread, newThread);

			// the cancel flag's TSD slot belonged to the old image;
			// the new image registers its own when its libpthread initializes
			mainThread->_cancelMarkedAddress = 0;

			// the loader reports the new image's UUID once it has parsed the image
			_executableUuid = {};

			dtape_semaphore_t* oldS2C[4] = {
				std::exchange(mainThread->_s2cPerformSempahore, newS2C[0]),
				std::exchange(mainThread->_s2cReplySempahore, newS2C[1]),
				std::exchange(mainThread->_s2cInterruptEnterSemaphore, newS2C[2]),
				std::exchange(mainThread->_s2cInterruptExitSemaphore, newS2C[3]),
			};
			auto oldForkWaitSemaphore = std::exchange(_dtapeForkWaitSemaphore, newForkWaitSemaphore);

			// the old image's semaphores, thread and task, without the lock
			lock.unlock();
			for (auto semaphore : oldS2C)
				dtape_semaphore_destroy(semaphore);
			dtape_semaphore_destroy(oldForkWaitSemaphore);
			dtape_thread_release(oldThread);
			dtape_task_release(oldTask); // (the process's reference)
			dtape_task_release(oldTask); // (our own)
			lock.lock();
		}

		// calls in flight or abandoned belonged to the old image; the new image starts with no S2C history
		{
			std::unique_lock threadLock(mainThread->_rwlock);
			mainThread->_s2cReply = std::nullopt;
			mainThread->_s2cCallInFlight = false;
			mainThread->_s2cAbandonedCalls.clear();
			mainThread->_s2cInterruptAbandoned = 0;
			mainThread->_s2cInterruptEntered = false;
			mainThread->_s2cInterruptAwaited = false;
			mainThread->_s2cTakenInCall = false;
			mainThread->_s2cStaleMappings.clear();
			mainThread->_s2cReusableStaleMappings.clear();
		}

		// the new image has not been verified yet, and it starts under the policy in effect now;
		// a denial of attachment and a sandbox survive the exec
		{
			auto kept = CodeSigning::darlingFlagsKeptAcrossExec(_csState.darling_flags);
			_resetCodeSigningState();
			_csState.darling_flags |= kept;
			_csMayRegister = true;
			_executableFile = nullptr;
			_executableFileSaid = false;
			_programName.clear();
			_startedBy = std::move(_startedByNext);
			_startedByNext.clear();
		}
	}

	bool spawnExec = false; // x86Sim
	if (didExec || isFork) {
		// a fork child's check-in comes before its posix_spawn sets the flag; the exec's ends it
		spawnExec = _spawnExec;
		_spawnExec = false;
	}
	if (didExec) {
		_execsInFlight = 0;
	}

	lock.unlock();

	if (didExec) {
		// the image the process held IOSurfaces from is gone
		IOSurfaceRegistry::sharedInstance().forgetProcess(id());
	}
	if (didExec && !spawnExec) {
		// notify listeners that we have exec'd (i.e. been replaced)
		_notifyListeningKqchannels(NOTE_EXEC, 0);
	} else if (isFork) {
		// only a fork child's check-in: its parent waits in fork() for exactly this one. a check-in
		// from an exec'd image whose exec has not been reported yet must not wake the parent, or the
		// parent's next fork() returns before that child has checked in and inherited its ports.
		// notify the parent process (if we have one) that we've arrived
		if (auto parent = _parentProcess.lock()) {
			// a forked child runs the parent's image
			setExecutablePath(parent->executablePath());
			setExecutableUuid(parent->executableUuid());

			{
				// the parent may have died (or be dying) before we checked in;
				// its fork-wait semaphore is gone then and there's no one left to wake up
				// (juicebox: a reference taken under the parent's lock, the semaphore raised without it: lockcheck.cpp)
				dtape_semaphore_t* forkWaitSemaphore = nullptr;
				{
					std::shared_lock parentLock(parent->_rwlock);
					forkWaitSemaphore = parent->_dtapeForkWaitSemaphore;
					if (forkWaitSemaphore)
						dtape_semaphore_retain(forkWaitSemaphore);
				}
				if (forkWaitSemaphore) {
					dtape_semaphore_up(forkWaitSemaphore);
					dtape_semaphore_release(forkWaitSemaphore);
				}
			}
			parent->_notifyListeningKqchannels(NOTE_FORK, nsid());
		}
	}
};

void DarlingServer::Process::noteExecCheckout() {
	std::unique_lock lock(_rwlock);

	processLog.info() << "Process " << id() << " (" << nsid() << ") is now pending replacement" << processLog.endLog;

	++_execsInFlight;
};

void DarlingServer::Process::noteExecFailed() {
	std::unique_lock lock(_rwlock);

	// the new image may have checked in already (then it was a later exec that succeeded, and the count is 0)
	if (_execsInFlight > 0) {
		--_execsInFlight;
	}
};

void DarlingServer::Process::registerKqchan(std::shared_ptr<Kqchan> kqchan) {
	std::unique_lock lock(_rwlock);

	_kqchannels[kqchan->_idForProcess()] = kqchan;
};

void DarlingServer::Process::unregisterKqchan(std::shared_ptr<Kqchan> kqchan) {
	std::unique_lock lock(_rwlock);

	_kqchannels.erase(kqchan->_idForProcess());
};

bool DarlingServer::Process::waitForChildAfterFork() {
	// this function is always called within a microthread
	return dtape_semaphore_down_simple(_dtapeForkWaitSemaphore);
};

bool DarlingServer::Process::registerListeningKqchan(std::shared_ptr<Kqchan::Process> kqchan) {
	std::unique_lock lock(_rwlock);
	if (_dead) {
		// its exit has been announced already (or is being, to those registered before)
		return false;
	}
	uintptr_t id = static_cast<std::shared_ptr<Kqchan>>(kqchan)->_idForProcess();
	_listeningKqchannels[id] = kqchan;
	return true;
};

void DarlingServer::Process::unregisterListeningKqchan(uintptr_t kqchanID) {
	std::unique_lock lock(_rwlock);
	_listeningKqchannels.erase(kqchanID);
};

void DarlingServer::Process::_notifyListeningKqchannels(uint32_t event, int64_t data) {
	decltype(_listeningKqchannels) listeningKqchannels;

	// we do NOT want to be holding our rwlock when we notify the kqchannels; that can lead to deadlocks
	{
		std::shared_lock lock(_rwlock);
		listeningKqchannels = _listeningKqchannels;
	}

	for (auto& [id, maybeKqchan]: listeningKqchannels) {
		auto kqchan = maybeKqchan.lock();

		if (!kqchan) {
			continue;
		}

		kqchan->_notify(event, data);
	}
};

bool DarlingServer::Process::is64Bit() const {
	return _architecture == Architecture::x86_64 || _architecture == Architecture::ARM64;
};

DarlingServer::Process::Architecture DarlingServer::Process::architecture() const {
	return _architecture;
};

void DarlingServer::Process::logToStream(Log::Stream& stream) const {
	stream << "[P:" << _pid << "(" << _nspid << ")]";
};

// the fields of /proc/<pid>/stat and /proc/<pid>/task/<tid>/stat that we use
struct ProcStat {
	unsigned long long minorFaults;
	unsigned long long majorFaults;
	// in clock ticks
	unsigned long long userTime;
	unsigned long long systemTime;
};

static bool readProcStat(const std::string& path, ProcStat& stat) {
	std::ifstream file(path);
	std::string line;
	if (!std::getline(file, line)) {
		return false;
	}

	// the command name is parenthesized and may itself contain spaces and parentheses, so parse after the last ')';
	// the fields after it start with the state (field 3)
	auto endOfComm = line.rfind(')');
	if (endOfComm == std::string::npos) {
		return false;
	}

	std::istringstream fields(line.substr(endOfComm + 1));
	std::string field;
	stat = {};
	for (int index = 3; index <= 15; ++index) {
		if (!(fields >> field)) {
			return false;
		}
		unsigned long long value = std::strtoull(field.c_str(), nullptr, 10);
		if (index == 10) {
			stat.minorFaults = value;
		} else if (index == 12) {
			stat.majorFaults = value;
		} else if (index == 14) {
			stat.userTime = value;
		} else if (index == 15) {
			stat.systemTime = value;
		}
	}
	return true;
};

// calls `callback` with the ID of each thread of the host process; false if the threads can't be listed
template<class F>
static bool forEachHostThread(pid_t pid, F callback) {
	DIR* dir = opendir(("/proc/" + std::to_string(pid) + "/task").c_str());
	if (!dir) {
		return false;
	}
	while (auto entry = readdir(dir)) {
		char* end = nullptr;
		unsigned long tid = std::strtoul(entry->d_name, &end, 10);
		if (end != entry->d_name && *end == '\0') {
			callback(static_cast<pid_t>(tid));
		}
	}
	closedir(dir);
	return true;
};

// the host process whose /proc entries describe this task: the server itself for the kernel task
pid_t DarlingServer::Process::statisticsPID() const {
	return (_pid < 0) ? getpid() : _pid;
};

bool DarlingServer::Process::cpuTimes(CPUTimes& times) const {
	if (isDead()) {
		return false;
	}

	long ticksPerSecond = sysconf(_SC_CLK_TCK);
	if (ticksPerSecond <= 0) {
		ticksPerSecond = 100;
	}
	uint64_t nsPerTick = 1000000000ULL / ticksPerSecond;

	// the threads first, so that time they use in between does not count as that of exited threads
	// (the threads of the kernel task are not threads of Linux: all time of the server is that of the task)
	unsigned long long liveUser = 0;
	unsigned long long liveSystem = 0;
	if (_pid >= 0 && !forEachHostThread(statisticsPID(), [&](pid_t tid) {
		ProcStat stat;
		if (readProcStat("/proc/" + std::to_string(statisticsPID()) + "/task/" + std::to_string(tid) + "/stat", stat)) {
			liveUser += stat.userTime;
			liveSystem += stat.systemTime;
		}
	})) {
		return false;
	}

	// the process-wide counters also include the time of the threads that have exited
	ProcStat total;
	if (!readProcStat("/proc/" + std::to_string(statisticsPID()) + "/stat", total)) {
		return false;
	}

	times.liveUserNs = liveUser * nsPerTick;
	times.liveSystemNs = liveSystem * nsPerTick;
	times.terminatedUserNs = (total.userTime > liveUser) ? (total.userTime - liveUser) * nsPerTick : 0;
	times.terminatedSystemNs = (total.systemTime > liveSystem) ? (total.systemTime - liveSystem) * nsPerTick : 0;
	return true;
};

bool DarlingServer::Process::eventCounts(EventCounts& counts) const {
	if (isDead()) {
		return false;
	}

	ProcStat total;
	if (!readProcStat("/proc/" + std::to_string(statisticsPID()) + "/stat", total)) {
		return false;
	}

	counts.faults = total.minorFaults + total.majorFaults;
	// the faults that had to read from storage
	counts.pageins = total.majorFaults;
	counts.contextSwitches = 0;

	forEachHostThread(statisticsPID(), [&](pid_t tid) {
		std::ifstream status("/proc/" + std::to_string(statisticsPID()) + "/task/" + std::to_string(tid) + "/status");
		std::string line;
		while (std::getline(status, line)) {
			unsigned long long value = 0;
			if (sscanf(line.c_str(), "voluntary_ctxt_switches: %llu", &value) == 1 || sscanf(line.c_str(), "nonvoluntary_ctxt_switches: %llu", &value) == 1) {
				counts.contextSwitches += value;
			}
		}
	});

	return true;
};

DarlingServer::Process::MemoryInfo DarlingServer::Process::memoryInfo() const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryInfo");
	}

	MemoryInfo info {};
	std::ifstream file("/proc/" + std::to_string(statisticsPID()) + "/statm");

	if (!(file >> info.virtualSize >> info.residentSize)) {
		// the process died after the check above
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryInfo");
	}

	info.virtualSize *= sysconf(_SC_PAGESIZE);
	info.residentSize *= sysconf(_SC_PAGESIZE);

	// CHECKME: can different processes have different page sizes on Linux?
	info.pageSize = sysconf(_SC_PAGESIZE);

	// TODO
	info.regionCount = 0;

	// x86Sim: task_info's user / system time (RunningBoard's elapsedCPUTimeForFrontBoard, `ps`, Instruments) was
	// always 0: /proc/<pid>/stat fields 14 and 15 (clock ticks), after the comm field's closing parenthesis
	std::ifstream st("/proc/" + std::to_string(_pid) + "/stat");
	std::string line;
	if (std::getline(st, line)) {
		auto rp = line.rfind(')');
		if (rp != std::string::npos) {
			std::istringstream fields(line.substr(rp + 2));
			std::string f;
			unsigned long long utime = 0, stime = 0;
			// the fields after it start at field 3 (state); utime is field 14, stime 15
			for (int i = 3; i <= 15 && (fields >> f); i++) {
				if (i == 14) utime = std::stoull(f);
				if (i == 15) stime = std::stoull(f);
			}
			long hz = sysconf(_SC_CLK_TCK);
			if (hz > 0) {
				info.userTimeUs = utime * 1000000ull / hz;
				info.systemTimeUs = stime * 1000000ull / hz;
			}
		}
	}

	// the breakdown: Linux has no counterpart of the compressor, so swap is the stand-in
	// for compressed memory in the footprint, and the rest follows Mach's definitions of
	// "internal" (anonymous) and "external" (file-backed) pages
	uint64_t rssAnon = 0, rssFile = 0, rssShmem = 0, vmSwap = 0, vmHwm = 0;
	bool haveBreakdown = false;
	{
		std::ifstream status("/proc/" + std::to_string(statisticsPID()) + "/status");
		std::string line;
		while (std::getline(status, line)) {
			unsigned long long kb = 0;
			char name[16] = {0};
			if (sscanf(line.c_str(), "%15[A-Za-z]: %llu kB", name, &kb) != 2) {
				continue;
			}
			if (strcmp(name, "RssAnon") == 0) {
				rssAnon = kb * 1024;
				haveBreakdown = true;
			} else if (strcmp(name, "RssFile") == 0) {
				rssFile = kb * 1024;
			} else if (strcmp(name, "RssShmem") == 0) {
				rssShmem = kb * 1024;
			} else if (strcmp(name, "VmSwap") == 0) {
				vmSwap = kb * 1024;
			} else if (strcmp(name, "VmHWM") == 0) {
				vmHwm = kb * 1024;
			}
		}
	}

	if (haveBreakdown) {
		info.internalSize = rssAnon + rssShmem;
		info.externalSize = rssFile;
		info.swappedSize = vmSwap;
	} else {
		// no per-type counters (kernels before 4.5): count everything resident as anonymous
		info.internalSize = info.residentSize;
	}
	info.physFootprint = info.internalSize + info.swappedSize;

	// The kernel's high-water mark can lag the resident size it has just reported by a
	// few pages (per-thread counter batching), so both peaks are also kept monotonic
	// here: a peak never goes down between queries.
	auto raisePeak = [](std::atomic<uint64_t>& peak, uint64_t value) {
		uint64_t current = peak.load(std::memory_order_relaxed);
		while (current < value && !peak.compare_exchange_weak(current, value, std::memory_order_relaxed)) {
		}
		return std::max(current, value);
	};
	info.residentSizePeak = raisePeak(_residentSizePeak, std::max(vmHwm, info.residentSize));
	info.physFootprintPeak = raisePeak(_physFootprintPeak, info.physFootprint);

	return info;
};

// x86Sim: /proc/<pid>/maps is parsed by hand, not with std::regex. mach_make_memory_entry (every xpc_shmem, e.g.
// MTLSimDriver's command-buffer segments) and the memfd-for-region RPC look a region up here, and a simulator process
// has thousands of mappings: matching a regex against every line took ~75% of darlingserver's worker thread during
// CoreAnimation animations, which capped the frame rate. Only the line holding the address is parsed in full.
// Fields: start-end perms offset dev inode [path] (the path tells anonymous shared memory from file mappings).
static bool parseHex(const char*& p, const char* end, uintptr_t& out) {
	const char* start = p;
	uintptr_t v = 0;
	for (; p < end; ++p) {
		char c = *p;
		unsigned d;
		if (c >= '0' && c <= '9') d = c - '0';
		else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
		else break;
		v = (v << 4) | d;
	}
	out = v;
	return p != start;
}
static void skipSpaces(const char*& p, const char* end) { while (p < end && (*p == ' ' || *p == '\t')) ++p; }
static const char* skipField(const char* p, const char* end) { while (p < end && *p != ' ' && *p != '\t') ++p; return p; }

// parses the "start-end perms offset" prefix of a `/proc/<pid>/maps` line
static bool parseMapsLine(const std::string& line, uintptr_t& start, uintptr_t& end, char (&perms)[8], uintptr_t& offset) {
	unsigned long long startValue = 0;
	unsigned long long endValue = 0;
	unsigned long long offsetValue = 0;
	char permsValue[8] = {0};

	if (sscanf(line.c_str(), "%llx-%llx %7s %llx", &startValue, &endValue, permsValue, &offsetValue) != 4) {
		return false;
	}

	start = startValue;
	end = endValue;
	offset = offsetValue;
	memcpy(perms, permsValue, sizeof(perms));
	return true;
};

// runs PROCMAP_QUERY on a `/proc/<pid>/maps` descriptor; returns 0 or an errno value
static int procmapQuery(int mapsFd, uint64_t address, uint64_t flags, struct procmap_query& query) {
	memset(&query, 0, sizeof(query));
	query.size = sizeof(query);
	query.query_flags = flags;
	query.query_addr = address;
	return (ioctl(mapsFd, PROCMAP_QUERY, &query) == 0) ? 0 : errno;
};

static int procmapProtection(uint64_t vmaFlags) {
	int protection = 0;
	if (vmaFlags & PROCMAP_QUERY_VMA_READABLE) {
		protection |= PROT_READ;
	}
	if (vmaFlags & PROCMAP_QUERY_VMA_WRITABLE) {
		protection |= PROT_WRITE;
	}
	if (vmaFlags & PROCMAP_QUERY_VMA_EXECUTABLE) {
		protection |= PROT_EXEC;
	}
	return protection;
};

// set once the running kernel turns out not to support PROCMAP_QUERY
static std::atomic<bool> procmapQueryUnsupported(false);

void DarlingServer::Process::_closeMapsDescriptor() {
	std::unique_lock lock(_mapsMutex);
	if (_mapsFd >= 0) {
		close(_mapsFd);
		_mapsFd = -1;
	}
};

//
// Looks up the VMA that covers `address` (or, with `coveringOrNext`, the first one above it) with PROCMAP_QUERY.
//
// Returns false if the lookup found nothing or could not be done at all; the caller then parses the text of
// `/proc/<pid>/maps`, which also lists the gate area ("[vsyscall]") that PROCMAP_QUERY does not report.
//
bool DarlingServer::Process::_queryRegion(uintptr_t address, bool coveringOrNext, uintptr_t& start, uintptr_t& end, int& protection, bool& shared, uint64_t& offset) const {
	if (procmapQueryUnsupported.load(std::memory_order_relaxed)) {
		return false;
	}

	std::unique_lock lock(_mapsMutex);

	// a cached descriptor can go stale (e.g. its address space is gone after an exec); retry once with a fresh one
	for (int attempt = 0; attempt < 2; ++attempt) {
		bool fresh = false;

		if (_mapsFd < 0) {
			_mapsFd = open(("/proc/" + std::to_string(_pid) + "/maps").c_str(), O_RDONLY | O_CLOEXEC);
			if (_mapsFd < 0) {
				return false;
			}
			fresh = true;
		}

		struct procmap_query query;
		int error = procmapQuery(_mapsFd, address, coveringOrNext ? PROCMAP_QUERY_COVERING_OR_NEXT_VMA : 0, query);

		if (error == 0) {
			start = query.vma_start;
			end = query.vma_end;
			protection = procmapProtection(query.vma_flags);
			shared = (query.vma_flags & PROCMAP_QUERY_VMA_SHARED) != 0;
			offset = query.vma_offset;
			return true;
		}

		if (error == ENOENT) {
			return false;
		}

		close(_mapsFd);
		_mapsFd = -1;

		// ENOTTY: the kernel predates PROCMAP_QUERY; EINVAL on a fresh descriptor: it rejects this layout of the query
		if (error == ENOTTY || (fresh && error == EINVAL)) {
			procmapQueryUnsupported.store(true, std::memory_order_relaxed);
			return false;
		}

		if (fresh) {
			return false;
		}
	}

	return false;
};

void DarlingServer::Process::_closeSmapsDescriptor() {
	std::unique_lock lock(_smapsMutex);
	if (_smaps.fd >= 0) {
		close(_smaps.fd);
	}
	_smaps = SmapsCursor();
};

//
// Reads `/proc/<pid>/smaps` forward from the cursor until the counts of the mapping that starts at `startAddress` are
// parsed. `found` tells whether that mapping was reached; the return value is false only if the file could not be read.
//
// The reads are small and the parsing stops at the last count that is needed, so the kernel, which writes the text of
// one mapping at a time as the file is read, does not produce the text of mappings that were not asked for yet (their
// counts would be out of date by the time they are asked for).
//
bool DarlingServer::Process::_scanSmaps(uintptr_t startAddress, uint64_t& privateKiB, uint64_t& sharedKiB, bool& found) const {
	found = false;

	for (;;) {
		if (_smaps.haveRegion) {
			if (_smaps.regionStart > startAddress) {
				// the mapping is not there any more (or was never)
				return true;
			}
			if (_smaps.regionStart == startAddress && _smaps.regionComplete) {
				privateKiB = _smaps.privateKiB;
				sharedKiB = _smaps.sharedKiB;
				_smaps.regionServed = true;
				found = true;
				return true;
			}
		}

		auto lineEnd = _smaps.pending.find('\n');
		if (lineEnd == std::string::npos) {
			char chunk[128];
			ssize_t count;
			do {
				count = read(_smaps.fd, chunk, sizeof(chunk));
			} while (count < 0 && errno == EINTR);
			if (count <= 0) {
				// the end of the file (or an error, e.g. the address space is gone): there is no such mapping after the cursor
				return count == 0;
			}
			_smaps.pending.append(chunk, count);
			continue;
		}

		std::string line = _smaps.pending.substr(0, lineEnd);
		_smaps.pending.erase(0, lineEnd + 1);

		// a mapping's header line starts with a (lowercase hexadecimal) address; the field lines, with a capitalized name
		if (!line.empty() && ((line[0] >= '0' && line[0] <= '9') || (line[0] >= 'a' && line[0] <= 'f'))) {
			uintptr_t start;
			uintptr_t end;
			char perms[8];
			uintptr_t offset;
			if (parseMapsLine(line, start, end, perms, offset)) {
				_smaps.haveRegion = true;
				_smaps.regionStart = start;
				_smaps.privateKiB = 0;
				_smaps.sharedKiB = 0;
				_smaps.regionComplete = false;
				_smaps.regionServed = false;
			}
			continue;
		}

		if (!_smaps.haveRegion || _smaps.regionStart != startAddress) {
			continue;
		}

		char field[32];
		unsigned long long kib;
		if (sscanf(line.c_str(), "%31[^:]: %llu kB", field, &kib) != 2) {
			continue;
		}
		if (strcmp(field, "Private_Clean") == 0 || strcmp(field, "Private_Dirty") == 0) {
			_smaps.privateKiB += kib;
			if (field[8] == 'D') {
				// the last of the counts (Shared_* come before Private_*)
				_smaps.regionComplete = true;
			}
		} else if (strcmp(field, "Shared_Clean") == 0 || strcmp(field, "Shared_Dirty") == 0) {
			_smaps.sharedKiB += kib;
		}
	}
};

bool DarlingServer::Process::regionResidency(uintptr_t startAddress, uint64_t& privatePages, uint64_t& sharedPages) const {
	if (isDead()) {
		return false;
	}

	uint64_t privateKiB = 0;
	uint64_t sharedKiB = 0;
	bool found = false;

	{
		std::unique_lock lock(_smapsMutex);

		// Reading on from where the previous call stopped serves a walk over the mappings in ascending order.
		// Anything else (an earlier mapping, the same mapping again, a mapping that was not found) starts reading the
		// file from its start, which also gives the counts as they are now.
		bool resumable = _smaps.fd >= 0 && _smaps.haveRegion && (startAddress > _smaps.regionStart || (startAddress == _smaps.regionStart && !_smaps.regionServed));

		auto restart = [&]() {
			if (_smaps.fd >= 0) {
				close(_smaps.fd);
			}
			_smaps = SmapsCursor();
			_smaps.fd = open(("/proc/" + std::to_string(_pid) + "/smaps").c_str(), O_RDONLY | O_CLOEXEC);
			return _smaps.fd >= 0;
		};

		if (!resumable && !restart()) {
			return false;
		}

		bool readable = _scanSmaps(startAddress, privateKiB, sharedKiB, found);

		if (!found && resumable) {
			if (!restart()) {
				return false;
			}
			readable = _scanSmaps(startAddress, privateKiB, sharedKiB, found);
		}

		if (!readable) {
			// the end of the file, or it can't be read: nothing more to resume
			close(_smaps.fd);
			_smaps = SmapsCursor();
		}
	}

	if (!found) {
		return false;
	}

	const uint64_t pageKiB = sysconf(_SC_PAGESIZE) / 1024;
	privatePages = privateKiB / pageKiB;
	sharedPages = sharedKiB / pageKiB;
	return true;
};

DarlingServer::Process::MemoryRegionInfo DarlingServer::Process::memoryRegionInfo(uintptr_t address) const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryRegionInfo");
	}

	MemoryRegionInfo info = {};
	std::string path = "/proc/" + std::to_string(_pid) + "/maps";
	int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		processLog.warning() << *this << ": can't open \"" << path << "\"" << processLog.endLog;
		throw std::system_error(EFAULT, std::generic_category());
	}

	// x86Sim: ask the kernel for the one VMA (PROCMAP_QUERY, Linux 6.11+) instead of reading and parsing the
	// whole maps file (a 256 KB buffer and thousands of lines per call; 5-9% of darlingserver while scrolling,
	// called for every out-of-line memory and memory entry); older kernels fall through to the parser
	{
		static bool noQuery = false;
		if (!noQuery) {
			char name[4096];
			struct procmap_query q;
			memset(&q, 0, sizeof(q));
			q.size = sizeof(q);
			q.query_addr = address;
			q.query_flags = 0; // the VMA covering the address
			q.vma_name_addr = (uintptr_t)name;
			q.vma_name_size = sizeof(name);
			if (ioctl(fd, PROCMAP_QUERY, &q) == 0) {
				close(fd);
				info.startAddress = q.vma_start;
				info.pageCount = (q.vma_end - q.vma_start) / sysconf(_SC_PAGESIZE);
				info.mapOffset = q.vma_offset;
				info.protection = 0;
				if (q.vma_flags & PROCMAP_QUERY_VMA_READABLE) info.protection |= PROT_READ;
				if (q.vma_flags & PROCMAP_QUERY_VMA_WRITABLE) info.protection |= PROT_WRITE;
				if (q.vma_flags & PROCMAP_QUERY_VMA_EXECUTABLE) info.protection |= PROT_EXEC;
				info.shared = (q.vma_flags & PROCMAP_QUERY_VMA_SHARED) != 0;
				info.device = ((uint64_t)q.dev_major << 32) | q.dev_minor;
				info.inode = q.inode;
				info.anonShared = info.shared && q.vma_name_size > 0 && strncmp(name, "/dev/zero", 9) == 0;
				info.memfdShared = info.shared && q.vma_name_size > 0 && (strncmp(name, "/memfd:", 7) == 0 || strstr(name, "/iokitd-") != nullptr);
				return info;
			}
			if (errno == ENOTTY || errno == EINVAL) {
				noQuery = true;
			} else if (errno == ENOENT) {
				close(fd);
				processLog.warning() << *this << ": Address 0x" << std::hex << address << " not found in \"/proc/" << std::dec << _pid << "/maps\"" << processLog.endLog;
				throw std::system_error(EFAULT, std::generic_category());
			}
		}
	}

	// read in chunks; a line split across two reads is carried over
	std::vector<char> buf(256 * 1024);
	size_t have = 0;
	bool eof = false;
	bool found = false;

	while (!found) {
		if (!eof) {
			ssize_t n = read(fd, buf.data() + have, buf.size() - have);
			if (n < 0) {
				if (errno == EINTR) continue;
				break;
			}
			if (n == 0) eof = true;
			have += n;
		}
		const char* p = buf.data();
		const char* end = p + have;
		const char* lineEnd;
		while (p < end && ((lineEnd = (const char*)memchr(p, '\n', end - p)) || eof)) {
			if (!lineEnd) lineEnd = end;
			const char* q = p;
			uintptr_t start, stop;
			if (!parseHex(q, lineEnd, start) || q >= lineEnd || *q++ != '-' || !parseHex(q, lineEnd, stop)) {
				processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
			} else if (stop > address && start <= address) {
				skipSpaces(q, lineEnd);
				const char* perms = q;
				q = skipField(q, lineEnd);
				std::string_view permsView(perms, q - perms);
				skipSpaces(q, lineEnd);
				uintptr_t offset = 0;
				parseHex(q, lineEnd, offset);
				skipSpaces(q, lineEnd);
				// device, "major:minor" in hex (the form dtape_hook_fd_identity uses: major << 32 | minor)
				uintptr_t devMajor = 0, devMinor = 0;
				parseHex(q, lineEnd, devMajor);
				if (q < lineEnd && *q == ':') { ++q; parseHex(q, lineEnd, devMinor); }
				q = skipField(q, lineEnd);
				skipSpaces(q, lineEnd);
				uint64_t inode = 0;
				while (q < lineEnd && *q >= '0' && *q <= '9') inode = inode * 10 + (*q++ - '0');
				skipSpaces(q, lineEnd);
				std::string_view pathView(q, lineEnd - q);

				info.startAddress = start;
				info.pageCount = (stop - start) / sysconf(_SC_PAGESIZE);
				info.mapOffset = offset;
				info.protection = 0;
				if (permsView.find('r') != std::string_view::npos) info.protection |= PROT_READ;
				if (permsView.find('w') != std::string_view::npos) info.protection |= PROT_WRITE;
				if (permsView.find('x') != std::string_view::npos) info.protection |= PROT_EXEC;
				info.shared = permsView.find('s') != std::string_view::npos;
				info.device = ((uint64_t)devMajor << 32) | devMinor;
				info.inode = inode;
				// x86Sim: shared anonymous memory is a shmem object Linux names "/dev/zero (deleted)"
				info.anonShared = info.shared && pathView.rfind("/dev/zero", 0) == 0;
				info.memfdShared = info.shared && (pathView.rfind("/memfd:", 0) == 0 || pathView.find("/iokitd-") != std::string_view::npos);
				found = true;
				break;
			}
			p = lineEnd < end ? lineEnd + 1 : end;
		}
		if (found || eof) break;
		// keep the partial line
		have = end - p;
		memmove(buf.data(), p, have);
		if (have == buf.size()) buf.resize(buf.size() * 2);
	}
	close(fd);

	if (found) {
		return info;
	}

	processLog.warning() << *this << ": Address 0x" << std::hex << address << " not found in \"/proc/" << std::dec << _pid << "/maps\"" << processLog.endLog;
	throw std::system_error(EFAULT, std::generic_category());
};

#if DSERVER_EXTENDED_DEBUG

void DarlingServer::Process::_registerName(uint32_t name, uintptr_t pointer) {
	std::unique_lock lock(_rwlock);
	_registeredNames[name] = pointer;
};

void DarlingServer::Process::_unregisterName(uint32_t name) {
	std::unique_lock lock(_rwlock);
	_registeredNames.erase(name);
};

void DarlingServer::Process::_addPortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID) {
	std::unique_lock lock(_rwlock);
	auto& members = _portSetMembers[portSetID];
	members.insert(portID);
};

void DarlingServer::Process::_removePortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID) {
	std::unique_lock lock(_rwlock);
	if (_portSetMembers.find(portSetID) != _portSetMembers.end()) {
		auto& members = _portSetMembers[portSetID];
		members.erase(portID);
		if (members.empty()) {
			_portSetMembers.erase(portSetID);
		}
	}
};

void DarlingServer::Process::_clearPortSet(dtape_port_set_id_t portSetID) {
	std::unique_lock lock(_rwlock);
	_portSetMembers.erase(portSetID);
};

#endif

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::tracerProcess() const {
	std::shared_lock lock(_rwlock);
	return _tracerProcess.lock();
};

bool DarlingServer::Process::setTracerProcess(std::shared_ptr<Process> tracerProcess) {
	std::unique_lock lock(_rwlock);
	if (!_tracerProcess.expired()) {
		return false;
	}
	_tracerProcess = tracerProcess;
	return true;
};

bool DarlingServer::Process::clearTracerProcess(std::shared_ptr<Process> tracerProcess) {
	std::unique_lock lock(_rwlock);
	auto current = _tracerProcess.lock();
	if (current && current != tracerProcess) {
		return false;
	}
	_tracerProcess.reset();
	return true;
};

void DarlingServer::Process::_resetCodeSigningState() {
	static std::atomic<uint64_t> nextGeneration{1};
	auto config = SystemConfig::sharedInstance().current();

	memset(&_csState, 0, sizeof(_csState));
	_csState.version = DSERVER_CS_STATE_VERSION;
	_csState.size = sizeof(_csState);
	_csState.status = dserver_cs_status_unregistered;
	_csState.code_signing_policy = config.code_signing_policy;
	_csState.csr_active_config = config.csr_active_config;
	_csState.generation = nextGeneration++;
	_csImage = nullptr;
	_csMayRegister = false;
};

uint32_t DarlingServer::Process::guestUID() const {
	// (also for one that is ending, which has no task any more)
	return static_cast<uint32_t>(owner().uid);
};

std::optional<std::array<uint32_t, 8>> DarlingServer::Process::auditToken() const {
	std::shared_lock lock(_rwlock);
	if (_dead || !_dtapeTask) {
		return std::nullopt;
	}
	std::array<uint32_t, 8> token;
	dtape_task_token(_dtapeTask, token.data());
	return token;
};

DarlingServer::Process::Owner DarlingServer::Process::owner() const {
	std::shared_lock lock(_rwlock);
	if (_dead || !_dtapeTask) {
		// (its task goes at any time now)
		return _lastOwner;
	}
	Owner owner;
	dtape_task_owner(_dtapeTask, &owner.uid, &owner.gid, &owner.realUID, &owner.realGID);
	return owner;
};

namespace {
	// The owners of the processes that ended last. Linux lists a process until its parent has collected it, which is after
	// it has left the registry; without these it would be nobody's. A process number isn't given out again before
	// far more processes than these have started.
	struct EndedOwners {
		static constexpr size_t limit = 16384;
		std::mutex mutex;
		std::unordered_map<DarlingServer::Process::NSID, std::pair<size_t, DarlingServer::Process::Owner>> owners;
		std::vector<DarlingServer::Process::NSID> order;
		size_t next = 0;

		void add(DarlingServer::Process::NSID nsid, DarlingServer::Process::Owner owner) {
			std::lock_guard lock(mutex);
			if (order.size() < limit) {
				order.push_back(nsid);
			} else {
				auto it = owners.find(order[next]);
				if (it != owners.end() && it->second.first == next) {
					owners.erase(it);
				}
				order[next] = nsid;
			}
			owners[nsid] = { next, owner };
			next = (next + 1) % limit;
		};
	} endedOwners;
};

std::optional<DarlingServer::Process::Owner> DarlingServer::Process::endedOwner(NSID nsid) {
	std::lock_guard lock(endedOwners.mutex);
	auto it = endedOwners.owners.find(nsid);
	if (it == endedOwners.owners.end()) {
		return std::nullopt;
	}
	return it->second.second;
};

dserver_cs_state_t DarlingServer::Process::codeSigningState() const {
	std::shared_lock lock(_rwlock);
	return _csState;
};

std::shared_ptr<const DarlingServer::CodeSigning::Image> DarlingServer::Process::codeSigningImage() const {
	std::shared_lock lock(_rwlock);
	return _csImage;
};

bool DarlingServer::Process::registerCodeSigningImage(std::shared_ptr<const CodeSigning::Image> image) {
	std::unique_lock lock(_rwlock);

	// registering once per exec only matters when a code signing policy is in effect
	if (!image || (!_csMayRegister && _csState.code_signing_policy == dserver_code_signing_policy_enforce)) {
		return false;
	}
	_csMayRegister = false;

	auto policy = _csState.code_signing_policy;
	auto csr = _csState.csr_active_config;
	auto generation = _csState.generation;
	auto kept = CodeSigning::darlingFlagsKeptAcrossExec(_csState.darling_flags);

	_csState = image->state;
	_csState.code_signing_policy = policy;
	_csState.csr_active_config = csr;
	_csState.generation = generation;
	_csState.darling_flags = (image->state.darling_flags & DSERVER_CS_TRUST_STORE) | kept;
	_csImage = (image->state.status == dserver_cs_status_valid) ? image : nullptr;

	return true;
};

uint32_t DarlingServer::Process::updateCodeSigningFlags(uint32_t set, uint32_t clear) {
	std::unique_lock lock(_rwlock);

	// only a validly signed process has flags to change; clearing CS_VALID is permanent
	if (_csState.status == dserver_cs_status_valid) {
		_csState.flags = (_csState.flags | set) & ~clear;
	}

	return _csState.flags;
};

void DarlingServer::Process::denyAttach() {
	std::unique_lock lock(_rwlock);
	_csState.darling_flags |= DSERVER_CS_DENY_ATTACH;
};

void DarlingServer::Process::markSandboxed() {
	std::unique_lock lock(_rwlock);
	_csState.darling_flags |= DSERVER_CS_SANDBOXED;
};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Process::_pickS2CThread(void) const {
	if (isDead()) {
		return nullptr;
	}

	// if we're the process for the current thread (i.e. we're the current process), use the current thread, unless
	// it's dying (x86Sim, willi/darlingserver#14)
	if (currentProcess().get() == this) {
		auto current = Thread::currentThread();
		if (current && !current->isDead()) {
			return current;
		}
	}

	// otherwise, pick any thread that isn't dead (a dead one would never take it). x86Sim (willi/darlingserver#14): the
	// weak references are copied under the lock and locked outside it, as notifyDead() does: the last reference to a
	// dying thread may be the one taken here, and ~Thread takes this lock.
	std::vector<std::weak_ptr<Thread>> candidates;
	{
		std::shared_lock lock(_rwlock);
		candidates.reserve(_threads.size());
		for (auto& [id, weakThread]: _threads) {
			candidates.push_back(weakThread);
		}
	}
	for (auto& weakThread: candidates) {
		if (auto thread = weakThread.lock(); thread && !thread->isDead()) {
			return thread;
		}
	}
	return nullptr;
};

std::string DarlingServer::Process::executablePath() const {
	std::shared_lock lock(_rwlock);
	return _executablePath;
};

void DarlingServer::Process::setExecutablePath(std::string path) {
	std::unique_lock lock(_rwlock);
	_executablePath = std::move(path);
};

std::shared_ptr<const DarlingServer::Process::ProgramFile> DarlingServer::Process::executableFile() const {
	std::shared_lock lock(_rwlock);
	return _executableFile;
};

// every ProgramFile there is, by its file (never taken apart: one may still end while the server itself does)
static std::mutex programFilesMutex;
static auto& programFiles = *new std::map<std::pair<dev_t, ino_t>, size_t>();

void DarlingServer::Process::ProgramFile::_count(int by) const {
	std::unique_lock lock(programFilesMutex);
	const auto entry = programFiles.try_emplace({ device, number }, 0).first;
	entry->second += by;
	if (entry->second == 0) {
		programFiles.erase(entry);
	}
};

bool DarlingServer::Process::ProgramFile::isOfAnyProgram(const struct stat& what) {
	std::unique_lock lock(programFilesMutex);
	return programFiles.count({ what.st_dev, what.st_ino }) > 0;
};

void DarlingServer::Process::ProgramFile::keepSignature() const {
	// (the largest one that the loader reads; what a program says of its own file is no reason to hold more)
	constexpr uint64_t most = 0x1100000;
	std::unique_lock lock(_keptMutex);
	if (_kept || signatureLength == 0 || signatureLength > most) {
		return;
	}
	auto copy = std::make_unique<FD>(memfd_create("signature", MFD_CLOEXEC | MFD_ALLOW_SEALING));
	off_t from = signatureOffset;
	uint64_t left = signatureLength;
	while (copy->fd() >= 0 && left > 0) {
		const ssize_t copied = sendfile(copy->fd(), file.fd(), &from, left);
		if (copied < 0 && errno == EINTR) {
			continue;
		}
		if (copied <= 0) {
			break;
		}
		left -= copied;
	}
	if (copy->fd() < 0 || left > 0 || fcntl(copy->fd(), F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) < 0) {
		return; // (then it counts only as long as the file still has it)
	}
	_kept = std::move(copy);
};

int DarlingServer::Process::ProgramFile::keptSignature() const {
	std::unique_lock lock(_keptMutex);
	// (opened anew for each who asks: a duplicate would share its place in the file with all the others)
	return _kept ? open(("/proc/self/fd/" + std::to_string(_kept->fd())).c_str(), O_RDONLY | O_CLOEXEC) : -1;
};

bool DarlingServer::Process::setExecutableFile(std::shared_ptr<const ProgramFile> file) {
	std::unique_lock lock(_rwlock);
	if (_executableFileSaid) {
		return false;
	}
	char path[4096];
	const auto length = readlink(("/proc/self/fd/" + std::to_string(file->file.fd())).c_str(), path, sizeof(path));
	const std::string whole(path, length > 0 ? length : 0);
	_programName = whole.substr(whole.rfind('/') + 1);
	_executableFile = std::move(file);
	_executableFileSaid = true;
	return true;
};

std::string DarlingServer::Process::programName() const {
	std::shared_lock lock(_rwlock);
	return _programName;
};

// As they are in its memory, each with its end. Linux says them (/proc/<pid>/cmdline) only as long as they are in the private
// memory that the exec made, and not once that page is shared with somebody (mach_vm_remap, a memory entry).
std::string DarlingServer::Process::arguments() const {
	const std::string process = "/proc/" + std::to_string(id());
	std::ifstream commandLine(process + "/cmdline", std::ios::binary);
	std::string arguments((std::istreambuf_iterator<char>(commandLine)), std::istreambuf_iterator<char>());
	std::string line;
	std::getline(std::ifstream(process + "/stat") >> std::ws, line);
	std::istringstream fields(line.substr(std::min(line.rfind(')'), line.size() - 1) + 1)); // (from the third one on)
	std::string field;
	uint64_t start = 0, end = 0;
	for (int number = 3; number <= 49 && fields >> field; ++number) {
		if (number == 48) {
			start = strtoull(field.c_str(), nullptr, 10);
		} else if (number == 49) {
			end = strtoull(field.c_str(), nullptr, 10);
		}
	}
	if (start != 0 && end > start && end - start <= 1 << 20 && arguments.size() < end - start) {
		std::string memory(end - start, '\0');
		if (readMemory(start, memory.data(), memory.size())) {
			return memory;
		}
	}
	return arguments;
};

std::string DarlingServer::Process::startedBy() const {
	std::shared_lock lock(_rwlock);
	return _startedBy;
};

void DarlingServer::Process::setStartedByNext(std::string path) {
	std::unique_lock lock(_rwlock);
	_startedByNext = std::move(path);
};

std::array<uint8_t, 16> DarlingServer::Process::executableUuid() const {
	std::shared_lock lock(_rwlock);
	return _executableUuid;
};

void DarlingServer::Process::setExecutableUuid(const std::array<uint8_t, 16>& uuid) {
	std::unique_lock lock(_rwlock);
	_executableUuid = uuid;
};

// x86Sim (willi/darlingserver#14): runs `function` with a thread of ours to perform the S2C call. One that dies before
// it takes the call fails it with ESRCH, unsent, and another thread is picked (_pickS2CThread() skips the dead), 16
// tries at most. As XNU's vm_map_enter() into another task doesn't depend on which of its threads runs.
template<typename Function>
auto DarlingServer::Process::_performS2C(Function&& function) {
	for (int attempt = 1; ; attempt++) {
		auto thread = _pickS2CThread();
		if (!thread) {
			throw std::system_error(ESRCH, std::generic_category());
		}
		try {
			return function(thread);
		} catch (const std::system_error& e) {
			if (e.code().value() != ESRCH || !thread->isDead() || attempt >= 16) {
				throw;
			}
		}
	}
};

uintptr_t DarlingServer::Process::allocatePages(size_t pageCount, int protection, uintptr_t addressHint, bool fixed, bool overwrite) {
	return _performS2C([&](const std::shared_ptr<Thread>& thread) {
		return thread->allocatePages(pageCount, protection, addressHint, fixed, overwrite);
	});
};

void DarlingServer::Process::freePages(uintptr_t address, size_t pageCount) {
	return _performS2C([&](const std::shared_ptr<Thread>& thread) {
		return thread->freePages(address, pageCount);
	});
};

uintptr_t DarlingServer::Process::mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite, bool priv, bool ownCopy) {
	return _performS2C([&](const std::shared_ptr<Thread>& thread) {
		return thread->mapFile(fd, pageCount, protection, addressHint, pageOffset, fixed, overwrite, priv, ownCopy);
	});
};

void DarlingServer::Process::changeProtection(uintptr_t address, size_t pageCount, int protection) {
	return _performS2C([&](const std::shared_ptr<Thread>& thread) {
		return thread->changeProtection(address, pageCount, protection);
	});
};

void DarlingServer::Process::syncMemory(uintptr_t address, size_t size, int sync_flags) {
	return _performS2C([&](const std::shared_ptr<Thread>& thread) {
		return thread->syncMemory(address, size, sync_flags);
	});
};

uintptr_t DarlingServer::Process::getNextRegion(uintptr_t address) const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call getNextRegion");
	}

	if (address != UINTPTR_MAX) {
		uintptr_t start;
		uintptr_t end;
		int protection;
		bool shared;
		uint64_t offset;

		// the VMA covering or following `address + 1`; if that one starts at or below `address`, the next region follows it
		bool found = _queryRegion(address + 1, true, start, end, protection, shared, offset);
		if (found && start <= address) {
			found = _queryRegion(end, true, start, end, protection, shared, offset);
		}
		if (found) {
			return start;
		}
	}

	std::ifstream file("/proc/" + std::to_string(_pid) + "/maps");
	std::string line;

	while (std::getline(file, line)) {
		uintptr_t startAddress;
		uintptr_t endAddress;
		uintptr_t mapOffset;
		char perms[8];

		if (!parseMapsLine(line, startAddress, endAddress, perms, mapOffset)) {
			processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
			continue;
		}

		if (startAddress <= address) {
			continue;
		}

		// /proc/<pid>/maps is sorted in ascending order, so as soon as we find a line with a starting address greater than `address`, that's the next region

		return startAddress;
	}

	return 0;
};

// The wait status of a process that has ended and has not been collected yet, as Darwin numbers signals; 0 when it
// cannot be read (collected already).
static int linuxExitStatus(pid_t pid) {
	char path[64];
	char line[1024];
	snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return 0;
	}
	ssize_t length = read(fd, line, sizeof(line) - 1);
	close(fd);
	if (length <= 0) {
		return 0;
	}
	line[length] = 0;
	// (the last field, exit_code: the fields before it follow the name in parentheses, which may hold anything)
	const char* last = strrchr(line, ' ');
	if (!last || !strrchr(line, ')') || last < strrchr(line, ')')) {
		return 0;
	}
	int status = atoi(last + 1);
	int signal = status & 0x7f;
	if (signal != 0 && signal != 0x7f) {
		// Linux's numbers to Darwin's, where they differ
		static const struct { int linux_number, darwin; } differ[] = { { 7, 10 }, { 10, 30 }, { 12, 31 }, { 16, 0 }, { 17, 20 }, { 18, 19 },
			{ 19, 17 }, { 20, 18 }, { 23, 16 }, { 29, 23 }, { 30, 0 }, { 31, 12 } };
		for (const auto& d: differ) {
			if (d.linux_number == signal) {
				status = (status & ~0x7f) | d.darwin;
				break;
			}
		}
	}
	return status;
}

void DarlingServer::Process::notifyDead() {
	decltype(_threads) threads;
	{
		std::unique_lock lock(_rwlock);
		if (_dead) {
			return;
		}

		processLog.info() << *this << ": process dying" << processLog.endLog;
		if (_dtapeTask) {
			dtape_task_owner(_dtapeTask, &_lastOwner.uid, &_lastOwner.gid, &_lastOwner.realUID, &_lastOwner.realGID);
			std::array<uint32_t, 8> token;
			dtape_task_token(_dtapeTask, token.data());
			std::lock_guard answerLock(_ownAnswer->mutex);
			_ownAnswer->version = token[7];
			_ownAnswer->file = _executableFile;
			_ownAnswer->ended = true;
		}
		_dead = true;
		threads = _threads;

		// clear out all kqchannels we own
		_kqchannels.clear();
	}

	// keep ourselves alive until the duct-taped context is done
	_selfReference = shared_from_this();

	// a dead process holds no IOSurfaces
	IOSurfaceRegistry::sharedInstance().forgetProcess(id());

	// (with its status, for the listeners that asked for one: Kqchan::Process leaves it out for the others)
	_notifyListeningKqchannels(NOTE_EXIT | NOTE_EXITSTATUS, linuxExitStatus(_pid));

	// notify all our threads that we're dead
	for (auto [id, maybeThread]: threads) {
		auto thread = maybeThread.lock();
		if (!thread) {
			continue;
		}
		thread->notifyProcessDead(); // x86Sim (willi/darlingserver#10)
	}

	// schedule the duct-taped task to be released
	// dtape_thread_release needs a microthread context, so we call it within a kernel microthread
	// also destroy the fork-wait semaphore here
	Thread::kernelAsync([self = shared_from_this()]() {
		// x86Sim: (willi/darlingserver#3) its threads are dead: terminate the task's IPC now, as XNU does
		// (ipc_space_terminate can block, so this needs the microthread context)
		dtape_task_dying(self->_dtapeTask);

		dtape_semaphore_t* forkWaitSemaphore = nullptr;
		{
			std::unique_lock lock(self->_rwlock);
			forkWaitSemaphore = self->_dtapeForkWaitSemaphore;
			self->_dtapeForkWaitSemaphore = nullptr;
		}
		if (forkWaitSemaphore) {
			dtape_semaphore_destroy(forkWaitSemaphore);
		}
		dtape_task_release(self->_dtapeTask);
		self->_dtapeTask = nullptr;
	});

	// (before it leaves the registry: whoever looks finds it in one or the other)
	endedOwners.add(nsid(), _lastOwner);
	processRegistry().unregisterEntry(shared_from_this());
};

void DarlingServer::Process::_dispose() {
	_selfReference = nullptr;
};

bool DarlingServer::Process::isDead() const {
	std::shared_lock lock(_rwlock);
	return _dead;
};

std::vector<uint32_t> DarlingServer::Process::groups() const {
	std::shared_lock lock(_rwlock);
	return _groups;
};

void DarlingServer::Process::setGroups(const std::vector<uint32_t>& groups) {
	std::unique_lock lock(_rwlock);
	_groups = groups;
};
