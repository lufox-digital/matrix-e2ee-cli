//! Test helper: a forked child holding copies of the test process's
//! descriptors, as a child spawned by another test thread does between its
//! fork and its exec.

/// A child process forked from the test process that only waits to be killed.
/// Until it is dropped, it holds a copy of every descriptor the test process
/// had open at the fork, `O_CLOEXEC` ones included: those are closed at exec,
/// and this child never execs.
pub struct ForkedChild {
    pid: libc::pid_t,
}

impl ForkedChild {
    pub fn fork() -> Self {
        // SAFETY: the child calls only pause, which is async-signal-safe, so
        // forking a multi-threaded process is sound.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            loop {
                // SAFETY: pause takes no arguments.
                unsafe { libc::pause() };
            }
        }
        Self { pid }
    }
}

impl Drop for ForkedChild {
    fn drop(&mut self) {
        let mut status = 0;
        // SAFETY: pid is this process's own unreaped child.
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            libc::waitpid(self.pid, &mut status, 0);
        }
    }
}
