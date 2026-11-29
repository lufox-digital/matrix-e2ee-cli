//! Test helper: a forked child holding a copy of one descriptor of the test
//! process, as a child spawned by another test thread does between its fork
//! and its exec.

use std::os::fd::RawFd;
use std::sync::Mutex;

/// Held while a child is forked and closes its copies, so that a test can
/// keep the other helpers' children from copying its descriptors meanwhile.
static FORKING: Mutex<()> = Mutex::new(());

/// A child process forked from the test process that only waits to be killed.
/// Until it is dropped, it holds a copy of `keep` (`O_CLOEXEC` or not: such a
/// descriptor is closed at exec, and this child never execs). Before `fork`
/// returns, the child has closed every other descriptor above 2, so that a
/// socket or lock that another test closes meanwhile is really gone. The child
/// ends itself after 60 s should the test process die without killing it.
pub struct ForkedChild {
    pid: libc::pid_t,
}

impl ForkedChild {
    pub fn fork(keep: RawFd) -> Self {
        let _forking = FORKING.lock().unwrap_or_else(|e| e.into_inner());
        Self::fork_holding(keep)
    }

    /// `fork` for a caller that holds `FORKING`.
    fn fork_holding(keep: RawFd) -> Self {
        assert!(keep > 2, "keep must not be a standard descriptor");
        // Read before the fork: the child calls only async-signal-safe
        // functions and allocates nothing.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes into the struct passed.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        // No descriptor is at or above the soft limit; an unlimited one is
        // capped.
        let end = limit.rlim_cur.min(1 << 20) as RawFd;
        // The child closes its copy of the write end with all the others; the
        // end of file on the read end tells that the child is done closing.
        let mut done = [0; 2];
        // Close-on-exec keeps processes that other tests spawn from holding
        // the write end, which would keep the read below from ending. pipe2
        // sets it atomically; elsewhere it is set right after the pipe.
        #[cfg(target_os = "linux")]
        // SAFETY: pipe2 writes two descriptors into the array.
        assert_eq!(
            unsafe { libc::pipe2(done.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        #[cfg(not(target_os = "linux"))]
        {
            // SAFETY: pipe writes two descriptors into the array.
            assert_eq!(unsafe { libc::pipe(done.as_mut_ptr()) }, 0);
            for fd in done {
                // SAFETY: fcntl on a descriptor just created.
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            }
        }
        // SAFETY: the child calls only alarm, close, syscall(close_range) and
        // pause, which are async-signal-safe, so forking a multi-threaded
        // process is sound.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            // SAFETY: see above; the descriptors closed are the child's copies.
            unsafe {
                libc::alarm(60);
                close_all_but(keep, done[1], end);
                loop {
                    libc::pause();
                }
            }
        }
        // SAFETY: closing and reading descriptors this function created.
        unsafe {
            libc::close(done[1]);
            let mut byte = 0u8;
            while libc::read(done[0], (&raw mut byte).cast(), 1) < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
            }
            libc::close(done[0]);
        }
        Self { pid }
    }
}

/// Closes every descriptor above 2 except `keep` and `last`, then `last`.
/// Async-signal-safe.
///
/// `last` is the write end of the pipe whose end of file tells the parent
/// that the sweep is done, so it is closed only after all the others.
///
/// # Safety
///
/// Only for the child right after the fork: it closes descriptors that other
/// code may still use.
unsafe fn close_all_but(keep: RawFd, last: RawFd, end: RawFd) {
    let (low, high) = if keep < last {
        (keep, last)
    } else {
        (last, keep)
    };
    // SAFETY: see the function's contract.
    unsafe {
        #[cfg(target_os = "linux")]
        {
            // close_range takes plain integers; failure (an old kernel) falls
            // through to the loop, which closes what is left.
            let range = |first: RawFd, last: libc::c_uint| {
                first as libc::c_uint > last
                    || libc::syscall(libc::SYS_close_range, first as libc::c_uint, last, 0) == 0
            };
            let swept = range(3, (low - 1) as libc::c_uint)
                && range(low + 1, (high - 1) as libc::c_uint)
                && range(high + 1, libc::c_uint::MAX);
            if swept {
                libc::close(last);
                return;
            }
        }
        for fd in 3..end {
            if fd != keep && fd != last {
                // close on any integer only fails with EBADF.
                libc::close(fd);
            }
        }
        libc::close(last);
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

#[cfg(test)]
mod tests {
    use super::{FORKING, ForkedChild};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn the_child_holds_no_other_descriptor() {
        // A socket that a test running at the same time closes must be gone:
        // a child holding a copy of it would still accept the connection.
        // FORKING keeps the other tests' helper children from holding a copy
        // of the listener while this runs.
        let dir = crate::daemon_test_support::short_tempdir();
        let path = dir.path().join("d.sock");
        let unrelated = tempfile::tempfile().unwrap();
        let forking = FORKING.lock().unwrap_or_else(|e| e.into_inner());
        let listener = UnixListener::bind(&path).unwrap();
        let child = ForkedChild::fork_holding(unrelated.as_raw_fd());
        drop(listener);
        let connected = UnixStream::connect(&path);
        drop(forking);
        drop(child);
        assert!(
            connected.is_err(),
            "the forked child kept the closed listening socket open"
        );
    }
}
