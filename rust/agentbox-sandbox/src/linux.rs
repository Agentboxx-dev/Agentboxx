//! Single-threaded supervisor. Only the new PID namespace's init executes the payload.
use libc as c;
use serde_json::json;
use std::{
    env,
    ffi::CString,
    fs::{self, File},
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    path::Path,
    time::{Duration, Instant},
};

fn check(n: i64) -> io::Result<()> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn mount(source: &str, dest: &str, flags: c::c_ulong) -> io::Result<()> {
    let src = CString::new(source)?;
    let dst = CString::new(dest)?;
    unsafe {
        check(c::mount(
            src.as_ptr(),
            dst.as_ptr(),
            c"tmpfs".as_ptr(),
            flags,
            std::ptr::null(),
        ) as i64)
    }
}
fn namespaces(work: &str, root: &str) -> io::Result<()> {
    let (uid, gid) = unsafe { (c::getuid(), c::getgid()) };
    unsafe {
        check(c::unshare(c::CLONE_NEWUSER) as i64)?;
    }
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"))?;
    fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"))?;
    unsafe {
        check(c::unshare(
            c::CLONE_NEWNS | c::CLONE_NEWPID | c::CLONE_NEWNET | c::CLONE_NEWIPC | c::CLONE_NEWUTS,
        ) as i64)?;
    }
    mount("", "/", c::MS_REC | c::MS_PRIVATE)?;
    let safe = c::MS_NOSUID | c::MS_NODEV;
    mount("tmpfs", root, safe)?;
    env::set_current_dir(root)?;
    // Nonrecursive binds exclude nested mounts. No host home, proc, sys, dev or etc.
    for src in [
        "/bin",
        "/usr/bin",
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
    ] {
        if Path::new(src).is_dir() {
            let dst = &src[1..];
            fs::create_dir_all(dst)?;
            mount(src, dst, c::MS_BIND)?;
            mount("", dst, c::MS_REMOUNT | c::MS_BIND | safe | c::MS_RDONLY)?;
        }
    }
    // POSIX shells require /dev/null for background commands.
    // Expose only this device without mounting the host /dev tree.
    fs::create_dir("dev")?;
    File::create_new("dev/null")?;
    mount("/dev/null", "dev/null", c::MS_BIND)?;
    mount(
        "",
        "dev/null",
        c::MS_REMOUNT | c::MS_BIND | c::MS_RDONLY | c::MS_NOSUID | c::MS_NOEXEC,
    )?;

    fs::create_dir("workspace")?;
    mount(work, "workspace", c::MS_BIND)?;
    mount(
        "",
        "workspace",
        c::MS_REMOUNT | c::MS_BIND | safe | c::MS_NOEXEC,
    )?;
    // Stack old root over new root and immediately detach it.
    unsafe {
        check(c::syscall(c::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()))?;
        check(c::umount2(c".".as_ptr(), c::MNT_DETACH) as i64)?;
    }
    env::set_current_dir("/workspace")
}

fn abi() -> i64 {
    unsafe { c::syscall(c::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) }
}
fn landlock() -> io::Result<()> {
    // Require ABI 3 for REFER and TRUNCATE. Deny all filesystem mutations by default.
    let rights = (1u64 << 15) - 1;
    #[repr(C, packed)]
    struct Rule {
        access: u64,
        parent: i32,
    }
    unsafe {
        let fd = c::syscall(c::SYS_landlock_create_ruleset, &rights, 8usize, 0);
        check(fd)?;
        let rules = File::from_raw_fd(fd as i32);
        for (path, access) in [
            ("/", 1 | 4 | 8),
            ("/workspace", rights & !(1 | 64 | 2048 | 512)),
        ] {
            let dir = File::open(path)?;
            let rule = Rule {
                access,
                parent: dir.as_raw_fd(),
            };
            check(c::syscall(
                c::SYS_landlock_add_rule,
                rules.as_raw_fd(),
                1,
                &rule,
                0,
            ))?;
        }
        check(c::syscall(
            c::SYS_landlock_restrict_self,
            rules.as_raw_fd(),
            0,
        ))
    }
}

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000003e;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc00000b7;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const ARCH: u32 = 0;

fn seccomp() -> io::Result<()> {
    let ins = |code, jt, jf, k| c::sock_filter { code, jt, jf, k };
    let deny = ins(6, 0, 0, c::SECCOMP_RET_ERRNO | c::EPERM as u32);
    let mut code = vec![
        ins(32, 0, 0, 4),
        ins(21, 1, 0, ARCH),
        ins(6, 0, 0, c::SECCOMP_RET_KILL_PROCESS),
        ins(32, 0, 0, 0),
        ins(53, 0, 1, 0x40000000),
        deny,
        // Ask libc to use clone instead of opaque clone3.
        ins(21, 0, 1, c::SYS_clone3 as u32),
        ins(6, 0, 0, c::SECCOMP_RET_ERRNO | c::ENOSYS as u32),
        ins(21, 0, 3, c::SYS_clone as u32),
        ins(32, 0, 0, 16),
        ins(
            69,
            0,
            1,
            (c::CLONE_NEWUSER
                | c::CLONE_NEWNS
                | c::CLONE_NEWNET
                | c::CLONE_NEWPID
                | c::CLONE_NEWIPC
                | c::CLONE_NEWUTS
                | c::CLONE_NEWCGROUP) as u32,
        ),
        deny,
        ins(32, 0, 0, 0),
    ];
    for nr in [
        c::SYS_socket,
        c::SYS_socketpair,
        c::SYS_connect,
        c::SYS_mount,
        c::SYS_umount2,
        c::SYS_pivot_root,
        c::SYS_chroot,
        c::SYS_unshare,
        c::SYS_setns,
        c::SYS_ptrace,
        c::SYS_bpf,
        c::SYS_perf_event_open,
        c::SYS_keyctl,
        c::SYS_add_key,
        c::SYS_request_key,
        c::SYS_open_by_handle_at,
        c::SYS_userfaultfd,
        c::SYS_io_uring_setup,
        c::SYS_process_vm_writev,
        c::SYS_process_vm_readv,
        c::SYS_fsopen,
        c::SYS_open_tree,
        c::SYS_move_mount,
        c::SYS_mount_setattr,
        c::SYS_memfd_create,
    ] {
        code.push(ins(21, 0, 1, nr as u32));
        code.push(deny);
    }
    code.push(ins(6, 0, 0, c::SECCOMP_RET_ALLOW));
    let filter = c::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    unsafe { check(c::syscall(c::SYS_seccomp, 1, 0, &filter)) }
}

fn restrict() -> io::Result<()> {
    unsafe {
        check(c::prctl(c::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as i64)?;
        // Disable root's special exec-time capability handling and clear all three sets.
        check(c::prctl(c::PR_SET_SECUREBITS, 3, 0, 0, 0) as i64)?;
        let header = [0x20080522u32, 0];
        let data = [0u32; 6];
        check(c::syscall(c::SYS_capset, &header, &data))?;
        for (resource, limit) in [
            (c::RLIMIT_CPU, 10),
            (c::RLIMIT_AS, 512 << 20),
            (c::RLIMIT_NOFILE, 128),
            (c::RLIMIT_NPROC, 64),
            (c::RLIMIT_CORE, 0),
        ] {
            let mut lim = c::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            check(c::getrlimit(resource, &mut lim) as i64)?;
            lim.rlim_max = lim.rlim_max.min(limit);
            lim.rlim_cur = lim.rlim_max;
            check(c::setrlimit(resource, &lim) as i64)?;
        }
    }
    landlock()?;
    seccomp()
}

fn execute(command: &str, ms: u64) -> io::Result<(&'static str, i32, i32)> {
    let cmd = CString::new(command)?;
    let mut fds = [0; 2];
    unsafe {
        check(c::pipe2(fds.as_mut_ptr(), c::O_CLOEXEC) as i64)?;
        let mut read = File::from_raw_fd(fds[0]);
        let mut write = File::from_raw_fd(fds[1]);
        let pid = c::fork();
        check(pid as i64)?;
        if pid == 0 {
            drop(read);
            if c::prctl(c::PR_SET_PDEATHSIG, c::SIGKILL, 0, 0, 0) == 0 && restrict().is_ok() {
                let argv = [
                    c"sh".as_ptr(),
                    c"-c".as_ptr(),
                    cmd.as_ptr(),
                    std::ptr::null(),
                ];
                let envp = [
                    c"PATH=/bin:/usr/bin".as_ptr(),
                    c"HOME=/workspace".as_ptr(),
                    std::ptr::null(),
                ];
                c::execve(c"/bin/sh".as_ptr(), argv.as_ptr(), envp.as_ptr());
            }
            let _ = write.write_all(&[1]);
            c::_exit(125);
        }
        drop(write);
        let start = Instant::now();
        let mut status = 0;
        loop {
            let waited = c::waitpid(pid, &mut status, c::WNOHANG);
            if waited == pid {
                break;
            }
            if waited < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(io::Error::last_os_error());
            }
            if start.elapsed() >= Duration::from_millis(ms) {
                // Reaping namespace init tears down even descendants in a new process group.
                c::kill(pid, c::SIGKILL);
                check(c::waitpid(pid, &mut status, 0) as i64)?;
                return Ok(("timeout", 124, 9));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if read.read(&mut [0])? > 0 {
            return Ok(("restriction_or_exec_error", 125, 0));
        }
        if c::WIFSIGNALED(status) {
            let sig = c::WTERMSIG(status);
            return Ok(("signal", 128 + sig, sig));
        }
        let code = c::WEXITSTATUS(status);
        Ok((
            if code == 0 {
                "completed"
            } else {
                "nonzero_exit"
            },
            code,
            0,
        ))
    }
}
pub fn run() -> io::Result<()> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 6 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut report = File::create_new(&args[3])?;
    // The Python launcher closes inherited descriptors. Also enforce that property
    // for direct invocations before any untrusted code can run.
    unsafe {
        check(c::syscall(c::SYS_close_range, 3u32, u32::MAX, 4u32))?;
    }
    let ms = args[4].parse().unwrap_or(0);
    let version = abi();
    let (reason, code, signal) = if version < 3 {
        ("landlock_unavailable", 125, 0)
    } else if ARCH == 0 || ms == 0 {
        ("unsupported_configuration", 125, 0)
    } else if namespaces(&args[1], &args[2]).is_err() {
        ("namespace_or_mount_error", 125, 0)
    } else {
        execute(&args[5], ms).unwrap_or(("supervisor_error", 125, 0))
    };
    writeln!(
        report,
        "{}",
        json!({"reason":reason,"exit_code":code,"signal":signal,"landlock_abi":version.max(0)})
    )?;
    Ok(())
}
#[cfg(test)]
mod tests {
    #[test]
    fn filter_blocks_socket_creation() {
        use libc as c;
        // Install on this thread only and discard the thread immediately.
        std::thread::spawn(|| unsafe {
            assert_eq!(c::prctl(c::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            super::seccomp().unwrap();
            assert_eq!(c::socket(c::AF_INET, c::SOCK_STREAM, 0), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(c::EPERM)
            );
        })
        .join()
        .unwrap();
    }
    #[test]
    fn abi_probe_is_safe() {
        assert!(super::abi() >= -1);
    }
}
