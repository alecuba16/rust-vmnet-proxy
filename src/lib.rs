pub mod cmds;
pub mod config;
pub mod legchain;
pub mod logging;
pub mod netloop;
pub mod pipe;
pub mod service;
pub mod setup_vmnet;
pub mod socks5;
pub mod sshlegs;
pub mod vmnet_dev;

use std::sync::atomic::{AtomicBool, Ordering};

pub static RUNNING: AtomicBool = AtomicBool::new(true);

/// Raise the process fd soft limit toward its hard ceiling. launchd starts
/// LaunchAgents at kern.maxfilesperproc soft (256), which a burst of SOCKS
/// clients exhausts: each connection holds a client socket plus pipes to
/// the netloop. The observed result was accept() failing with EMFILE and
/// the listener thread giving up. Returns the soft limit left in effect,
/// for logging.
pub fn raise_fd_limit() -> u64 {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) } != 0 {
        return cur.rlim_cur;
    }
    if cur.rlim_cur >= cur.rlim_max {
        return cur.rlim_cur;
    }
    let want = libc::rlimit {
        rlim_cur: cur.rlim_max,
        rlim_max: cur.rlim_max,
    };
    // macOS clamps unknown/no-permission requests to OPEN_MAX instead of
    // failing, so the final getrlimit below reports what was actually kept.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &want) } != 0 {
        return cur.rlim_cur;
    }
    let mut got = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut got) } != 0 {
        return cur.rlim_cur;
    }
    got.rlim_cur
}

extern "C" fn on_signal(_sig: libc::c_int) {
    RUNNING.store(false, Ordering::SeqCst);
}

pub fn install_signal_handlers() {
    let handler = on_signal as *const ();
    unsafe {
        libc::signal(libc::SIGINT, handler as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handler as libc::sighandler_t);
        // splice take_blocking and netloop poll timeouts come from
        // power_mode; battery floors shutdown notice at the main loop's
        // 200ms sleep + splice timeout, performance is snappier.
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn raise_fd_limit_reports_current_soft() {
        // Idempotent and never below the starting soft limit; the exact
        // ceiling depends on the launching context (launchd vs shell), so
        // assert monotonicity, not a specific number.
        let before = {
            let mut cur = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) }, 0);
            cur.rlim_cur
        };
        let after = super::raise_fd_limit();
        assert!(after >= before);
    }
}
