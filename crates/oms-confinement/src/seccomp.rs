//! Linux seccomp-BPF filter assembly, probing, and async-signal-safe `pre_exec` installation.

#![expect(unsafe_code, reason = "wraps the raw seccomp(2) syscall")]

use std::io;

use crate::error::ConfinementError;

// seccomp(2) operations
const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;

// seccomp BPF return actions
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const RET_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0xffff);
const RET_ENOSYS: u32 = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & 0xffff);

// Classic BPF opcodes (<linux/bpf_common.h>)
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JA: u16 = 0x05;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

const BPF_MAXINSNS: usize = 4096;

// Offsets into `struct seccomp_data` (little-endian x86_64 / aarch64)
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0_LO: u32 = 16;
const OFFSET_ARG0_HI: u32 = 20;

// clone(2) flags (<linux/sched.h>)
const CLONE_NEWTIME: u32 = 0x0000_0080;
const CLONE_THREAD: u32 = 0x0001_0000;
const CLONE_NEWNS: u32 = 0x0002_0000;
const CLONE_NEWCGROUP: u32 = 0x0200_0000;
const CLONE_NEWUTS: u32 = 0x0400_0000;
const CLONE_NEWIPC: u32 = 0x0800_0000;
const CLONE_NEWUSER: u32 = 0x1000_0000;
const CLONE_NEWPID: u32 = 0x2000_0000;
const CLONE_NEWNET: u32 = 0x4000_0000;

const CLONE_NAMESPACE_MASK: u32 = CLONE_NEWTIME
    | CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

// prctl(2) operations blocked inside confined children (<linux/prctl.h>)
const PR_SET_PDEATHSIG: u32 = 1;
const PR_SET_DUMPABLE: u32 = 4;
const PR_SET_PTRACER: u32 = 0x5961_6d61;

const AF_UNIX_U32: u32 = libc::AF_UNIX as u32;

// Syscall numbers not always present in older libc bindings:
#[cfg(target_arch = "x86_64")]
mod arch {
    pub(super) const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    pub(super) const X32_SYSCALL_BIT: Option<u32> = Some(0x4000_0000);

    pub(super) const SYS_CLONE: u32 = 56;
    pub(super) const SYS_CLONE3: u32 = 435;
    pub(super) const SYS_SOCKETPAIR: u32 = 53;
    pub(super) const SYS_PRCTL: u32 = 157;
    pub(super) const SYS_PRLIMIT64: u32 = 302;

    pub(super) const ALWAYS_DENIED: &[u32] = &[
        101, // ptrace
        103, // syslog
        109, // setpgid
        112, // setsid
        134, // uselib
        135, // personality
        154, // modify_ldt
        155, // pivot_root
        161, // chroot
        163, // acct
        165, // mount
        166, // umount2
        167, // swapon
        168, // swapoff
        169, // reboot
        170, // sethostname
        171, // setdomainname
        175, // init_module
        176, // delete_module
        179, // quotactl
        180, // nfsservctl
        212, // lookup_dcookie
        246, // kexec_load
        248, // add_key
        249, // request_key
        250, // keyctl
        272, // unshare
        298, // perf_event_open
        303, // name_to_handle_at
        304, // open_by_handle_at
        308, // setns
        310, // process_vm_readv
        311, // process_vm_writev
        312, // kcmp
        313, // finit_module
        320, // kexec_file_load
        321, // bpf
        323, // userfaultfd
        424, // pidfd_send_signal
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
        428, // open_tree
        429, // move_mount
        430, // fsopen
        431, // fsconfig
        432, // fsmount
        433, // fspick
        434, // pidfd_open
        438, // pidfd_getfd
        440, // process_madvise
        442, // mount_setattr
        448, // process_mrelease
    ];

    pub(super) const SUBPROCESS_DENIED: &[u32] = &[
        57,  // fork
        58,  // vfork
        322, // execveat
    ];

    pub(super) const NETWORK_DENIED: &[u32] = &[
        41,  // socket
        42,  // connect
        43,  // accept
        44,  // sendto
        45,  // recvfrom
        46,  // sendmsg
        47,  // recvmsg
        49,  // bind
        50,  // listen
        288, // accept4
        299, // recvmmsg
        307, // sendmmsg
    ];
}

#[cfg(target_arch = "aarch64")]
mod arch {
    pub(super) const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
    pub(super) const X32_SYSCALL_BIT: Option<u32> = None;

    pub(super) const SYS_CLONE: u32 = 220;
    pub(super) const SYS_CLONE3: u32 = 435;
    pub(super) const SYS_SOCKETPAIR: u32 = 199;
    pub(super) const SYS_PRCTL: u32 = 167;
    pub(super) const SYS_PRLIMIT64: u32 = 261;

    pub(super) const ALWAYS_DENIED: &[u32] = &[
        117, // ptrace
        116, // syslog
        154, // setpgid
        157, // setsid
        92,  // personality
        41,  // pivot_root
        51,  // chroot
        89,  // acct
        40,  // mount
        39,  // umount2
        224, // swapon
        225, // swapoff
        142, // reboot
        161, // sethostname
        162, // setdomainname
        105, // init_module
        106, // delete_module
        60,  // quotactl
        18,  // lookup_dcookie
        104, // kexec_load
        217, // add_key
        218, // request_key
        219, // keyctl
        97,  // unshare
        241, // perf_event_open
        264, // name_to_handle_at
        265, // open_by_handle_at
        268, // setns
        270, // process_vm_readv
        271, // process_vm_writev
        272, // kcmp
        273, // finit_module
        294, // kexec_file_load
        280, // bpf
        282, // userfaultfd
        424, // pidfd_send_signal
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
        428, // open_tree
        429, // move_mount
        430, // fsopen
        431, // fsconfig
        432, // fsmount
        433, // fspick
        434, // pidfd_open
        438, // pidfd_getfd
        440, // process_madvise
        442, // mount_setattr
        448, // process_mrelease
    ];

    pub(super) const SUBPROCESS_DENIED: &[u32] = &[
        281, // execveat
    ];

    pub(super) const NETWORK_DENIED: &[u32] = &[
        198, // socket
        203, // connect
        202, // accept
        206, // sendto
        207, // recvfrom
        211, // sendmsg
        212, // recvmsg
        200, // bind
        201, // listen
        242, // accept4
        243, // recvmmsg
        269, // sendmmsg
    ];
}

/// Binary representation of Linux `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub operand: u32,
}

/// Binary representation of Linux `struct sock_fprog`.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Label {
    SkipClone,
    SkipSocketpair,
    SkipPrctl,
    SkipPrlimit,
    Allow,
    Eperm,
    Enosys,
    Kill,
}

#[derive(Debug, Clone, Copy)]
enum PendingInsn {
    Raw(SockFilter),
    JumpCond {
        code: u16,
        operand: u32,
        jt: JumpTarget,
        jf: JumpTarget,
    },
    JumpAlways(Label),
}

#[derive(Debug, Clone, Copy)]
enum JumpTarget {
    Next,
    Label(Label),
}

struct BpfBuilder {
    insns: Vec<PendingInsn>,
    labels: [Option<usize>; 8],
}

impl BpfBuilder {
    fn new() -> Self {
        Self {
            insns: Vec::with_capacity(128),
            labels: [None; 8],
        }
    }

    fn label_idx(label: Label) -> usize {
        match label {
            Label::SkipClone => 0,
            Label::SkipSocketpair => 1,
            Label::SkipPrctl => 2,
            Label::SkipPrlimit => 3,
            Label::Allow => 4,
            Label::Eperm => 5,
            Label::Enosys => 6,
            Label::Kill => 7,
        }
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "label_idx returns 0 to 7 and labels has 8 entries"
    )]
    fn bind(&mut self, label: Label) {
        self.labels[Self::label_idx(label)] = Some(self.insns.len());
    }

    fn ld_abs(&mut self, offset: u32) {
        self.insns.push(PendingInsn::Raw(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            operand: offset,
        }));
    }

    fn ret(&mut self, val: u32) {
        self.insns.push(PendingInsn::Raw(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            operand: val,
        }));
    }

    fn jeq(&mut self, operand: u32, jt: JumpTarget, jf: JumpTarget) {
        self.insns.push(PendingInsn::JumpCond {
            code: BPF_JMP_JEQ_K,
            operand,
            jt,
            jf,
        });
    }

    fn jge(&mut self, operand: u32, jt: JumpTarget, jf: JumpTarget) {
        self.insns.push(PendingInsn::JumpCond {
            code: BPF_JMP_JGE_K,
            operand,
            jt,
            jf,
        });
    }

    fn jset(&mut self, operand: u32, jt: JumpTarget, jf: JumpTarget) {
        self.insns.push(PendingInsn::JumpCond {
            code: BPF_JMP_JSET_K,
            operand,
            jt,
            jf,
        });
    }

    fn ja(&mut self, target: Label) {
        self.insns.push(PendingInsn::JumpAlways(target));
    }

    fn label_position(&self, label: Label) -> Result<usize, ConfinementError> {
        self.labels
            .get(Self::label_idx(label))
            .copied()
            .flatten()
            .ok_or_else(|| ConfinementError::SeccompProgramError {
                reason: format!("unbound BPF label {label:?}"),
            })
    }

    fn resolve_rel(&self, from_pc: usize, target: JumpTarget) -> Result<u8, ConfinementError> {
        match target {
            JumpTarget::Next => Ok(0),
            JumpTarget::Label(lbl) => {
                let dst = self.label_position(lbl)?;
                if dst <= from_pc {
                    return Err(ConfinementError::SeccompProgramError {
                        reason: format!("non-forward BPF jump from {from_pc} to {dst}"),
                    });
                }
                let delta = dst - from_pc - 1;
                u8::try_from(delta).map_err(|_| ConfinementError::SeccompProgramError {
                    reason: format!(
                        "BPF conditional jump offset {delta} exceeds u8::MAX (from {from_pc} to {dst})"
                    ),
                })
            }
        }
    }

    fn finish(self) -> Result<Vec<SockFilter>, ConfinementError> {
        if self.insns.len() > BPF_MAXINSNS {
            return Err(ConfinementError::SeccompProgramError {
                reason: format!(
                    "BPF program length {} exceeds BPF_MAXINSNS ({BPF_MAXINSNS})",
                    self.insns.len()
                ),
            });
        }
        let mut out = Vec::with_capacity(self.insns.len());
        for (pc, insn) in self.insns.iter().enumerate() {
            match *insn {
                PendingInsn::Raw(sf) => out.push(sf),
                PendingInsn::JumpCond {
                    code,
                    operand,
                    jt,
                    jf,
                } => {
                    let true_offset = self.resolve_rel(pc, jt)?;
                    let false_offset = self.resolve_rel(pc, jf)?;
                    out.push(SockFilter {
                        code,
                        jt: true_offset,
                        jf: false_offset,
                        operand,
                    });
                }
                PendingInsn::JumpAlways(lbl) => {
                    let dst = self.label_position(lbl)?;
                    if dst <= pc {
                        return Err(ConfinementError::SeccompProgramError {
                            reason: format!("non-forward BPF JA from {pc} to {dst}"),
                        });
                    }
                    let delta = u32::try_from(dst - pc - 1).map_err(|_| {
                        ConfinementError::SeccompProgramError {
                            reason: "BPF JA offset overflow".to_owned(),
                        }
                    })?;
                    out.push(SockFilter {
                        code: BPF_JMP_JA,
                        jt: 0,
                        jf: 0,
                        operand: delta,
                    });
                }
            }
        }
        Ok(out)
    }
}

/// Probe whether the running kernel supports `SECCOMP_SET_MODE_FILTER` with
/// `SECCOMP_RET_ERRNO` and `SECCOMP_RET_KILL_PROCESS` without mutating process state.
pub(crate) fn probe_seccomp_support() -> Result<(), ConfinementError> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        return Err(ConfinementError::UnsupportedArchitecture {
            arch: std::env::consts::ARCH,
        });
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        for action in [SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS] {
            // SAFETY: SECCOMP_GET_ACTION_AVAIL only reads one `u32` through the pointer, and
            // `action` is a live `u32` for the whole call.
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_GET_ACTION_AVAIL,
                    0usize,
                    &raw const action,
                )
            };
            if ret != 0 {
                return Err(ConfinementError::SeccompUnavailable {
                    source: io::Error::last_os_error(),
                });
            }
        }
        Ok(())
    }
}

/// Pre-assembled seccomp-BPF filter program ready for zero-allocation installation in `pre_exec`.
pub(crate) struct PreparedSeccomp {
    insns: Vec<SockFilter>,
}

impl PreparedSeccomp {
    pub(crate) fn build(
        allow_network: bool,
        allow_subprocess: bool,
    ) -> Result<Self, ConfinementError> {
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (allow_network, allow_subprocess);
            return Err(ConfinementError::UnsupportedArchitecture {
                arch: std::env::consts::ARCH,
            });
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let mut builder = BpfBuilder::new();

            // 1. Validate syscall architecture (prevent 32-bit/compat syscall number bypasses).
            builder.ld_abs(OFFSET_ARCH);
            builder.jeq(
                arch::EXPECTED_AUDIT_ARCH,
                JumpTarget::Next,
                JumpTarget::Label(Label::Kill),
            );

            // 2. Load syscall number and block x32 ABI syscalls on x86_64.
            builder.ld_abs(OFFSET_NR);
            if let Some(x32_bit) = arch::X32_SYSCALL_BIT {
                builder.jge(x32_bit, JumpTarget::Label(Label::Kill), JumpTarget::Next);
            }

            // 3. Unconditionally blocked dangerous kernel/escape syscalls -> EPERM.
            for &nr in arch::ALWAYS_DENIED {
                builder.jeq(nr, JumpTarget::Label(Label::Eperm), JumpTarget::Next);
            }

            // 4. Subprocess spawning syscalls when `!allow_subprocess` -> EPERM.
            if !allow_subprocess {
                for &nr in arch::SUBPROCESS_DENIED {
                    builder.jeq(nr, JumpTarget::Label(Label::Eperm), JumpTarget::Next);
                }
            }

            // 5. Network syscalls when `!allow_network` -> EPERM.
            if !allow_network {
                for &nr in arch::NETWORK_DENIED {
                    builder.jeq(nr, JumpTarget::Label(Label::Eperm), JumpTarget::Next);
                }
            }

            // 6. Always return ENOSYS for clone3 so glibc pthread_create falls back to clone(2),
            //    allowing BPF inspection of clone flags (namespace flags + CLONE_THREAD).
            builder.jeq(
                arch::SYS_CLONE3,
                JumpTarget::Label(Label::Enosys),
                JumpTarget::Next,
            );

            // 7. Inspect clone(flags, ...):
            //    - Always reject non-zero high 32 bits and any CLONE_NEW* namespace flag.
            //    - When `!allow_subprocess`, require CLONE_THREAD (threads OK, fork-via-clone denied).
            builder.jeq(
                arch::SYS_CLONE,
                JumpTarget::Next,
                JumpTarget::Label(Label::SkipClone),
            );
            builder.ld_abs(OFFSET_ARG0_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG0_LO);
            builder.jset(
                CLONE_NAMESPACE_MASK,
                JumpTarget::Label(Label::Eperm),
                JumpTarget::Next,
            );
            if allow_subprocess {
                builder.ja(Label::Allow);
            } else {
                builder.jset(
                    CLONE_THREAD,
                    JumpTarget::Label(Label::Allow),
                    JumpTarget::Label(Label::Eperm),
                );
            }
            builder.bind(Label::SkipClone);

            // 8. When `!allow_network`, restrict socketpair(domain, ...) to anonymous AF_UNIX only
            //    (cannot bind/connect/sendmsg, purely equivalent to pipe2 for internal runtime signaling).
            if !allow_network {
                builder.jeq(
                    arch::SYS_SOCKETPAIR,
                    JumpTarget::Next,
                    JumpTarget::Label(Label::SkipSocketpair),
                );
                builder.ld_abs(OFFSET_ARG0_HI);
                builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
                builder.ld_abs(OFFSET_ARG0_LO);
                builder.jeq(
                    AF_UNIX_U32,
                    JumpTarget::Label(Label::Allow),
                    JumpTarget::Label(Label::Eperm),
                );
                builder.bind(Label::SkipSocketpair);
            }

            // 9. Inspect prctl(option, ...): block PR_SET_PDEATHSIG (1), PR_SET_DUMPABLE (4),
            //    and PR_SET_PTRACER (0x59616d61), as well as any non-zero high 32 bits in arg0.
            builder.jeq(
                arch::SYS_PRCTL,
                JumpTarget::Next,
                JumpTarget::Label(Label::SkipPrctl),
            );
            builder.ld_abs(OFFSET_ARG0_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG0_LO);
            builder.jeq(
                PR_SET_PDEATHSIG,
                JumpTarget::Label(Label::Eperm),
                JumpTarget::Next,
            );
            builder.jeq(
                PR_SET_DUMPABLE,
                JumpTarget::Label(Label::Eperm),
                JumpTarget::Next,
            );
            builder.jeq(
                PR_SET_PTRACER,
                JumpTarget::Label(Label::Eperm),
                JumpTarget::Label(Label::Allow),
            );
            builder.bind(Label::SkipPrctl);

            // 10. Allow prlimit64(pid, ...) only with pid 0, the calling process. glibc uses that
            //     form for getrlimit and setrlimit. Any other pid could change the limits of
            //     another process of the same user.
            builder.jeq(
                arch::SYS_PRLIMIT64,
                JumpTarget::Next,
                JumpTarget::Label(Label::SkipPrlimit),
            );
            builder.ld_abs(OFFSET_ARG0_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG0_LO);
            builder.jeq(
                0,
                JumpTarget::Label(Label::Allow),
                JumpTarget::Label(Label::Eperm),
            );
            builder.bind(Label::SkipPrlimit);

            // Terminal outcomes.
            builder.bind(Label::Allow);
            builder.ret(SECCOMP_RET_ALLOW);

            builder.bind(Label::Eperm);
            builder.ret(RET_EPERM);

            builder.bind(Label::Enosys);
            builder.ret(RET_ENOSYS);

            builder.bind(Label::Kill);
            builder.ret(SECCOMP_RET_KILL_PROCESS);

            let insns = builder.finish()?;
            Ok(Self { insns })
        }
    }

    pub(crate) fn as_slice(&self) -> &[SockFilter] {
        &self.insns
    }
}

/// Install a pre-assembled seccomp-BPF filter inside `pre_exec`.
///
/// # Safety
/// - Async-signal-safe: performs zero heap allocations.
/// - Caller MUST have already set `PR_SET_NO_NEW_PRIVS = 1`.
pub(crate) unsafe fn install_in_pre_exec(insns: &[SockFilter]) -> Result<(), io::Error> {
    let len = u16::try_from(insns.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seccomp filter too large"))?;
    let prog = SockFprog {
        len,
        filter: insns.as_ptr(),
    };
    // SAFETY: `prog` is a live `#[repr(C)]` sock_fprog whose `filter` points to `len` initialized
    // instructions borrowed from `insns`, and the kernel copies them during the call.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0usize,
            &raw const prog,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal classic-BPF VM over `struct seccomp_data` to verify every filter branch.
    fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        for (index, arg) in args.iter().enumerate() {
            let off = 16 + index * 8;
            data[off..off + 8].copy_from_slice(&arg.to_ne_bytes());
        }

        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        let mut steps = 0;
        while pc < prog.len() {
            steps += 1;
            assert!(steps <= prog.len() + 1, "infinite loop in BPF program");
            let insn = prog[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    let off = insn.operand as usize;
                    acc = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap());
                    pc += 1;
                }
                BPF_JMP_JA => {
                    pc += 1 + insn.operand as usize;
                }
                BPF_JMP_JEQ_K => {
                    pc += 1 + if acc == insn.operand {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                }
                BPF_JMP_JGE_K => {
                    pc += 1 + if acc >= insn.operand {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                }
                BPF_JMP_JSET_K => {
                    pc += 1 + if (acc & insn.operand) != 0 {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                }
                BPF_RET_K => return insn.operand,
                other => panic!("unsupported BPF opcode 0x{other:x}"),
            }
        }
        panic!("BPF program fell off end without RET");
    }

    #[test]
    fn seccomp_blocks_wrong_arch_and_x32() {
        let filter = PreparedSeccomp::build(false, false).unwrap();
        let prog = filter.as_slice();

        // Wrong architecture (e.g. i386 compat) -> KILL_PROCESS
        assert_eq!(
            eval_bpf(prog, 0x4000_0003, 1, [0; 6]),
            SECCOMP_RET_KILL_PROCESS
        );

        // x32 ABI syscall bit on x86_64 -> KILL_PROCESS
        if let Some(x32) = arch::X32_SYSCALL_BIT {
            assert_eq!(
                eval_bpf(prog, arch::EXPECTED_AUDIT_ARCH, x32 | 1, [0; 6]),
                SECCOMP_RET_KILL_PROCESS
            );
        }
    }

    #[test]
    fn seccomp_default_policy_enforces_network_subprocess_and_dangerous_syscalls() {
        let filter = PreparedSeccomp::build(false, false).unwrap();
        let prog = filter.as_slice();
        let audit_arch = arch::EXPECTED_AUDIT_ARCH;

        // Every always-denied syscall -> EPERM
        for &nr in arch::ALWAYS_DENIED {
            assert_eq!(
                eval_bpf(prog, audit_arch, nr, [0; 6]),
                RET_EPERM,
                "syscall {nr}"
            );
        }

        // Subprocess syscalls -> EPERM
        for &nr in arch::SUBPROCESS_DENIED {
            assert_eq!(
                eval_bpf(prog, audit_arch, nr, [0; 6]),
                RET_EPERM,
                "syscall {nr}"
            );
        }

        // Network syscalls -> EPERM
        for &nr in arch::NETWORK_DENIED {
            assert_eq!(
                eval_bpf(prog, audit_arch, nr, [0; 6]),
                RET_EPERM,
                "syscall {nr}"
            );
        }

        // clone3 -> ENOSYS (glibc pthread fallback)
        assert_eq!(
            eval_bpf(prog, audit_arch, arch::SYS_CLONE3, [0; 6]),
            RET_ENOSYS
        );

        // clone with CLONE_THREAD -> ALLOW
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_CLONE,
                [u64::from(CLONE_THREAD), 0, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );

        // clone without CLONE_THREAD (fork-like) -> EPERM
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_CLONE,
                [libc::SIGCHLD as u64, 0, 0, 0, 0, 0]
            ),
            RET_EPERM
        );

        // clone with CLONE_THREAD | CLONE_NEWUSER -> EPERM
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_CLONE,
                [u64::from(CLONE_THREAD | CLONE_NEWUSER), 0, 0, 0, 0, 0]
            ),
            RET_EPERM
        );

        // clone with high bits set -> EPERM
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_CLONE,
                [(1u64 << 32) | u64::from(CLONE_THREAD), 0, 0, 0, 0, 0]
            ),
            RET_EPERM
        );

        // socketpair(AF_UNIX) -> ALLOW, socketpair(AF_INET) -> EPERM
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_SOCKETPAIR,
                [u64::from(AF_UNIX_U32), 0, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_SOCKETPAIR,
                [libc::AF_INET as u64, 0, 0, 0, 0, 0]
            ),
            RET_EPERM
        );

        // clone with CLONE_NEWTIME -> EPERM
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_CLONE,
                [u64::from(CLONE_THREAD | CLONE_NEWTIME), 0, 0, 0, 0, 0]
            ),
            RET_EPERM
        );

        // prctl(PR_SET_PDEATHSIG / PR_SET_DUMPABLE / PR_SET_PTRACER) -> EPERM; benign prctl -> ALLOW
        for blocked_op in [PR_SET_PDEATHSIG, PR_SET_DUMPABLE, PR_SET_PTRACER] {
            assert_eq!(
                eval_bpf(
                    prog,
                    audit_arch,
                    arch::SYS_PRCTL,
                    [u64::from(blocked_op), 0, 0, 0, 0, 0]
                ),
                RET_EPERM,
                "prctl op {blocked_op:#x} must be EPERM"
            );
        }
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_PRCTL,
                [(1u64 << 32) | u64::from(PR_SET_PDEATHSIG), 0, 0, 0, 0, 0]
            ),
            RET_EPERM
        );
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_PRCTL,
                [libc::PR_GET_NO_NEW_PRIVS as u64, 0, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );

        // Normal read/write/execve allowed
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                u32::try_from(libc::SYS_read).unwrap(),
                [0; 6]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                u32::try_from(libc::SYS_execve).unwrap(),
                [0; 6]
            ),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn seccomp_allows_prlimit64_only_on_the_calling_process() {
        let prlimit64 = u32::try_from(libc::SYS_prlimit64).unwrap();
        for (allow_network, allow_subprocess) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let filter = PreparedSeccomp::build(allow_network, allow_subprocess).unwrap();
            for (pid, expected) in [
                (0, SECCOMP_RET_ALLOW),
                (1234, RET_EPERM),
                (1 << 32, RET_EPERM),
                (u64::MAX, RET_EPERM),
            ] {
                assert_eq!(
                    eval_bpf(
                        filter.as_slice(),
                        arch::EXPECTED_AUDIT_ARCH,
                        prlimit64,
                        [pid, 0, 0, 0, 0, 0]
                    ),
                    expected,
                    "pid={pid:#x} allow_network={allow_network} allow_subprocess={allow_subprocess}"
                );
            }
        }
    }

    #[test]
    fn seccomp_allow_network_and_subprocess_still_blocks_escape_syscalls() {
        let filter = PreparedSeccomp::build(true, true).unwrap();
        let prog = filter.as_slice();
        let audit_arch = arch::EXPECTED_AUDIT_ARCH;

        // Always-denied escape syscalls STILL blocked
        for &nr in arch::ALWAYS_DENIED {
            assert_eq!(
                eval_bpf(prog, audit_arch, nr, [0; 6]),
                RET_EPERM,
                "syscall {nr}"
            );
        }
        // clone with namespace flag STILL blocked
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_CLONE,
                [u64::from(CLONE_NEWNET), 0, 0, 0, 0, 0]
            ),
            RET_EPERM
        );
        // clone without CLONE_THREAD (fork) now allowed
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_CLONE,
                [libc::SIGCHLD as u64, 0, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        // socket now allowed
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                u32::try_from(libc::SYS_socket).unwrap(),
                [libc::AF_INET as u64, 0, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
    }
}
