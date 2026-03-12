//! Some register syscall related types or parameters.

use std::os::unix::io::{RawFd, AsRawFd};
use std::{fmt, io, mem};

use crate::sys;
use crate::util::OwnedFd;

pub(crate) fn execute(
    fd: RawFd,
    opcode: libc::c_uint,
    arg: *const libc::c_void,
    len: libc::c_uint,
) -> io::Result<i32> {
    unsafe { sys::io_uring_register(fd, opcode, arg, len) }
}

/// Information about what `io_uring` features the kernel supports.
///
/// You can fill this in with [`register_probe`](crate::Submitter::register_probe).
pub struct Probe(ProbeAndOps);

#[repr(C)]
struct ProbeAndOps(sys::io_uring_probe, [sys::io_uring_probe_op; Probe::COUNT]);

impl Probe {
    pub(crate) const COUNT: usize = 256;

    /// Create a new probe with no features enabled.
    pub fn new() -> Probe {
        Probe(ProbeAndOps(
            sys::io_uring_probe::default(),
            [sys::io_uring_probe_op::default(); Probe::COUNT],
        ))
    }

    #[inline]
    pub(crate) fn as_mut_ptr(&mut self) -> *mut sys::io_uring_probe {
        &mut (self.0).0
    }

    /// Get whether a specific opcode is supported.
    pub fn is_supported(&self, opcode: u8) -> bool {
        unsafe {
            let probe = &(self.0).0;

            if opcode <= probe.last_op {
                let ops = probe.ops.as_slice(Self::COUNT);
                ops[opcode as usize].flags & (sys::IO_URING_OP_SUPPORTED as u16) != 0
            } else {
                false
            }
        }
    }
}

impl Default for Probe {
    #[inline]
    fn default() -> Probe {
        Probe::new()
    }
}

impl fmt::Debug for Probe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Op<'a>(&'a sys::io_uring_probe_op);

        impl fmt::Debug for Op<'_> {
            #[inline]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("Op").field("code", &self.0.op).finish()
            }
        }

        let probe = &(self.0).0;
        let list = unsafe { probe.ops.as_slice(probe.last_op as usize + 1) };
        let list = list
            .iter()
            .filter(|op| op.flags & (sys::IO_URING_OP_SUPPORTED as u16) != 0)
            .map(Op);

        f.debug_set().entries(list).finish()
    }
}

/// An allowed feature of io_uring. You can set the allowed features with
/// [`register_restrictions`](crate::Submitter::register_restrictions).
#[repr(transparent)]
pub struct Restriction(sys::io_uring_restriction);

/// inline zeroed to improve codegen
#[inline(always)]
fn res_zeroed() -> sys::io_uring_restriction {
    unsafe { std::mem::zeroed() }
}

impl Restriction {
    /// Allow an `io_uring_register` opcode.
    pub fn register_op(op: u8) -> Restriction {
        let mut res = res_zeroed();
        res.opcode = sys::IORING_RESTRICTION_REGISTER_OP as _;
        res.__bindgen_anon_1.register_op = op;
        Restriction(res)
    }

    /// Allow a submission queue event opcode.
    pub fn sqe_op(op: u8) -> Restriction {
        let mut res = res_zeroed();
        res.opcode = sys::IORING_RESTRICTION_SQE_OP as _;
        res.__bindgen_anon_1.sqe_op = op;
        Restriction(res)
    }

    /// Allow the given [submission queue event flags](crate::squeue::Flags).
    pub fn sqe_flags_allowed(flags: u8) -> Restriction {
        let mut res = res_zeroed();
        res.opcode = sys::IORING_RESTRICTION_SQE_FLAGS_ALLOWED as _;
        res.__bindgen_anon_1.sqe_flags = flags;
        Restriction(res)
    }

    /// Require the given [submission queue event flags](crate::squeue::Flags). These flags must be
    /// set on every submission.
    pub fn sqe_flags_required(flags: u8) -> Restriction {
        let mut res = res_zeroed();
        res.opcode = sys::IORING_RESTRICTION_SQE_FLAGS_REQUIRED as _;
        res.__bindgen_anon_1.sqe_flags = flags;
        Restriction(res)
    }
}

/// A RawFd, which can be used for
/// [register_files_update](crate::Submitter::register_files_update).
///
/// File descriptors can be skipped if they are set to `SKIP_FILE`.
/// Skipping an fd will not touch the file associated with the previous fd at that index.
pub const SKIP_FILE: RawFd = sys::IORING_REGISTER_FILES_SKIP;

pub struct RingReg<'a> {
    owner: &'a OwnedFd,
    reg_ring_fd: RegRingFd,
}

impl<'a> RingReg<'a> {
    pub(crate) fn new(owner: &'a OwnedFd, subject: RawFd) -> io::Result<Self> {
        let reg_ring_fd = RegRingFd::register(owner, subject)?;
        Ok(Self {
            owner,
            reg_ring_fd,
        })
    }
}

impl Drop for RingReg<'_> {
    fn drop(&mut self) {
        let _ = mem::take(&mut self.reg_ring_fd).unregister(self.owner);
    }
}

pub(crate) struct RegRingFd(i32);

thread_local! {
    static REG_MAP: std::cell::RefCell<std::collections::HashMap<RawFd, std::collections::HashSet<i32>>> = Default::default();
}

impl RegRingFd {
    pub(crate) fn register(owner: &OwnedFd, subject: RawFd) -> io::Result<Self> {
        let ru = sys::io_uring_rsrc_update {
            offset: u32::MAX,
            resv: 0,
            data: subject.cast_unsigned().into(),
        };
        execute(
            owner.as_raw_fd(),
            sys::IORING_REGISTER_RING_FDS,
            <*const _>::cast(&ru),
            1,
        )?;
        let reg_ring_fd = ru.offset
            .try_into()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        REG_MAP.with(|map_cell| {
            map_cell.borrow_mut().entry(owner.as_raw_fd()).or_default().insert(reg_ring_fd);
        });
        Ok(Self(reg_ring_fd))
    }

    #[inline]
    pub(crate) fn as_inner(&self) -> Option<i32> {
        if self.0 < 0 {
            None
        } else {
            Some(self.0)
        }
    }

    pub(crate) fn unregister(self, owner: &OwnedFd) -> io::Result<()> {
        if let Some(reg_ring_fd) = self.as_inner() {
            if REG_MAP.with(|map_cell| {
                map_cell.borrow_mut().get_mut(&owner.as_raw_fd()).map(|m| m.remove(&reg_ring_fd)).unwrap_or_default() == false
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Ring with registration index {reg_ring_fd} was not previously registered with owner ring fd {}", owner.as_raw_fd()),
                ));
            }
            let ru = sys::io_uring_rsrc_update {
                offset: reg_ring_fd.cast_unsigned(),
                resv: 0,
                data: 0,
            };
            execute(
                owner.as_raw_fd(),
                sys::IORING_UNREGISTER_RING_FDS,
                <*const _>::cast(&ru),
                1,
            )?;
        }
        Ok(())
    }
}

impl Default for RegRingFd {
    fn default() -> Self {
        Self(-1)
    }
}

#[test]
fn test_probe_layout() {
    use std::alloc::Layout;
    use std::mem;

    let probe = Probe::new();
    assert_eq!(
        Layout::new::<sys::io_uring_probe>().size()
            + mem::size_of::<sys::io_uring_probe_op>() * 256,
        Layout::for_value(&probe.0).size()
    );
    assert_eq!(
        Layout::new::<sys::io_uring_probe>().align(),
        Layout::for_value(&probe.0).align()
    );
}
