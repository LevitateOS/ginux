//! Exact component lookup beneath the tracee root and temporary native path
//! translation. Supervisor prefixes never enter a workload pathname.
use crate::supervisor::{managed_host_identity, syscall1, syscall4, UserRegs};
use crate::tracee_io::copy_memory;
use ginux_vfs::{NodeKind, VfsError, MAX_PATH};
/// The tracee's root (an `O_PATH` descriptor of `/proc/<pid>/root`) and the
/// identity the workload runs as, read once per root rather than once per
/// path component (`lookup` checks directory search permission with it).
/// The fourth field says whether this value owns the descriptor; a borrowed
/// one belongs to `ROOT`.
pub struct ImageRoot(usize, u32, u32, bool);

/// One kept root: the last task's root descriptor and identity, reused by its
/// later lookups instead of opening `/proc/<pid>/root` and reading the
/// identity again on every path call. A launch task cannot change its root
/// (chroot, pivot_root and setns are outside the catalog) and every task of
/// an instance shares it, so the descriptor stays right for the task it was
/// opened for while that task lives; `forget_root` drops it when the task
/// dies, before its pid can be reused. Only the single supervisor loop uses
/// it.
struct KeptRoot {
    pid: usize,
    fd: usize,
    uid: u32,
    gid: u32,
    borrowed: usize,
}
static mut ROOT: Option<KeptRoot> = None;

/// Forget the kept root of `pid`, whose task has ended.
pub fn forget_root(pid: usize) {
    let kept = unsafe { &mut *core::ptr::addr_of_mut!(ROOT) };
    if kept
        .as_ref()
        .is_some_and(|root| root.pid == pid && root.borrowed == 0)
    {
        let root = kept.take().unwrap();
        unsafe {
            syscall1(3, root.fd);
        }
    } else if let Some(root) = kept.as_mut().filter(|root| root.pid == pid) {
        // Still borrowed: no later lookup may reuse it; the last borrower's
        // drop closes it.
        root.pid = 0;
    }
}

impl ImageRoot {
    pub fn new(pid: usize) -> Result<Self, i64> {
        let kept = unsafe { &mut *core::ptr::addr_of_mut!(ROOT) };
        if let Some(root) = kept.as_mut().filter(|root| root.pid == pid && pid != 0) {
            root.borrowed += 1;
            return Ok(Self(root.fd, root.uid, root.gid, false));
        }
        let opened = Self::open(pid)?;
        if kept.as_ref().is_none_or(|root| root.borrowed == 0) {
            if let Some(old) = kept.take() {
                unsafe {
                    syscall1(3, old.fd);
                }
            }
            *kept = Some(KeptRoot {
                pid,
                fd: opened.0,
                uid: opened.1,
                gid: opened.2,
                borrowed: 1,
            });
            let fd = opened.0;
            core::mem::forget(opened);
            let root = kept.as_ref().unwrap();
            return Ok(Self(fd, root.uid, root.gid, false));
        }
        Ok(opened)
    }

    fn open(pid: usize) -> Result<Self, i64> {
        let mut name = [0u8; 64];
        name[..6].copy_from_slice(b"/proc/");
        let mut number = pid;
        let mut digits = [0; 20];
        let mut count = 0;
        loop {
            digits[count] = b'0' + (number % 10) as u8;
            count += 1;
            number /= 10;
            if number == 0 {
                break;
            }
        }
        for i in 0..count {
            name[6 + i] = digits[count - 1 - i];
        }
        name[6 + count..11 + count].copy_from_slice(b"/root");
        let fd = unsafe {
            syscall4(
                257,
                (-100isize) as usize,
                name.as_ptr() as usize,
                0x280000,
                0,
            )
        };
        if fd < 0 {
            return Err(fd as i64);
        }
        let identity = managed_host_identity();
        Ok(Self(
            fd as usize,
            identity.uid as u32,
            identity.gid as u32,
            true,
        ))
    }
    /// Inspect only the kernel loader's interpreter metadata. The descriptor
    /// stays private and is closed on every return path.
    pub fn interpreter(
        &self,
        path: &[u8],
        output: &mut [u8; MAX_PATH],
    ) -> Result<Option<(usize, bool)>, i64> {
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        let mut name = [0; MAX_PATH + 1];
        let path = path.strip_prefix(b"/").ok_or(-22)?;
        name[..path.len()].copy_from_slice(path);
        // O_RDONLY | O_NOFOLLOW | O_CLOEXEC, resolved beneath the root
        // (RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS): a component replaced by
        // an absolute link after the lookup resolves inside the image, not
        // against the supervisor's root.
        let how = OpenHow {
            flags: 0o2400000,
            mode: 0,
            resolve: 0x10 | 0x02,
        };
        let fd = unsafe {
            syscall4(
                437,
                self.0,
                name.as_ptr() as usize,
                &how as *const OpenHow as usize,
                core::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(fd as i64);
        }
        let file = ImageFile(fd as usize);
        file.interpreter(output)
    }

    pub fn interpreter_fd(
        pid: usize,
        fd: u32,
        output: &mut [u8; MAX_PATH],
    ) -> Result<Option<(usize, bool)>, i64> {
        let mut name = [0; 80];
        name[..6].copy_from_slice(b"/proc/");
        let mut cursor = 6;
        for (index, mut number) in [pid, fd as usize].into_iter().enumerate() {
            let mut digits = [0; 20];
            let mut length = 0;
            loop {
                digits[length] = b'0' + (number % 10) as u8;
                length += 1;
                number /= 10;
                if number == 0 {
                    break;
                }
            }
            for digit in digits[..length].iter().rev() {
                name[cursor] = *digit;
                cursor += 1;
            }
            if index == 0 {
                name[cursor..cursor + 4].copy_from_slice(b"/fd/");
                cursor += 4;
            }
        }
        // fd is a registered native image handle in a stopped, owned task.
        let opened = unsafe {
            syscall4(
                257,
                (-100isize) as usize,
                name.as_ptr() as usize,
                0o2000000,
                0,
            )
        };
        if opened < 0 {
            return Err(opened as i64);
        }
        ImageFile(opened as usize).interpreter(output)
    }

    pub fn resolve_image(
        &self,
        path: &[u8],
        output: &mut [u8; MAX_PATH],
    ) -> Result<usize, VfsError> {
        ginux_vfs::resolve_namespace(path, true, false, output, |path, target| {
            self.lookup(path, target)
        })
    }

    pub fn lookup(
        &self,
        path: &[u8],
        target: &mut [u8; MAX_PATH],
    ) -> Result<(NodeKind, usize), VfsError> {
        let path = path.strip_prefix(b"/").ok_or(VfsError::InvalidPath)?;
        let path = if path.is_empty() {
            b".".as_slice()
        } else {
            path
        };
        let mut name = [0; MAX_PATH + 1];
        name[..path.len()].copy_from_slice(path);
        let mut stat = [0u64; 18];
        let result = unsafe {
            syscall4(
                262,
                self.0,
                name.as_ptr() as usize,
                stat.as_mut_ptr() as usize,
                0x100,
            )
        };
        if result < 0 {
            return Err(match result {
                -2 => VfsError::NotFound,
                -20 => VfsError::NotDirectory,
                -13 => VfsError::PermissionDenied,
                _ => VfsError::Io,
            });
        }
        let mode = stat[3] as u32;
        match mode & 0o170000 {
            0o40000 => {
                let uid = (stat[3] >> 32) as u32;
                let gid = stat[4] as u32;
                // Search permission as the identity the workload runs as.
                let shift = if uid == self.1 {
                    6
                } else if gid == self.2 {
                    3
                } else {
                    0
                };
                if mode & (1 << shift) == 0 {
                    return Err(VfsError::PermissionDenied);
                }
                Ok((NodeKind::Directory, 0))
            }
            0o100000 => Ok((NodeKind::File, 0)),
            0o120000 => {
                let n = unsafe {
                    syscall4(
                        267,
                        self.0,
                        name.as_ptr() as usize,
                        target.as_mut_ptr() as usize,
                        target.len(),
                    )
                };
                if n < 0 {
                    return Err(VfsError::Io);
                }
                if n as usize >= target.len() {
                    return Err(VfsError::InvalidPath);
                }
                Ok((NodeKind::Symlink, n as usize))
            }
            _ => Err(VfsError::PermissionDenied),
        }
    }
}
/// `newfstatat` and `statx` of an image file, answered by the supervisor
/// instead of rewriting the path and letting the kernel run the call.
///
/// `request_path` already resolved the path beneath the tracee root exactly
/// as the kernel would (following the final link only when the call does),
/// checking search permission on every directory as the workload's identity;
/// the file itself needs no permission to be stat'ed. So the supervisor stats
/// that resolved path through the same root, never following a final link,
/// and copies the result into the caller's buffer: one write instead of the
/// path rewrite, the native round trip and its exit stop. `None` leaves the
/// call to the native path: owned storage, devices, empty paths, flags or
/// masks this does not know.
pub fn image_stat(
    fs: &crate::launch_storage::LaunchFs,
    pid: usize,
    r: &UserRegs,
) -> Result<Option<i64>, i64> {
    const NOFOLLOW: u64 = 0x100;
    let (flags, known) = match r.orig_rax {
        262 => (r.r10, 0x100 | 0x800 | 0x1000),
        332 => (r.rdx, 0x100 | 0x800 | 0x1000 | 0x6000),
        _ => return Ok(None),
    };
    if flags & !known != 0 || (r.orig_rax == 332 && r.r10 & 0x8000_0000 != 0) {
        return Ok(None);
    }
    let Some((_, path)) = fs.request_path(pid, r)? else {
        return Ok(None);
    };
    let path = path.as_bytes();
    if fs.owns_path(path) || path == b"/dev" || path.starts_with(b"/dev/") {
        return Ok(None);
    }
    // Where the native path would have rewritten the call (its pathname
    // differs from the resolved one), keep that path's observable checks:
    // an output buffer overlapping the scratch below the stack, or scratch
    // that cannot be read and written, is EFAULT (`Rewrite::prepare`). The
    // scratch bytes are written back unchanged.
    if fs.native_path(pid, r)?.is_some() {
        let address = r.rsp.checked_sub(512).ok_or(-14)?;
        let (start, length) = if r.orig_rax == 262 {
            (r.rdx, 144)
        } else {
            (r.r8, 256)
        };
        if start < address + (MAX_PATH + 1) as u64
            && start.checked_add(length).is_none_or(|end| end > address)
        {
            return Err(-14);
        }
        let mut saved = [0u8; MAX_PATH + 1];
        if copy_memory(pid, address, &mut saved, false)? != saved.len() as i64
            || copy_memory(pid, address, &mut saved, true)? != saved.len() as i64
        {
            return Err(-14);
        }
    }
    let relative = path.strip_prefix(b"/").ok_or(-22)?;
    let mut name = [0u8; MAX_PATH + 1];
    if relative.is_empty() {
        name[0] = b'.';
    } else {
        name[..relative.len()].copy_from_slice(relative);
    }
    let image = ImageRoot::new(pid)?;
    if r.orig_rax == 262 {
        let mut stat = [0u8; 144];
        let result = unsafe {
            syscall4(
                262,
                image.0,
                name.as_ptr() as usize,
                stat.as_mut_ptr() as usize,
                NOFOLLOW as usize,
            )
        };
        if result < 0 {
            return Ok(Some(result as i64));
        }
        if copy_memory(pid, r.rdx, &mut stat, true) != Ok(stat.len() as i64) {
            return Ok(Some(-14));
        }
    } else {
        let mut statx = [0u8; 256];
        let result = unsafe {
            crate::supervisor::syscall6(
                332,
                image.0,
                name.as_ptr() as usize,
                ((flags & !(NOFOLLOW | 0x1000)) | NOFOLLOW) as usize,
                r.r10 as usize,
                statx.as_mut_ptr() as usize,
                0,
            )
        };
        if result < 0 {
            return Ok(Some(result as i64));
        }
        if copy_memory(pid, r.r8, &mut statx, true) != Ok(statx.len() as i64) {
            return Ok(Some(-14));
        }
    }
    Ok(Some(0))
}

impl Drop for ImageRoot {
    fn drop(&mut self) {
        if self.3 {
            unsafe {
                syscall1(3, self.0);
            }
            return;
        }
        let kept = unsafe { &mut *core::ptr::addr_of_mut!(ROOT) };
        if let Some(root) = kept.as_mut().filter(|root| root.fd == self.0) {
            root.borrowed -= 1;
            // A root forgotten while borrowed is closed by its last borrower.
            if root.borrowed == 0 && root.pid == 0 {
                let fd = root.fd;
                *kept = None;
                unsafe {
                    syscall1(3, fd);
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ScriptHeader {
    pub interpreter: ginux_instance::Text<MAX_PATH>,
    pub argument: Option<ginux_instance::Text<MAX_PATH>>,
    pub payload: usize,
}

/// Linux's bounded shebang line has one optional argument, including spaces.
/// Inspect only bytes actually read, stopping at newline or the first NUL.
pub(crate) fn script_metadata(bytes: &[u8]) -> Result<Option<ScriptHeader>, i64> {
    if !bytes.starts_with(b"#!") {
        return Ok(None);
    }
    let line_end = bytes
        .iter()
        .position(|b| matches!(b, 0 | b'\n'))
        .unwrap_or(bytes.len());
    let mut end = line_end;
    while end > 2 && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    let start = (2..end)
        .find(|n| !matches!(bytes[*n], b' ' | b'\t'))
        .ok_or(-8)?;
    let separator = (start..end)
        .find(|n| matches!(bytes[*n], b' ' | b'\t'))
        .unwrap_or(end);
    if separator == start || separator == bytes.len() && bytes.len() == 256 {
        return Err(-8);
    }
    let interpreter =
        ginux_instance::Text::from_bytes(&bytes[start..separator]).map_err(|_| -36)?;
    let argument = (separator..end)
        .find(|n| !matches!(bytes[*n], b' ' | b'\t'))
        .map(|first| ginux_instance::Text::from_bytes(&bytes[first..end]).map_err(|_| -36))
        .transpose()?;
    Ok(Some(ScriptHeader {
        interpreter,
        argument,
        payload: bytes
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |n| n + 1),
    }))
}

pub(crate) fn interpreter_metadata(
    mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, i64>,
    output: &mut [u8; MAX_PATH],
) -> Result<Option<(usize, bool)>, i64> {
    let mut first = [0; 256];
    let n = read(0, &mut first).map_err(|error| if error == -21 { -13 } else { error })?;
    if let Some(header) = script_metadata(&first[..n])? {
        let name = header.interpreter.as_bytes();
        output[..name.len()].copy_from_slice(name);
        return Ok(Some((name.len(), true)));
    }
    if n < 4 || &first[..4] != b"\x7fELF" {
        return Ok(None);
    }
    if n < 64 {
        return Err(-8);
    }
    if first[4] != 2 || first[5] != 1 {
        return Err(-95);
    }
    if u16::from_le_bytes(first[18..20].try_into().unwrap()) != 62 {
        return Err(-8);
    }
    let offset = u64::from_le_bytes(first[32..40].try_into().unwrap());
    let size = u16::from_le_bytes(first[54..56].try_into().unwrap());
    let count = u16::from_le_bytes(first[56..58].try_into().unwrap()) as usize;
    if size != 56 {
        return Err(-8);
    }
    offset.checked_add((count * 56) as u64).ok_or(-8)?;
    let mut buffer = [0; 56 * 73];
    let mut index = 0;
    let mut interpreter = None;
    while index < count {
        let headers = (count - index).min(73);
        let bytes = headers * 56;
        if read(offset + (index * 56) as u64, &mut buffer[..bytes])? != bytes {
            return Err(-8);
        }
        for header in buffer[..bytes].as_chunks::<56>().0 {
            if u32::from_le_bytes(header[..4].try_into().unwrap()) != 3 {
                continue;
            }
            if interpreter.is_some() {
                return Err(-8);
            }
            interpreter = Some((
                u64::from_le_bytes(header[8..16].try_into().unwrap()),
                u64::from_le_bytes(header[32..40].try_into().unwrap()),
            ));
        }
        index += headers;
    }
    let Some((offset, length)) = interpreter else {
        return Ok(None);
    };
    if length == 0 {
        return Err(-8);
    }
    if length > MAX_PATH as u64 {
        return Err(-36);
    }
    let length = length as usize;
    if read(offset, &mut output[..length])? != length || output[length - 1] != 0 {
        return Err(-8);
    }
    let end = output[..length]
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(-8)?;
    if end == 0 {
        return Err(-8);
    }
    Ok(Some((end, false)))
}

struct ImageFile(usize);
impl ImageFile {
    fn interpreter(&self, output: &mut [u8; MAX_PATH]) -> Result<Option<(usize, bool)>, i64> {
        interpreter_metadata(|offset, buffer| self.read(offset, buffer), output)
    }

    fn read(&self, offset: u64, output: &mut [u8]) -> Result<usize, i64> {
        let n = unsafe {
            syscall4(
                17,
                self.0,
                output.as_mut_ptr() as usize,
                output.len(),
                offset as usize,
            )
        };
        if n < 0 {
            Err(n as i64)
        } else {
            Ok(n as usize)
        }
    }
}
impl Drop for ImageFile {
    fn drop(&mut self) {
        unsafe {
            syscall1(3, self.0);
        }
    }
}

pub struct Rewrite {
    address: u64,
    saved: [u8; MAX_PATH + 1],
    args: [u64; 7],
}
impl Rewrite {
    pub fn prepare(
        fs: &crate::launch_storage::LaunchFs,
        pid: usize,
        r: &mut UserRegs,
    ) -> Result<Option<Self>, i64> {
        let Some((argument, path)) = fs.native_path(pid, r)? else {
            return Ok(None);
        };
        let address = r.rsp.checked_sub(512).ok_or(-14)?;
        let output = match r.orig_rax {
            262 => Some((r.rdx, 144)),
            332 => Some((r.r8, 256)),
            89 => Some((r.rsi, r.rdx)),
            267 => Some((r.rdx, r.r10)),
            _ => None,
        };
        if output.is_some_and(|(start, length)| {
            length != 0
                && start < address + (MAX_PATH + 1) as u64
                && start.checked_add(length).is_none_or(|end| end > address)
        }) {
            return Err(-14);
        }
        let mut saved = [0; MAX_PATH + 1];
        if copy_memory(pid, address, &mut saved, false)? != saved.len() as i64 {
            return Err(-14);
        }
        let mut bytes = [0; MAX_PATH + 1];
        bytes[..path.as_bytes().len()].copy_from_slice(path.as_bytes());
        let written = copy_memory(pid, address, &mut bytes, true)? as usize;
        if written != bytes.len() {
            // Restore exactly the prefix that was changed. The untouched suffix
            // may be readable but protected against writes.
            if copy_memory(pid, address, &mut saved[..written], true) != Ok(written as i64) {
                return Err(-5);
            }
            return Err(-14);
        }
        let args = [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9, r.orig_rax];
        if argument == 0 {
            r.rdi = address;
        } else {
            r.rsi = address;
        }
        Ok(Some(Self {
            address,
            saved,
            args,
        }))
    }
    pub fn original_args(&mut self, r: &UserRegs) {
        self.args = [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9, r.orig_rax];
    }
    pub fn finish(mut self, pid: usize, r: &mut UserRegs) -> Result<(), &'static [u8]> {
        if copy_memory(pid, self.address, &mut self.saved, true) != Ok(self.saved.len() as i64) {
            return Err(b"native path scratch restoration failed");
        }
        r.rdi = self.args[0];
        r.rsi = self.args[1];
        r.rdx = self.args[2];
        r.r10 = self.args[3];
        r.r8 = self.args[4];
        r.r9 = self.args[5];
        r.orig_rax = self.args[6];
        Ok(())
    }
}
