//! `prepare-root`: make an expanded image tree usable as an instance root.
//!
//! The tree comes from an image, and an image can carry symbolic links anywhere, also at the
//! paths this command writes (`etc/resolv.conf -> /etc/shadow`, `run -> /`, `usr/lib64 ->
//! /usr/lib64`). The command runs as root, so it never resolves a path by name:
//!
//! - the root is opened with `O_DIRECTORY|O_NOFOLLOW`, and every lookup below it goes through
//!   `openat2(2)` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV`
//!   relative to a descriptor;
//! - a directory it needs is walked one component at a time and made with `mkdirat` when
//!   missing; a symbolic link or anything else where a directory is needed stops the command
//!   with exit 65 (the rule is strict, even for a relative link);
//! - a file it writes replaces whatever was at its name with `unlinkat` (which never follows a
//!   link), is created with `O_CREAT|O_EXCL|O_NOFOLLOW`, and gets owner and mode through the
//!   new descriptor;
//! - `etc/shadow` is changed with `fchmod` only when it is a regular file; device nodes are
//!   made with `mknodat` after an `fstatat(AT_SYMLINK_NOFOLLOW)`; `proc/` and `sys/` are
//!   cleared, and the tree is given to the workload identity, by descriptor walks that never
//!   descend a link (`fchownat(AT_SYMLINK_NOFOLLOW)`).
//!
//! Two modes:
//!
//! - `--base` prepares the shared part: the directories, `run/initctl` removed, `proc/` and
//!   `sys/` cleared, every character and block device in the tree removed and only `console`,
//!   `null`, `zero`, `random` and `urandom` made in `dev/`, every entry given to uid/gid 65534
//!   with owner write permission on every directory, `etc/shadow` at mode 0600. The helper
//!   runs it once per image digest on the cached base that overlay instances share.
//! - without `--base` it writes only the per-instance files: `etc/resolv.conf` (a copy of
//!   `--resolv FILE`, empty without it) and, with `--allocator FILE`,
//!   `usr/lib64/ginux/libginux_allocator.so`. On an overlay root they land in the instance's
//!   own upper layer. A plain root is prepared with `--base` and then the per-instance call.

use crate::export::{escaped, openat2, same_inode, stat_at, stat_fd, DirStream};
use crate::{exit, ToolError};
use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const USAGE: &str =
    "usage: ginux-image prepare-root ROOT [--resolv FILE] [--allocator FILE] [--base]";
/// Host identity of every workload; the tree is given to it.
const WORKLOAD_ID: u32 = 65534;
/// Directory levels below the root the walks descend (one descriptor per level).
pub(crate) const MAX_DEPTH: usize = 512;
/// Largest `--resolv` file copied.
const MAX_RESOLV: u64 = 64 * 1024;
/// Largest `--allocator` library copied.
const MAX_ALLOCATOR: u64 = 64 * 1024 * 1024;

/// The directories every root needs, created when missing.
const NEEDED: [&str; 11] = [
    "etc",
    "run",
    "run/host",
    "proc",
    "sys",
    "dev/shm",
    "dev/pts",
    "run/log/journal",
    "run/systemd/journal",
    "run/systemd/propagate/.os-release-stage",
    "usr/local/sbin",
];

/// The only device nodes a prepared base holds: name, major, minor, mode.
const DEVICES: [(&str, u32, u32, u32); 5] = [
    ("console", 5, 0, 0o600),
    ("null", 1, 3, 0o666),
    ("zero", 1, 5, 0o666),
    ("random", 1, 8, 0o666),
    ("urandom", 1, 9, 0o666),
];

/// Runs `prepare-root` and returns the exit code. Diagnostics are one line, `prepare-root: …`.
pub fn run(arguments: &[OsString]) -> u8 {
    match prepare_root(arguments) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("prepare-root: {}", error.message);
            error.code
        }
    }
}

struct Request {
    root: CString,
    resolv: Option<PathBuf>,
    allocator: Option<PathBuf>,
    base: bool,
}

fn usage(reason: impl std::fmt::Display) -> ToolError {
    ToolError::new(exit::USAGE, format!("{reason}\n{USAGE}"))
}

fn parse(arguments: &[OsString]) -> Result<Request, ToolError> {
    let Some((root, mut rest)) = arguments.split_first() else {
        return Err(usage("ROOT is missing"));
    };
    if root.is_empty() || root.as_bytes().first() == Some(&b'-') {
        return Err(usage("ROOT is missing"));
    }
    let root = CString::new(root.as_bytes()).map_err(|_| usage("ROOT contains NUL"))?;
    let mut request = Request {
        root,
        resolv: None,
        allocator: None,
        base: false,
    };
    while let Some((option, tail)) = rest.split_first() {
        match option.to_str() {
            Some("--base") if !request.base => {
                request.base = true;
                rest = tail;
            }
            Some(name @ ("--resolv" | "--allocator")) => {
                let Some((value, tail)) = tail.split_first() else {
                    return Err(usage(format!("{name} needs a FILE")));
                };
                if value.is_empty() {
                    return Err(usage(format!("{name} needs a FILE")));
                }
                let slot = if name == "--resolv" {
                    &mut request.resolv
                } else {
                    &mut request.allocator
                };
                if slot.replace(PathBuf::from(value)).is_some() {
                    return Err(usage(format!("{name} is given twice")));
                }
                rest = tail;
            }
            _ => {
                return Err(usage(format!(
                    "unknown or repeated option {}",
                    option.to_string_lossy()
                )))
            }
        }
    }
    if request.base && (request.resolv.is_some() || request.allocator.is_some()) {
        return Err(usage(
            "--base prepares the shared base and writes no per-instance file; give --resolv and --allocator to a separate call",
        ));
    }
    Ok(request)
}

/// Writes the preparation of ROOT as the arguments ask (see the module docs).
pub fn prepare_root(arguments: &[OsString]) -> Result<(), ToolError> {
    let request = parse(arguments)?;
    // Modes are set exactly, never filtered by the caller's umask.
    // SAFETY: umask has no preconditions.
    unsafe {
        libc::umask(0);
    }
    raise_descriptor_limit();
    let root = open_directory_root(&request.root)?;
    // Every lookup needs openat2; a kernel without it is refused before anything changes.
    openat2(root.as_raw_fd(), c".", libc::O_PATH | libc::O_DIRECTORY)
        .map_err(|error| fs_error(error, "/"))?;
    if request.base {
        prepare_base(&root)
    } else {
        prepare_instance(&root, &request)
    }
}

/// The deepest walk holds one descriptor per level; lift the soft limit to the hard one.
fn raise_descriptor_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit on a local struct.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 && limit.rlim_cur < limit.rlim_max
        {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

/// The root as a real directory descriptor (not `O_PATH`: it is changed through it). A
/// symbolic link as ROOT itself is refused. Its parent belongs to the caller.
pub(crate) fn open_directory_root(root: &CStr) -> Result<OwnedFd, ToolError> {
    // SAFETY: `root` is a valid NUL-terminated string.
    let fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        let shown = root.to_string_lossy();
        return Err(match error.raw_os_error() {
            Some(libc::ENOENT) => {
                ToolError::new(exit::NOT_FOUND, format!("root not found: {shown}"))
            }
            Some(libc::ENOTDIR | libc::ELOOP) => {
                ToolError::new(exit::INVALID, format!("root is not a directory: {shown}"))
            }
            _ => ToolError::new(
                exit::INTERNAL,
                format!("unable to open root {shown}: {error}"),
            ),
        });
    }
    // SAFETY: `fd` is a freshly opened descriptor owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Maps a failed filesystem call on `shown` to the exit-code table.
pub(crate) fn fs_error(error: io::Error, shown: &str) -> ToolError {
    match error.raw_os_error() {
        Some(libc::ENOSYS) => crate::export::unsupported_kernel(),
        Some(libc::ELOOP) => ToolError::new(
            exit::INVALID,
            format!(
                "the image has a symbolic link at {shown}, where Ginux needs a real directory or file; the image cannot be used. Use an image with a real directory there (rebuild it without that link), or choose another image"
            ),
        ),
        Some(libc::EXDEV) => ToolError::new(
            exit::INVALID,
            format!(
                "{shown} is a mount point inside the root; the root cannot be prepared. Unmount it (or prepare a root with nothing mounted inside it) and run again"
            ),
        ),
        Some(libc::ENOENT | libc::EAGAIN) => changed(shown),
        Some(libc::ENOSPC | libc::EDQUOT | libc::EIO | libc::EROFS) => ToolError::new(
            exit::OUTPUT,
            format!(
                "unable to write {shown}: {error}. Free space on (or make writable) the file system that holds the Ginux state, then create the instance again"
            ),
        ),
        _ => ToolError::new(
            exit::INTERNAL,
            format!(
                "preparing {shown} failed: {error}. Delete the instance and create it again; if it fails the same way, report it with this message"
            ),
        ),
    }
}

fn changed(shown: &str) -> ToolError {
    ToolError::new(
        exit::CHANGED,
        format!(
            "{shown} changed while the root was prepared: something else wrote the root at the same time. Make sure nothing else uses it, then create the instance again"
        ),
    )
}

/// What an object of mode `mode` is, for messages.
pub(crate) fn kind(mode: libc::mode_t) -> &'static str {
    match mode & libc::S_IFMT {
        libc::S_IFLNK => "a symbolic link",
        libc::S_IFREG => "a regular file",
        libc::S_IFDIR => "a directory",
        libc::S_IFCHR => "a character device",
        libc::S_IFBLK => "a block device",
        libc::S_IFIFO => "a FIFO",
        libc::S_IFSOCK => "a socket",
        _ => "an object of unknown type",
    }
}

fn not_a_directory(mode: libc::mode_t, shown: &str) -> ToolError {
    ToolError::new(
        exit::INVALID,
        format!(
            "the image has {} at {shown} where a directory is needed; the image cannot be used. Use an image with a directory at {shown}, or choose another image",
            kind(mode)
        ),
    )
}

fn c_name(name: &[u8], shown: &str) -> Result<CString, ToolError> {
    CString::new(name)
        .map_err(|_| ToolError::new(exit::INVALID, format!("name contains NUL: {shown}")))
}

fn joined(parent: &str, name: &[u8]) -> String {
    format!("{parent}/{}", escaped(name))
}

/// Opens directory `name` below `parent`, making it (mode 0755) when missing. A symbolic link
/// or another kind of object there is refused with exit 65. With `own_created`, a directory
/// this call made is given to the workload identity.
fn need_directory(
    parent: &OwnedFd,
    name: &[u8],
    shown: &str,
    own_created: bool,
) -> Result<OwnedFd, ToolError> {
    let c = c_name(name, shown)?;
    let mut created = false;
    let status = match stat_at(parent, &c) {
        Ok(status) => status,
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
            // SAFETY: valid descriptor and NUL-terminated single-component name.
            if unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o755) } == 0 {
                created = true;
            } else {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EEXIST) {
                    return Err(fs_error(error, shown));
                }
            }
            stat_at(parent, &c).map_err(|error| fs_error(error, shown))?
        }
        Err(error) => return Err(fs_error(error, shown)),
    };
    if status.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(not_a_directory(status.st_mode, shown));
    }
    let directory =
        openat2(parent.as_raw_fd(), &c, libc::O_DIRECTORY | libc::O_RDONLY).map_err(|error| {
            match error.raw_os_error() {
                Some(libc::ELOOP) => not_a_directory(libc::S_IFLNK, shown),
                Some(libc::ENOTDIR) => not_a_directory(libc::S_IFREG, shown),
                _ => fs_error(error, shown),
            }
        })?;
    let opened = stat_fd(&directory).map_err(|error| fs_error(error, shown))?;
    if !same_inode(&status, &opened) {
        return Err(changed(shown));
    }
    if created && own_created {
        // SAFETY: valid descriptor of the directory just made.
        if unsafe { libc::fchown(directory.as_raw_fd(), WORKLOAD_ID, WORKLOAD_ID) } != 0 {
            return Err(fs_error(io::Error::last_os_error(), shown));
        }
    }
    Ok(directory)
}

/// Opens `path` (components separated by `/`) below `root`, one component at a time
/// ([`need_directory`]).
fn need_path(root: &OwnedFd, path: &str, own_created: bool) -> Result<OwnedFd, ToolError> {
    let mut shown = String::new();
    let mut current: Option<OwnedFd> = None;
    for component in path.split('/') {
        shown = joined(&shown, component.as_bytes());
        let parent = current.as_ref().unwrap_or(root);
        current = Some(need_directory(
            parent,
            component.as_bytes(),
            &shown,
            own_created,
        )?);
    }
    current.ok_or_else(|| usage("empty path"))
}

/// All names of a directory except `.` and `..`.
pub(crate) fn read_names(directory: &OwnedFd, shown: &str) -> Result<Vec<CString>, ToolError> {
    // fdopendir takes ownership of its descriptor; a duplicate keeps `directory` usable.
    // SAFETY: valid descriptor; F_DUPFD_CLOEXEC returns a new one or -1.
    let copy = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(fs_error(io::Error::last_os_error(), shown));
    }
    // SAFETY: `copy` is an open directory descriptor owned by nothing else.
    let stream = unsafe { libc::fdopendir(copy) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so `copy` is still ours to close.
        unsafe {
            libc::close(copy);
        }
        return Err(fs_error(error, shown));
    }
    let stream = DirStream(stream);
    let mut names = Vec::new();
    loop {
        // readdir reports errors only through errno, so clear it first.
        // SAFETY: errno is thread-local.
        unsafe {
            *libc::__errno_location() = 0;
        }
        // SAFETY: the stream is open.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(fs_error(error, shown));
            }
            break;
        }
        // SAFETY: readdir returned a valid entry whose d_name is NUL-terminated.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// Opens the directory `name` below `parent` that `fstatat` reported as `status`, checking
/// that the opened object is that same directory.
pub(crate) fn open_child_directory(
    parent: &OwnedFd,
    name: &CStr,
    status: &libc::stat,
    shown: &str,
) -> Result<OwnedFd, ToolError> {
    let directory = openat2(parent.as_raw_fd(), name, libc::O_DIRECTORY | libc::O_RDONLY)
        .map_err(|error| fs_error(error, shown))?;
    let opened = stat_fd(&directory).map_err(|error| fs_error(error, shown))?;
    if !same_inode(status, &opened) {
        return Err(changed(shown));
    }
    Ok(directory)
}

/// Removes every entry below `directory`, never descending a link.
fn clear_directory(directory: &OwnedFd, shown: &str, depth: usize) -> Result<(), ToolError> {
    if depth > MAX_DEPTH {
        return Err(ToolError::new(
            exit::BOUND,
            format!(
                "{shown} is more than {MAX_DEPTH} directories deep; the image cannot be used. Use an image with a shallower tree there, or choose another image"
            ),
        ));
    }
    for name in read_names(directory, shown)? {
        let child = joined(shown, name.as_bytes());
        remove_entry(directory, &name, &child, depth + 1)?;
    }
    Ok(())
}

/// Removes `name` below `parent` whatever it is; a directory with everything in it.
fn remove_entry(parent: &OwnedFd, name: &CStr, shown: &str, depth: usize) -> Result<(), ToolError> {
    let status = match stat_at(parent, name) {
        Ok(status) => status,
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
        Err(error) => return Err(fs_error(error, shown)),
    };
    let flags = if status.st_mode & libc::S_IFMT == libc::S_IFDIR {
        let child = open_child_directory(parent, name, &status, shown)?;
        clear_directory(&child, shown, depth)?;
        libc::AT_REMOVEDIR
    } else {
        0
    };
    // SAFETY: valid descriptor and NUL-terminated single-component name.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOENT) {
            return Err(fs_error(error, shown));
        }
    }
    Ok(())
}

/// What a tree walk does at each object. [`walk`] calls `directory` for the start directory
/// and for every directory it opens, and `entry` for every other object; it never descends a
/// symbolic link and never crosses a mount.
pub(crate) trait Visitor {
    fn directory(
        &mut self,
        directory: &OwnedFd,
        status: &libc::stat,
        shown: &str,
    ) -> Result<(), ToolError>;
    fn entry(
        &mut self,
        parent: &OwnedFd,
        name: &CStr,
        status: &libc::stat,
        shown: &str,
    ) -> Result<(), ToolError>;
}

/// Walks the tree below `start` ([`Visitor`]).
pub(crate) fn walk(
    start: &OwnedFd,
    shown: &str,
    visitor: &mut dyn Visitor,
) -> Result<(), ToolError> {
    let status = stat_fd(start).map_err(|error| fs_error(error, shown))?;
    visitor.directory(start, &status, shown)?;
    walk_below(start, shown, visitor, 0)
}

fn walk_below(
    directory: &OwnedFd,
    shown: &str,
    visitor: &mut dyn Visitor,
    depth: usize,
) -> Result<(), ToolError> {
    if depth >= MAX_DEPTH {
        return Err(ToolError::new(
            exit::BOUND,
            format!(
                "{shown} is more than {MAX_DEPTH} directories deep; the image cannot be used. Use an image with a shallower tree there, or choose another image"
            ),
        ));
    }
    for name in read_names(directory, shown)? {
        let child = joined(if shown == "/" { "" } else { shown }, name.as_bytes());
        let status = match stat_at(directory, &name) {
            Ok(status) => status,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(error) => return Err(fs_error(error, &child)),
        };
        if status.st_mode & libc::S_IFMT == libc::S_IFDIR {
            let opened = open_child_directory(directory, &name, &status, &child)?;
            visitor.directory(&opened, &status, &child)?;
            walk_below(&opened, &child, visitor, depth + 1)?;
        } else {
            visitor.entry(directory, &name, &status, &child)?;
        }
    }
    Ok(())
}

/// The base walk: removes every character and block device, gives every other object to the
/// workload identity and every directory owner write permission.
struct Reown;

impl Visitor for Reown {
    fn directory(
        &mut self,
        directory: &OwnedFd,
        status: &libc::stat,
        shown: &str,
    ) -> Result<(), ToolError> {
        // SAFETY: valid descriptor; plain ids and mode.
        let failed = unsafe {
            libc::fchown(directory.as_raw_fd(), WORKLOAD_ID, WORKLOAD_ID) != 0
                || libc::fchmod(directory.as_raw_fd(), (status.st_mode & 0o7777) | 0o200) != 0
        };
        if failed {
            return Err(fs_error(io::Error::last_os_error(), shown));
        }
        Ok(())
    }

    fn entry(
        &mut self,
        parent: &OwnedFd,
        name: &CStr,
        status: &libc::stat,
        shown: &str,
    ) -> Result<(), ToolError> {
        let format = status.st_mode & libc::S_IFMT;
        // SAFETY: valid descriptor and NUL-terminated single-component name; neither call
        // follows a symbolic link.
        let failed = unsafe {
            if format == libc::S_IFCHR || format == libc::S_IFBLK {
                libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) != 0
            } else {
                libc::fchownat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    WORKLOAD_ID,
                    WORKLOAD_ID,
                    libc::AT_SYMLINK_NOFOLLOW,
                ) != 0
            }
        };
        if failed {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(fs_error(error, shown));
            }
        }
        Ok(())
    }
}

fn prepare_base(root: &OwnedFd) -> Result<(), ToolError> {
    for path in NEEDED {
        need_path(root, path, false)?;
    }
    let run = need_path(root, "run", false)?;
    remove_entry(&run, c"initctl", "/run/initctl", 1)?;
    // procfs and sysfs are Ginux-owned, on-demand object models. Clear any materialized
    // nodes, retaining only the mount points.
    clear_directory(&need_path(root, "proc", false)?, "/proc", 1)?;
    clear_directory(&need_path(root, "sys", false)?, "/sys", 1)?;
    // Every character and block device goes (the tar unpack makes the ones an image carries
    // when it runs as root); everything else is given to the workload identity.
    walk(root, "/", &mut Reown)?;
    let dev = need_path(root, "dev", false)?;
    for (name, major, minor, mode) in DEVICES {
        make_device(&dev, name, major, minor, mode)?;
    }
    let etc = need_path(root, "etc", false)?;
    // O_NONBLOCK|O_NOCTTY: a FIFO or terminal planted there neither blocks nor attaches; the
    // type check below leaves anything but a regular file alone, a symbolic link included
    // (openat2 refuses it with ELOOP).
    match openat2(
        etc.as_raw_fd(),
        c"shadow",
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
    ) {
        Ok(shadow) => {
            let status = stat_fd(&shadow).map_err(|error| fs_error(error, "/etc/shadow"))?;
            if status.st_mode & libc::S_IFMT == libc::S_IFREG {
                // SAFETY: valid descriptor of the regular file just opened.
                if unsafe { libc::fchmod(shadow.as_raw_fd(), 0o600) } != 0 {
                    return Err(fs_error(io::Error::last_os_error(), "/etc/shadow"));
                }
            }
        }
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ELOOP)) => {}
        Err(error) => return Err(fs_error(error, "/etc/shadow")),
    }
    Ok(())
}

/// Makes the character device `name` in `dev`, replacing whatever non-directory is there.
fn make_device(
    dev: &OwnedFd,
    name: &str,
    major: u32,
    minor: u32,
    mode: u32,
) -> Result<(), ToolError> {
    let shown = format!("/dev/{name}");
    let c = c_name(name.as_bytes(), &shown)?;
    match stat_at(dev, &c) {
        Ok(status) if status.st_mode & libc::S_IFMT == libc::S_IFDIR => {
            return Err(ToolError::new(
                exit::INVALID,
                format!(
                    "the image has a directory at {shown} where a device node is needed; the image cannot be used. Use an image with a plain file or device there (or nothing), or choose another image"
                ),
            ));
        }
        Ok(_) => {
            // SAFETY: valid descriptor and single-component name; unlinkat never follows.
            if unsafe { libc::unlinkat(dev.as_raw_fd(), c.as_ptr(), 0) } != 0 {
                return Err(fs_error(io::Error::last_os_error(), &shown));
            }
        }
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
        Err(error) => return Err(fs_error(error, &shown)),
    }
    // SAFETY: valid descriptor, single-component name; the umask is 0, so the mode is exact.
    let failed = unsafe {
        libc::mknodat(
            dev.as_raw_fd(),
            c.as_ptr(),
            libc::S_IFCHR | mode,
            libc::makedev(major, minor),
        ) != 0
            || libc::fchownat(
                dev.as_raw_fd(),
                c.as_ptr(),
                WORKLOAD_ID,
                WORKLOAD_ID,
                libc::AT_SYMLINK_NOFOLLOW,
            ) != 0
    };
    if failed {
        return Err(fs_error(io::Error::last_os_error(), &shown));
    }
    Ok(())
}

fn prepare_instance(root: &OwnedFd, request: &Request) -> Result<(), ToolError> {
    let resolv = match &request.resolv {
        Some(path) => read_host_file(path, MAX_RESOLV, "--resolv")?,
        None => Vec::new(),
    };
    write_file(root, "etc", "resolv.conf", &resolv, 0o644)?;
    if let Some(path) = &request.allocator {
        let library = read_host_file(path, MAX_ALLOCATOR, "--allocator")?;
        write_file(
            root,
            "usr/lib64/ginux",
            "libginux_allocator.so",
            &library,
            0o755,
        )?;
    }
    Ok(())
}

/// A host file the caller names (root's own choice of path), read whole.
fn read_host_file(path: &Path, limit: u64, option: &str) -> Result<Vec<u8>, ToolError> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|error| {
            ToolError::new(
                exit::NOT_FOUND,
                format!(
                    "{option} {}: {error}. Fix or replace {} (it must be a readable file), or leave {option} out",
                    path.display(),
                    path.display()
                ),
            )
        })?;
    if bytes.len() as u64 > limit {
        return Err(ToolError::new(
            exit::INVALID,
            format!(
                "{option} {} is larger than {limit} bytes. Fix {} (or name a smaller file with {option})",
                path.display(),
                path.display()
            ),
        ));
    }
    Ok(bytes)
}

/// Writes `name` in directory `path` below `root`: whatever is at the name goes first
/// (`unlinkat`), then the file is created with `O_CREAT|O_EXCL|O_NOFOLLOW`, written, and
/// given to the workload identity at `mode`, all through its new descriptor.
fn write_file(
    root: &OwnedFd,
    path: &str,
    name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), ToolError> {
    let directory = need_path(root, path, true)?;
    let shown = format!("/{path}/{name}");
    let c = c_name(name.as_bytes(), &shown)?;
    // SAFETY: valid descriptor and single-component name; unlinkat never follows a link.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), c.as_ptr(), 0) } != 0 {
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ENOENT) => {}
            Some(libc::EISDIR | libc::EPERM) => {
                return Err(ToolError::new(
                    exit::INVALID,
                    format!(
                        "the image has a directory at {shown} where a file is needed; the image cannot be used. Use an image with a plain file there (or nothing), or choose another image"
                    ),
                ));
            }
            _ => return Err(fs_error(error, &shown)),
        }
    }
    let fd = openat2(
        directory.as_raw_fd(),
        &c,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOCTTY,
    )
    .map_err(|error| fs_error(error, &shown))?;
    let mut file = File::from(fd);
    file.write_all(bytes)
        .map_err(|error| fs_error(error, &shown))?;
    // SAFETY: valid descriptor of the file just created; owner first, since a change of owner
    // clears set-id bits, then the exact mode.
    let failed = unsafe {
        libc::fchown(file.as_raw_fd(), WORKLOAD_ID, WORKLOAD_ID) != 0
            || libc::fchmod(file.as_raw_fd(), mode) != 0
    };
    if failed {
        return Err(fs_error(io::Error::last_os_error(), &shown));
    }
    Ok(())
}
