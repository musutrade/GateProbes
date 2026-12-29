//! Connect via the held O_PATH inode, never by reopening its ambient pathname,
//! and verify peer UID via SO_PEERCRED.
use crate::Result;
use gatehouse_runtime_protocol::{
    lifecycle::wire::EngineBinding, lifecycle_v2::protected_context::ProtectedContext,
};
use std::{
    ffi::CString,
    fs::{self, File},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
    },
    path::{Path, PathBuf},
};

const REJECTED: &str = "runtime local identity rejected";

#[derive(Debug, PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
    size: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}

impl Identity {
    fn of(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            nlink: m.nlink(),
            size: m.size(),
            mtime: m.mtime(),
            mtime_ns: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_ns: m.ctime_nsec(),
        }
    }
}

struct HeldSocket {
    ambient_path: PathBuf,
    held: File,
    uid: u32,
    principal: u32,
    identity: Identity,
}

fn check_ancestors(path: &Path, principal: u32) -> Result<()> {
    if principal != unsafe { libc::geteuid() }
        || !path.is_absolute()
        || fs::canonicalize(path).map_err(|_| REJECTED)? != path
    {
        return Err(REJECTED);
    }
    for parent in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent).map_err(|_| REJECTED)?;
        if !metadata.is_dir()
            || ![0, principal].contains(&metadata.uid())
            || metadata.mode() & 0o022 != 0
        {
            return Err(REJECTED);
        }
    }
    Ok(())
}

fn open_socket_handle(path: &Path) -> Result<File> {
    let raw_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| REJECTED)?;
    // musl O_ACCMODE includes O_PATH; open directly to retain atomic O_PATH/O_NOFOLLOW/O_CLOEXEC.
    let fd = unsafe {
        libc::open(
            raw_path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(REJECTED);
    }
    // SAFETY: open returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn observe(path: &Path, uid: u32, principal: u32) -> Result<Identity> {
    check_ancestors(path, principal)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| REJECTED)?;
    if !metadata.file_type().is_socket() || metadata.uid() != uid {
        return Err(REJECTED);
    }
    Ok(Identity::of(&metadata))
}

impl HeldSocket {
    fn verify(config: &EngineBinding) -> Result<Self> {
        let ambient_path = PathBuf::from(&config.socket_path);
        check_ancestors(&ambient_path, config.principal_uid)?;
        let held = open_socket_handle(&ambient_path)?;
        let held_meta = held.metadata().map_err(|_| REJECTED)?;
        if !held_meta.file_type().is_socket() || held_meta.uid() != config.socket_uid {
            return Err(REJECTED);
        }
        let identity = Identity::of(&held_meta);
        if observe(&ambient_path, config.socket_uid, config.principal_uid)? != identity {
            return Err(REJECTED);
        }
        Ok(Self {
            ambient_path,
            held,
            uid: config.socket_uid,
            principal: config.principal_uid,
            identity,
        })
    }

    fn revalidate(&self) -> Result<()> {
        let held_meta = self
            .held
            .metadata()
            .map_err(|_| "runtime local identity changed")?;
        if Identity::of(&held_meta) != self.identity
            || observe(&self.ambient_path, self.uid, self.principal)? != self.identity
        {
            return Err("runtime local identity changed");
        }
        Ok(())
    }

    fn matches_binding(&self, config: &EngineBinding) -> bool {
        self.ambient_path.as_os_str() == std::ffi::OsStr::new(&config.socket_path)
            && self.uid == config.socket_uid
            && self.principal == config.principal_uid
    }
}

enum Backing<'a> {
    Protected(&'a ProtectedContext),
    Held(HeldSocket),
}

pub(crate) struct SocketIdentity<'a> {
    backing: Backing<'a>,
    path: PathBuf,
    uid: u32,
}

impl<'a> SocketIdentity<'a> {
    pub fn verify(context: &'a ProtectedContext) -> Result<Self> {
        let fd = context.socket_file()?.as_raw_fd();
        let uid = context.snapshot()?.0.observation.socket.uid;
        Ok(Self {
            backing: Backing::Protected(context),
            path: PathBuf::from(format!("/proc/self/fd/{fd}")),
            uid,
        })
    }

    pub fn verify_binding(config: &EngineBinding) -> Result<SocketIdentity<'static>> {
        let held = HeldSocket::verify(config)?;
        let path = PathBuf::from(format!("/proc/self/fd/{}", held.held.as_raw_fd()));
        Ok(SocketIdentity {
            backing: Backing::Held(held),
            path,
            uid: config.socket_uid,
        })
    }

    pub fn matches_binding(&self, config: &EngineBinding) -> bool {
        matches!(&self.backing, Backing::Held(held) if held.matches_binding(config))
    }

    pub fn revalidate(&self) -> Result<()> {
        match &self.backing {
            Backing::Protected(context) => context.revalidate(),
            Backing::Held(held) => held.revalidate(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn check_peer(&self, fd: i32) -> Result<()> {
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut size,
            )
        };
        if rc != 0
            || size as usize != std::mem::size_of_val(&peer)
            || peer.uid != self.uid
            || peer.pid <= 0
        {
            return Err("native Unix peer uid rejected");
        }
        self.revalidate()
    }
}
