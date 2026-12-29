//! Connect via the held O_PATH inode, never by reopening its ambient pathname,
//! and verify peer UID via SO_PEERCRED.
use crate::Result;
use gatehouse_runtime_protocol::lifecycle::wire::EngineBinding as Config;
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

pub(crate) struct SocketIdentity {
    ambient_path: PathBuf,
    connect_path: PathBuf,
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

impl SocketIdentity {
    pub fn verify(config: &Config) -> Result<Self> {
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
        let connect_path = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
        Ok(Self {
            ambient_path,
            connect_path,
            held,
            uid: config.socket_uid,
            principal: config.principal_uid,
            identity,
        })
    }

    pub fn revalidate(&self) -> Result<()> {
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

    pub fn matches_config(&self, config: &Config) -> bool {
        self.ambient_path.as_os_str() == std::ffi::OsStr::new(&config.socket_path)
            && self.uid == config.socket_uid
            && self.principal == config.principal_uid
    }

    pub fn path(&self) -> &Path {
        &self.connect_path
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
