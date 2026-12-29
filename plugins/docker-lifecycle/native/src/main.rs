//! Installed lifecycle executable: protected fd3/fd4 and exact bounded stdin only.
#[cfg(target_os = "linux")]
fn main() {
    if entry().is_err() {
        std::process::exit(2);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
struct Dir(*mut libc::DIR);

#[cfg(target_os = "linux")]
impl Drop for Dir {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_fd_entry(entry: *const libc::dirent) -> Result<Option<i32>, ()> {
    let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
    if matches!(name, b"." | b"..") {
        return Ok(None);
    }
    std::str::from_utf8(name)
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
        .map(Some)
        .ok_or(())
}

#[cfg(target_os = "linux")]
fn check_inherited_fds() -> Result<(), ()> {
    let raw = unsafe { libc::opendir(c"/proc/self/fd".as_ptr()) };
    if raw.is_null() {
        return Err(());
    }
    let dir = Dir(raw);
    let self_fd = unsafe { libc::dirfd(dir.0) };
    if self_fd < 0 {
        return Err(());
    }
    loop {
        let entry = unsafe { libc::readdir(dir.0) };
        if entry.is_null() {
            return Ok(());
        }
        if let Some(fd) = parse_fd_entry(entry)? {
            if fd != self_fd && !(0..=4).contains(&fd) {
                return Err(());
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn entry() -> Result<(), ()> {
    use std::{
        fs::File,
        io::{Read, Write},
        os::fd::FromRawFd,
        time::Duration,
    };
    if std::env::args_os().count() != 1 {
        return Err(());
    }
    check_inherited_fds()?;
    let mut input = Vec::new();
    std::io::stdin()
        .take(65_537)
        .read_to_end(&mut input)
        .map_err(|_| ())?;
    if input.len() > 65_536 {
        return Err(());
    }
    // Core installs these exact descriptors; validation rejects missing, ordinary
    // or unsealed files before any socket operation. No public paths or env input.
    let duplicate = |source| {
        let fd = unsafe { libc::fcntl(source, libc::F_DUPFD_CLOEXEC, 5) };
        if fd < 0 {
            return Err(());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    };
    let config = duplicate(3)?;
    let expected = duplicate(4)?;
    let response = gateprobes_docker_lifecycle::adapter::execute(
        &config,
        &expected,
        &input,
        Duration::from_secs(30),
        || false,
    )
    .map_err(|_| ())?;
    let value = serde_json::to_value(response).map_err(|_| ())?;
    let bytes = serde_json::to_vec(&value).map_err(|_| ())?;
    if bytes.len() > 65_536 {
        return Err(());
    }
    let mut stdout = std::io::stdout();
    stdout.write_all(&bytes).map_err(|_| ())?;
    stdout.flush().map_err(|_| ())
}
