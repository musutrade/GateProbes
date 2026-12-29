#![cfg(target_os = "linux")]
use gatehouse_runtime_protocol::lifecycle_v2::{
    capture_wire::*, observation::ExpectedContext, plan_record::PlanInputs, profile::*,
    protected_context::ProtectedContext,
};
use serde_json::json;
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixListener,
            process::CommandExt,
        },
    },
    process::{Command, Stdio},
    time::{Duration, Instant},
};
fn run(case: u8) {
    let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("p.sock");
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let m = fs::metadata(&path).unwrap();
    let uid = unsafe { libc::geteuid() };
    let value = json!({"operator_epoch":"a".repeat(32),"principal_uid":uid,"observation":{"engine":"podman","api_surface":"libpod","selected_api":"6.1.4","server_version":"6.1.4","hostname":"fixture","rootless":uid!=0,"graph_root":"/var/lib/containers/storage","run_root":"/run/containers/storage","remote_socket":null,"socket":{"path":path,"device":m.dev(),"inode":m.ino(),"uid":m.uid(),"mode":m.mode()}}});
    let context: ExpectedContext = serde_json::from_value(value).unwrap();
    let inner = serde_json::to_string(&context).unwrap();
    let bytes = format!("{{\"schema\":\"gate-runtime/podman-context-v1\",\"context\":{inner}}}");
    let config_path = dir.path().join("context.json");
    fs::write(&config_path, bytes).unwrap();
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
    let held = ProtectedContext::load_versioned(&config_path).unwrap();
    let identity = SlotIdentity {
        profile: Profile {
            protocol: PROTOCOL.into(),
            product: PRODUCT.into(),
            version: VERSION.into(),
            engine: "podman".into(),
        },
        installation_sha256: "a".repeat(64),
        config_sha256: held.config_sha256().unwrap(),
        executable_sha256: "c".repeat(64),
    };
    let request = CaptureRequest {
        schema: "gate-runtime/podman-capture-v1".into(),
        profile: identity.profile.clone(),
        invocation: "1".repeat(32),
        image_id: "b".repeat(64),
        inputs: PlanInputs {
            name: "fixture".into(),
            labels: [("owner".into(), "fixture".into())].into(),
            port: None,
        },
        timeout_ms: if case >= 4 { 3000 } else { 1500 },
    };
    let expected = CaptureExpected::bind(
        &request,
        &identity,
        "d".repeat(64),
        config_path.to_str().unwrap().into(),
    )
    .unwrap();
    let expected_file = expected_file(&expected.encode(&request).unwrap(), case);
    let config = File::open(&config_path).unwrap();
    let cfd = unsafe { libc::fcntl(config.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    let efd = unsafe { libc::fcntl(expected_file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    assert!(cfd >= 10 && efd >= 10);
    let child_config = unsafe { File::from_raw_fd(cfd) };
    let child_expected = unsafe { File::from_raw_fd(efd) };
    let mut child = spawn_child(case, cfd, efd);
    drop(child_config);
    drop(child_expected);
    let signal = if case.is_multiple_of(2) {
        libc::SIGTERM
    } else {
        libc::SIGINT
    };
    prepare_input(&mut child, &request, case);
    let (connections, signalled) = supervise(&listener, &mut child, case, uid, signal);
    let output = child.wait_with_output().unwrap();
    assert!(output.stderr.is_empty());
    verify_output(
        case,
        output,
        connections,
        signalled,
        (&request, &expected, &held),
        dir.path(),
    );
}
fn expected_file(eb: &[u8], case: u8) -> File {
    let fd = unsafe {
        libc::memfd_create(
            c"expected".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    assert!(fd >= 0);
    let mut expected_file = unsafe { File::from_raw_fd(fd) };
    assert_eq!(unsafe { libc::fchmod(fd, 0o600) }, 0);
    expected_file.write_all(eb).unwrap();
    if case != 1 {
        assert_eq!(
            unsafe {
                libc::fcntl(
                    fd,
                    libc::F_ADD_SEALS,
                    libc::F_SEAL_WRITE
                        | libc::F_SEAL_GROW
                        | libc::F_SEAL_SHRINK
                        | libc::F_SEAL_SEAL,
                )
            },
            0
        );
    }
    expected_file
}

fn close_extra_fds(keep_fd5: bool) {
    let first = if keep_fd5 { 6 } else { 5 };
    let rc = unsafe { libc::syscall(libc::SYS_close_range, first as u32, u32::MAX, 0u32) };
    if rc != 0 {
        for fd in first..1024 {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

fn prepare_input(child: &mut std::process::Child, request: &CaptureRequest, case: u8) {
    let mut raw = request.encode().unwrap();
    if case == 3 {
        raw[0] = b'!';
    }
    if case == 12 {
        raw = br#"{"schema":"other","schema":"gate-runtime/podman-capture-v1"}"#.to_vec();
    }
    if (8..=10).contains(&case) {
        assert!(
            unsafe {
                libc::fcntl(
                    child.stdout.as_ref().unwrap().as_raw_fd(),
                    libc::F_SETPIPE_SZ,
                    4096,
                )
            } > 0
        );
    }
    // Missing fd4 and extra fd5 must fail before stdin is consumed. Keep writer
    // open and send nothing so the test never races BrokenPipe on write_all.
    if !matches!(case, 2 | 4 | 5 | 11) {
        child.stdin.take().unwrap().write_all(&raw).unwrap();
    }
}

fn spawn_child(case: u8, cfd: i32, efd: i32) -> std::process::Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateprobes-podman-lifecycle"));
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(cfd, 3) < 0 || libc::dup2(efd, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if case == 2 {
                libc::close(4);
            }
            if case == 11 && libc::dup2(cfd, 5) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            close_extra_fds(case == 11);
            Ok(())
        });
    }
    cmd.spawn().unwrap()
}

fn read_request(stream: &mut std::os::unix::net::UnixStream, connections: usize) {
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut header = vec![];
    while !header.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        stream.read_exact(&mut b).unwrap();
        header.push(b[0]);
        assert!(header.len() < 16384);
    }
    let route = if connections == 2 {
        format!("/v6.1.4/libpod/images/{}/json", "b".repeat(64))
    } else {
        "/v6.1.4/libpod/info".into()
    };
    assert!(String::from_utf8(header)
        .unwrap()
        .starts_with(&format!("GET {route} HTTP/1.1\r\n")));
}
fn respond(stream: &mut std::os::unix::net::UnixStream, connections: usize, case: u8, uid: u32) {
    let body=if connections==2 {
                    if case>=8 {
                        let labels:std::collections::BTreeMap<String,String>=(0..16).map(|i|(format!("label{i}"),"x".repeat(1024))).collect();
                        json!({"Id":"b".repeat(64),"Labels":labels,"Config":{"Labels":labels}})
                    } else { json!({"Id":"b".repeat(64),"Config":{}}) }
                } else {json!({"host":{"hostname":"fixture","security":{"rootless":uid!=0}},"store":{"graphRoot":"/var/lib/containers/storage","runRoot":"/run/containers/storage"},"version":{"APIVersion":"6.1.4","Version":"6.1.4"}})}.to_string();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
    .unwrap();
}
fn signal_stdin(child: &mut std::process::Child, signal: i32) -> bool {
    let fdinfo = fs::read_to_string(format!("/proc/{}/fdinfo/0", child.id())).unwrap();
    let flags = fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("flags:\t"))
        .map(|v| u32::from_str_radix(v, 8).unwrap())
        .unwrap();
    if flags & libc::O_NONBLOCK as u32 != 0 {
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        return true;
    }
    false
}
fn signal_output(child: &mut std::process::Child, signal: i32) -> bool {
    let fd = child.stdout.as_ref().unwrap().as_raw_fd();
    let capacity = unsafe { libc::fcntl(fd, libc::F_GETPIPE_SZ) };
    let mut available = 0;
    assert_eq!(
        unsafe { libc::ioctl(fd, libc::FIONREAD, &mut available) },
        0
    );
    if available >= capacity {
        assert!(child.try_wait().unwrap().is_none());
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        return true;
    }
    false
}
fn supervise(
    listener: &UnixListener,
    child: &mut std::process::Child,
    case: u8,
    uid: u32,
    signal: i32,
) -> (usize, bool) {
    let mut connections = 0;
    let mut signalled = false;
    let mut retained_streams = Vec::new();
    let limit = Instant::now() + Duration::from_secs(4);
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                connections += 1;
                read_request(&mut stream, connections);
                if (6..=7).contains(&case) {
                    assert_eq!(connections, 1);
                    assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
                    signalled = true;
                    // Keep the peer open: cancellation, not EOF, must stop the child.
                    retained_streams.push(stream);
                    continue;
                }
                respond(&mut stream, connections, case, uid);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("{e}"),
        }
        if !signalled && (4..=5).contains(&case) {
            signalled = signal_stdin(child, signal);
        }
        if !signalled && (8..=9).contains(&case) && connections == 3 {
            signalled = signal_output(child, signal);
        }
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() > limit {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("entry exceeded bound");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    (connections, signalled)
}
type Binding<'a> = (
    &'a CaptureRequest,
    &'a CaptureExpected,
    &'a ProtectedContext,
);
fn verify_output(
    case: u8,
    output: std::process::Output,
    connections: usize,
    signalled: bool,
    binding: Binding<'_>,
    dir: &std::path::Path,
) {
    let (request, expected, held) = binding;
    if case == 0 {
        assert!(output.status.success());
        assert_eq!(connections, 3);
        let record = decode_response(&output.stdout, request, expected, held).unwrap();
        let evidence = dir.join("record");
        record.create_new(&evidence, held).unwrap();
        assert!(!record.installation_verified());
    } else if !(4..11).contains(&case) {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(connections, 0);
    } else {
        assert_signal_result(
            case,
            &output,
            connections,
            signalled,
            (request, expected, held),
        );
    }
}
fn assert_signal_result(
    case: u8,
    output: &std::process::Output,
    connections: usize,
    signalled: bool,
    binding: Binding<'_>,
) {
    assert_eq!(output.status.code(), Some(1)); // handler exits; not signal death
    if case < 10 {
        assert!(signalled);
    }
    assert_eq!(
        connections,
        match case {
            4..=5 => 0,
            6..=7 => 1,
            _ => 3,
        }
    );
    assert_signal_stdout(case, output, binding);
}

fn assert_signal_stdout(case: u8, output: &std::process::Output, binding: Binding<'_>) {
    let (request, expected, held) = binding;
    if case < 8 {
        assert!(output.stdout.is_empty());
    } else {
        assert!(!output.stdout.is_empty());
        assert!(output.stdout.len() <= 4096);
        assert!(decode_response(&output.stdout, request, expected, held).is_err());
    }
}

#[test]
fn native_fd_capture_positive() {
    run(0);
}
#[test]
fn native_fd_refusals_zero_connect() {
    for case in 1..4 {
        run(case);
    }
}

#[test]
fn actual_adapter_signals_during_stdin_capture_and_full_output() {
    for case in 4..10 {
        run(case);
    }
}
#[test]
fn actual_adapter_blocked_output_below_cap_expires() {
    run(10);
}
#[test]
fn unexpected_inherited_fd_and_duplicate_dispatch_json_zero_connect() {
    run(11);
    run(12);
}
