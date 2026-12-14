use super::*;
use std::{
    ffi::{c_int, c_void},
    process::Command,
    ptr,
};

const CHILD: &str = "VOIR_RESOURCE_FAILURE_CHILD";
const TEST: &str =
    "backend::capture::tests::resources::resource_failures_keep_sources_and_release_resources";
const NOFILE: c_int = 7;
const ADDRESS_SPACE: c_int = 9;

#[derive(Clone, Copy)]
#[repr(C)]
struct Rlimit {
    current: u64,
    maximum: u64,
}

unsafe extern "C" {
    fn getrlimit(resource: c_int, limit: *mut Rlimit) -> c_int;
    fn setrlimit(resource: c_int, limit: *const Rlimit) -> c_int;
    fn mmap(
        address: *mut c_void,
        length: usize,
        protection: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, length: usize) -> c_int;
}

struct Limit {
    resource: c_int,
    original: Rlimit,
}

impl Limit {
    fn lower(resource: c_int, current: u64) -> io::Result<Self> {
        let mut original = Rlimit {
            current: 0,
            maximum: 0,
        };
        // SAFETY: Android arm64 rlimit has two u64 fields; the output is aligned and writable.
        if unsafe { getrlimit(resource, &raw mut original) } != 0 {
            return Err(io::Error::last_os_error());
        }
        assert!(current < original.current);
        let limit = Rlimit {
            current,
            ..original
        };
        // SAFETY: The initialized rlimit stays alive for the call; setrlimit retains no pointer.
        if unsafe { setrlimit(resource, &raw const limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { resource, original })
    }
}

impl Drop for Limit {
    fn drop(&mut self) {
        // SAFETY: The original arm64 rlimit remains valid; its hard limit has not changed.
        assert_eq!(
            unsafe { setrlimit(self.resource, &raw const self.original) },
            0,
            "restore resource limit: {}",
            io::Error::last_os_error()
        );
    }
}

#[test]
fn resource_failures_keep_sources_and_release_resources() -> Result<(), Box<dyn Error>> {
    if let Some(case) = std::env::var_os(CHILD) {
        let identity = Command::new("/system/bin/id").arg("-u").output()?;
        assert!(identity.status.success());
        let case = case.to_str().ok_or("invalid resource failure case")?;
        assert_eq!(String::from_utf8(identity.stdout)?.trim(), "0");
        match case {
            "map-denied" => injected_map_failure(1)?,
            "map-oom" => injected_map_failure(12)?,
            "map-first" => map_failure(0)?,
            "map-partial" => map_failure(4)?,
            "ring-consumer" => mapping_failure(0)?,
            "ring-producer" => mapping_failure(1)?,
            _ => return Err("unknown resource failure case".into()),
        }
        return Ok(());
    }
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    for case in [
        "map-first",
        "map-partial",
        "ring-consumer",
        "ring-producer",
        "map-denied",
        "map-oom",
    ] {
        let output = Command::new(std::env::current_exe()?)
            .args(["--exact", TEST, "--test-threads=1", "--nocapture"])
            .env(CHILD, case)
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        assert!(
            output.status.success(),
            "{case}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "{stdout}"
        );
        let evidence = stdout
            .lines()
            .find_map(|line| line.split_once("resource failure:"))
            .map(|(_, evidence)| evidence)
            .ok_or("missing child resource failure evidence")?;
        println!(
            "{case}: resource failure:{evidence}, tests=1, exit={}",
            output.status
        );
        if matches!(case, "map-denied" | "map-oom") {
            drop(load_object(crate::backend::PROBE_OBJECT, 4096)?);
        }
        assert_eq!(descriptors()?, baseline);
        assert_eq!(ring_mappings()?, mappings);
    }
    Ok(())
}

fn injected_map_failure(errno: u16) -> Result<(), Box<dyn Error>> {
    // UID 2000 can create maps on some devices. Restrict only this child test thread.
    #[repr(C)]
    struct Instruction(u16, u8, u8, u32);
    #[repr(C)]
    struct Program {
        len: u16,
        filter: *const Instruction,
    }
    unsafe extern "C" {
        fn prctl(option: c_int, ...) -> c_int;
    }
    const PR_SET_NO_NEW_PRIVS: c_int = 38;
    const PR_SET_SECCOMP: c_int = 22;
    const SECCOMP_MODE_FILTER: usize = 2;
    const SYS_BPF: u32 = 280; // Android arm64
    const BPF_MAP_CREATE: u32 = 0;
    let filter = [
        Instruction(0x20, 0, 0, 0), // seccomp_data.nr
        Instruction(0x15, 0, 3, SYS_BPF),
        Instruction(0x20, 0, 0, 16), // low word of args[0]
        Instruction(0x15, 0, 1, BPF_MAP_CREATE),
        Instruction(0x06, 0, 0, 0x0005_0000 | u32::from(errno)), // RET_ERRNO
        Instruction(0x06, 0, 0, 0x7fff_0000),                    // RET_ALLOW
    ];
    let program = Program {
        len: filter.len().try_into()?,
        filter: filter.as_ptr(),
    };
    drop(load_object(crate::backend::PROBE_OBJECT, 4096)?);
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    // SAFETY: prctl takes four word-sized arguments. The kernel copies this C-layout
    // sock_fprog and its initialized instruction array before the call returns.
    unsafe {
        if prctl(PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) != 0
            || prctl(
                PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &raw const program,
                0usize,
                0usize,
            ) != 0
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    let error = load_object(crate::backend::PROBE_OBJECT, 4096)
        .map(drop)
        .expect_err("map creation did not return the injected error");
    assert_eq!(error.operation, Operation::LoadObject);
    let Some(aya::EbpfError::MapError(MapError::CreateError { name, io_error })) =
        error.source().unwrap().downcast_ref::<aya::EbpfError>()
    else {
        panic!("expected map creation error: {error:?}");
    };
    assert_eq!(io_error.raw_os_error(), Some(i32::from(errno)));
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    println!(
        "resource failure: verified_uid=0, stage=LoadObject, map={name}, injected_errno={errno}, cleanup=ok"
    );
    Ok(())
}

fn map_failure(slots: u64) -> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let config = config()?.with_ring_buffer_bytes(4096)?;
    // Warm Aya's lazy feature checks before constraining map creation.
    let bpf = load_object(crate::backend::PROBE_OBJECT, 4096)?;
    assert!(u64::try_from(bpf.maps().count())? > slots);
    drop(bpf);
    let sentinel = fs::File::open("/dev/null")?;
    let limit = Limit::lower(NOFILE, u64::try_from(sentinel.as_raw_fd())? + 1 + slots)?;
    let result = if slots == 0 {
        load_object(crate::backend::PROBE_OBJECT, 4096)
            .map(drop)
            .map_err(crate::support::SupportError)
    } else {
        match crate::check_support(&config).scheduler {
            crate::support::SupportStatus::Unavailable(error) => Err(error),
            _ => Ok(()),
        }
    };
    drop(limit);
    drop(sentinel);
    let error = result.expect_err("map creation exceeded the FD limit");
    assert_eq!(error.stage(), Operation::LoadObject);
    let Some(aya::EbpfError::MapError(MapError::CreateError { name, io_error })) =
        error.source().unwrap().downcast_ref::<aya::EbpfError>()
    else {
        panic!("expected the original map creation error: {error:?}");
    };
    assert_eq!(io_error.raw_os_error(), Some(24));
    assert!(
        error
            .source()
            .unwrap()
            .source()
            .unwrap()
            .source()
            .unwrap()
            .is::<io::Error>()
    );
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    drop(Capture::open(&config, epoch())?);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    println!(
        "resource failure: verified_uid=0, stage={:?}, map={name}, fd_slots={slots}, public_check={}, errno=24, cleanup=ok, recovery=ok",
        error.stage(),
        slots != 0
    );
    Ok(())
}

fn mapping_failure(pages: u64) -> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let config = config()?;
    drop(Capture::prepared(&config, epoch())?);
    let target = target(&config)?;
    let mut bpf = prepare(&config, &target)?;
    let Some(aya::maps::Map::RingBuf(map)) = bpf.map("EVENTS") else {
        panic!("missing production ring map");
    };
    let fd = map.fd().as_fd().as_raw_fd();
    // SAFETY: Bionic's getpagesize takes no arguments and retains no resources.
    let page_size = u64::try_from(unsafe { getpagesize() })?;
    let statm = fs::read_to_string("/proc/self/statm")?;
    let virtual_pages: u64 = statm
        .split_whitespace()
        .next()
        .ok_or("missing VmSize")?
        .parse()?;
    let limit = Limit::lower(ADDRESS_SPACE, (virtual_pages + pages) * page_size)?;
    // SAFETY: This borrows the live ring FD with Aya's consumer flags; no mapped bytes are accessed.
    let consumer = unsafe { mmap(ptr::null_mut(), usize::try_from(page_size)?, 3, 1, fd, 0) };
    let consumer_available = consumer.addr() != usize::MAX;
    if consumer_available {
        // SAFETY: The returned mapping is still owned here, with its original length and no aliases.
        assert_eq!(unsafe { munmap(consumer, usize::try_from(page_size)?) }, 0);
    } else {
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(12));
    }
    let result = map_ring(&mut bpf);
    drop(limit);
    drop(bpf);
    drop(target);
    assert_eq!(consumer_available, pages == 1);
    let error = result
        .err()
        .expect("ring mapping exceeded the address-space limit");
    let error = crate::support::SupportError(error);
    assert_eq!(error.stage(), Operation::Ring);
    let Some(MapError::SyscallError(source)) = error.source().unwrap().downcast_ref::<MapError>()
    else {
        panic!("expected the original mmap error: {error:?}");
    };
    assert_eq!(source.call, "mmap");
    assert_eq!(source.io_error.raw_os_error(), Some(12));
    assert!(error.source().unwrap().source().unwrap().is::<io::Error>());
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    drop(Capture::open(&config, epoch())?);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    println!(
        "resource failure: verified_uid=0, stage={:?}, mmap_headroom_pages={pages}, consumer_available={consumer_available}, errno=12, cleanup=ok, recovery=ok",
        error.stage()
    );
    Ok(())
}
