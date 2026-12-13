//! Observe one process on rooted Android arm64 with a 250 ms polling window.
//! With the NDK linker and `ANDROID_SERIAL` set as in the README, replace 1234
//! with the process leader's PID. The Cargo runner only accepts test binaries.
//!
//! ```sh
//! cargo build --locked --offline --target aarch64-linux-android --example observe-process
//! dir=$(adb shell mktemp -d /data/local/tmp/voir-example.XXXXXXXX) || exit 1
//! adb push target/aarch64-linux-android/debug/examples/observe-process "$dir/observe-process"
//! adb shell "chmod 700 $dir/observe-process && su -c '$dir/observe-process 1234'"
//! adb shell "rm -f $dir/observe-process && rmdir $dir"
//! ```
//!
//! The default queue holds 4096 records. A busy target can exceed that limit
//! before stop and fail the capture. Times are kernel-monotonic nanoseconds
//! in `[start_ns, end_ns)`. Provisional intervals describe the last known state.
//! Missing or unknown time, including an empty snapshot, cannot establish idleness.

use std::{env, error::Error, ffi::OsString, process::ExitCode};
use voir::Target;

fn main() -> ExitCode {
    match parse_target(env::args_os().skip(1)).and_then(observe) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("observe-process: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse_target(mut args: impl Iterator<Item = OsString>) -> Result<Target, Box<dyn Error>> {
    let (Some(pid), None) = (args.next(), args.next()) else {
        return Err("usage: observe-process <pid>".into());
    };
    let pid = pid.to_str().ok_or("expected a numeric PID")?.parse()?;
    Ok(Target::process(pid)?)
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
fn observe(target: Target) -> Result<(), Box<dyn Error>> {
    use std::{
        io::{self, Write},
        num::NonZeroUsize,
        time::{Duration, Instant},
    };
    use voir::{Session, SessionConfig};

    const BUDGET: NonZeroUsize = NonZeroUsize::new(64).unwrap();
    // Keep all records queued until clean stop. Instant only bounds the wait.
    const WATERMARK_NS: u64 = 0;
    let mut session = Session::open(SessionConfig::new(target))?;
    let deadline = Instant::now() + Duration::from_millis(250);
    let mut records = 0;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let turn = session.poll(remaining, WATERMARK_NS, BUDGET)?;
        records += turn.records_delivered();
    }

    session.stop()?;
    loop {
        let turn = session.try_drain(WATERMARK_NS, BUDGET)?;
        records += turn.records_delivered();
        if turn.finalized() && !turn.capture_budget_exhausted() && !turn.stream_pending() {
            break;
        }
    }
    let intervals = session.snapshot(0..u64::MAX)?;
    session.close()?;

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "pid={} records={records} retained_intervals={} coverage=partial",
        target.pid(),
        intervals.len()
    )?;
    for interval in intervals {
        let key = interval.key();
        writeln!(
            out,
            "epoch={} tid={} incarnation={} start_ns={} end_ns={} state={:?} provisional={}",
            key.session_epoch(),
            key.tid(),
            key.incarnation(),
            interval.start_ns(),
            interval.end_ns(),
            interval.state(),
            interval.is_provisional()
        )?;
    }
    Ok(())
}

#[cfg(not(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
)))]
fn observe(_: Target) -> Result<(), Box<dyn Error>> {
    Err("requires Android arm64 with the ebpf feature".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_one_positive_pid() {
        let target = parse_target([OsString::from("1234")].into_iter()).unwrap();
        assert_eq!(target.pid(), 1234);
    }

    #[test]
    fn rejects_missing_extra_and_invalid_arguments() {
        for args in [
            &[][..],
            &["1", "2"],
            &["abc"],
            &["0"],
            &["-1"],
            &["2147483648"],
        ] {
            assert!(
                parse_target(args.iter().map(OsString::from)).is_err(),
                "{args:?}"
            );
        }
    }
}
