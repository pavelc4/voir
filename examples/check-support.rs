//! Report scheduler support for one process.
//! Run `cargo run --example check-support -- <pid>` on a host to inspect the
//! platform failure stage. Run the example as root on Android arm64 to check
//! the collector's attachment support.

use std::{env, error::Error, ffi::OsString, process::ExitCode};
use voir::{Collector, SessionConfig, Target, check_support, support::SupportStatus};

fn main() -> ExitCode {
    match parse_target(env::args_os().skip(1)).map(report_scheduler_support) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("check-support: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse_target(mut args: impl Iterator<Item = OsString>) -> Result<Target, Box<dyn Error>> {
    let (Some(pid), None) = (args.next(), args.next()) else {
        return Err("usage: check-support <pid>".into());
    };
    let pid = pid.to_str().ok_or("expected a numeric PID")?.parse()?;
    Ok(Target::process(pid)?)
}

fn report_scheduler_support(target: Target) {
    let config = SessionConfig::new(target);
    let report = check_support(&config);
    match report.collector(Collector::Scheduler) {
        SupportStatus::Available(scope) => println!("scheduler=available scope={scope:?}"),
        SupportStatus::Unavailable(error) => println!(
            "scheduler=unavailable stage={:?} error={error}",
            error.stage()
        ),
        status => println!("scheduler={status:?}"),
    }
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
