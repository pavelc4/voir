use std::{error::Error as _, io};

use super::*;
use crate::error::BackendError;

#[test]
fn failed_checks_keep_the_exact_operation_and_original_source() {
    for stage in [
        CheckStage::ReadSwitchFormat,
        CheckStage::LoadObject,
        CheckStage::Configure("TARGET_TGID"),
        CheckStage::LoadProgram("voir_sched_exit"),
        CheckStage::Ring,
        CheckStage::Attach("sched_waking"),
        CheckStage::Detach("voir_sched_switch"),
    ] {
        let original = io::Error::from_raw_os_error(13);
        let kind = original.kind();
        let error = SupportError(BackendError::new(stage, original));
        assert_eq!(error.stage(), stage);
        let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.raw_os_error(), Some(13));
        assert_eq!(source.kind(), kind);
        assert!(error.to_string().contains(&format!("{stage:?}")));
        assert!(error.to_string().contains(&source.to_string()));
    }
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod android {
    use super::*;
    use crate::backend::probe_tests::{descriptors, ring_mappings};
    use crate::{Collector, SessionConfig, Target};
    use std::{error::Error, os::unix::process::CommandExt, process::Command};

    fn config() -> Result<SessionConfig, Box<dyn Error>> {
        Ok(SessionConfig::new(Target::process(i32::try_from(
            std::process::id(),
        )?)?))
    }

    #[test]
    fn repeated_public_checks_release_all_descriptors_and_ring_mappings()
    -> Result<(), Box<dyn Error>> {
        let baseline = descriptors()?;
        let mappings = ring_mappings()?;
        let config = config()?.with_max_threads(1)?;
        for _ in 0..3 {
            let report = check_support(&config);
            assert_eq!(report.config(), &config);
            assert!(
                matches!(
                    report.collector(Collector::Scheduler),
                    SupportStatus::Available(CheckScope::Attachment)
                ),
                "{report:?}"
            );
            assert_eq!(descriptors()?, baseline);
            assert_eq!(ring_mappings()?, mappings);
        }
        Ok(())
    }

    #[test]
    fn a_dead_target_reports_the_failed_proc_operation_and_source() -> Result<(), Box<dyn Error>> {
        let baseline = descriptors()?;
        let mappings = ring_mappings()?;
        let mut child = Command::new("/system/bin/sleep").arg("30").spawn()?;
        let pid = i32::try_from(child.id())?;
        child.kill()?;
        child.wait()?;
        let report = check_support(&SessionConfig::new(Target::process(pid)?));
        let SupportStatus::Unavailable(error) = report.collector(Collector::Scheduler) else {
            panic!("dead process was available: {report:?}");
        };
        assert_eq!(error.stage(), CheckStage::OpenTarget);
        let mut source = error.source();
        let mut found_not_found = false;
        while let Some(error) = source {
            found_not_found |= error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::NotFound);
            source = error.source();
        }
        assert!(found_not_found, "{report:?}");
        assert_eq!(descriptors()?, baseline);
        assert_eq!(ring_mappings()?, mappings);
        Ok(())
    }

    #[test]
    fn permission_denial_is_reported_from_an_unprivileged_child() -> Result<(), Box<dyn Error>> {
        if std::env::var_os("VOIR_SUPPORT_DENIAL_CHILD").is_some() {
            let identity = Command::new("/system/bin/id").arg("-u").output()?;
            assert!(identity.status.success());
            assert_eq!(String::from_utf8(identity.stdout)?.trim(), "2000");
            let report = check_support(&config()?);
            let SupportStatus::Unavailable(error) = report.collector(Collector::Scheduler) else {
                panic!("unprivileged attachment unexpectedly worked: {report:?}");
            };
            assert!(!matches!(
                error.stage(),
                CheckStage::Backend | CheckStage::Platform
            ));
            let mut source = error.source();
            let mut permission_denied = false;
            while let Some(error) = source {
                permission_denied |= error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
                source = error.source();
            }
            assert!(permission_denied, "{report:?}");
            println!(
                "support denial: verified_uid=2000, stage={:?}, error={error}",
                error.stage()
            );
            return Ok(());
        }
        let output = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "support::tests::android::permission_denial_is_reported_from_an_unprivileged_child",
                "--nocapture",
            ])
            .env("VOIR_SUPPORT_DENIAL_CHILD", "1")
            .uid(2000)
            .gid(2000)
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "{stdout}"
        );
        let evidence = stdout
            .lines()
            .find(|line| line.starts_with("support denial:"))
            .ok_or("missing child credential/error evidence")?;
        println!("{evidence}");
        println!("support denial child: tests=1, exit={}", output.status);
        Ok(())
    }
}
