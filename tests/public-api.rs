use std::error::Error as _;
use std::time::Duration;

use voir::{Error, SessionConfig, Target};

#[test]
fn consumer_can_construct_a_target_and_inspect_its_error() {
    let target = Target::process(123).expect("positive PID is valid");
    assert_eq!(target.pid(), 123);

    let error = Target::process(-1).expect_err("negative PID is invalid");
    assert_eq!(error, Error::InvalidProcessId(-1));
    assert_eq!(
        error.to_string(),
        "invalid process ID -1: expected a positive PID"
    );
    assert!(error.source().is_none());
}

#[test]
fn consumer_can_configure_limits_and_match_validation_errors() {
    let target = Target::process(123).unwrap();
    let config = SessionConfig::new(target)
        .with_max_threads(16)
        .unwrap()
        .with_ring_buffer_bytes(1024 * 1024)
        .unwrap()
        .with_retention(Duration::from_millis(500))
        .unwrap();
    assert_eq!(config.target(), target);
    assert_eq!(config.max_threads(), 16);
    assert_eq!(config.ring_buffer_bytes(), 1024 * 1024);
    assert_eq!(config.retention(), Duration::from_millis(500));

    let cases = [
        (
            config.with_max_threads(0),
            Error::InvalidThreadLimit(0),
            "invalid thread limit 0: expected a positive count",
        ),
        (
            config.with_ring_buffer_bytes(7),
            Error::InvalidRingBufferSize(7),
            "invalid ring buffer size 7: expected a power of two of at least 4096 bytes",
        ),
        (
            config.with_retention(Duration::ZERO),
            Error::InvalidRetention(Duration::ZERO),
            "invalid retention 0ns: expected 1..=18446744073709551615 nanoseconds",
        ),
    ];
    for (result, expected, message) in cases {
        let error = result.unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.to_string(), message);
        assert!(error.source().is_none());
    }
}
