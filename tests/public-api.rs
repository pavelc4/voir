use std::error::Error as _;

use voir::{Error, Target};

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
