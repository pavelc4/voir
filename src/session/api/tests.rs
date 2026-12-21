use super::next_epoch;

#[test]
fn each_session_gets_a_fresh_nonzero_epoch() {
    let first = next_epoch().unwrap();
    let second = next_epoch().unwrap();
    assert!(second > first);
}
