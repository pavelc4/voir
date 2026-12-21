use super::*;

#[test]
fn the_verified_adapter_ignores_event_ids_and_accepts_field_spacing() {
    validate_switch_format(SUPPORTED_FORMAT).unwrap();
    validate_switch_format(
        &SUPPORTED_FORMAT
            .replace("ID: 97", "ID: 1234")
            .replace('\t', "  "),
    )
    .unwrap();
}

#[test]
fn unknown_missing_duplicated_or_malformed_fields_are_rejected() {
    for (before, after, field) in [
        ("name: sched_switch", "name: sched_wakeup", "event name"),
        ("pid_t prev_pid", "pid_t other_pid", "prev_pid"),
        ("offset:24", "offset:20", "prev_pid"),
        ("long prev_state", "unsigned long prev_state", "prev_state"),
        ("offset:32", "offset:36", "prev_state"),
        ("size:8", "size:4", "prev_state"),
        ("offset:56", "offset:52", "next_pid"),
        ("signed:1", "signed:0", "prev_pid"),
        ("\"+\"", "\"?\"", "state encoding"),
    ] {
        let changed = SUPPORTED_FORMAT.replace(before, after);
        assert_ne!(changed, SUPPORTED_FORMAT);
        assert_eq!(
            validate_switch_format(&changed),
            Err(UnsupportedSwitchLayout(field))
        );
    }
    let duplicated =
        format!("{SUPPORTED_FORMAT}\nfield:pid_t prev_pid; offset:24; size:4; signed:1;\n");
    assert_eq!(
        validate_switch_format(&duplicated),
        Err(UnsupportedSwitchLayout("prev_pid"))
    );
    assert!(validate_switch_format("").is_err());
    let without_state = SUPPORTED_FORMAT.split("print fmt:").next().unwrap();
    assert_eq!(
        validate_switch_format(without_state),
        Err(UnsupportedSwitchLayout("state encoding"))
    );
}
