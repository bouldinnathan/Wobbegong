use super::*;

#[test]
fn action_requires_exact_id_and_key_and_is_consumed_once() {
    let now = Instant::now();
    let mut notice = Notice {
        id: Some(7),
        deadline: now + Duration::from_secs(1),
    };
    assert!(!notice.action(8, "default", true, false, now));
    assert!(!notice.action(7, "foreign", true, false, now));
    assert!(notice.action(7, "default", true, false, now));
    assert!(!notice.action(7, "default", true, false, now));
}

#[test]
fn owner_loss_stop_and_original_deadline_retire_without_revival() {
    let now = Instant::now();
    for (current, stopped, time) in [
        (false, false, now),
        (true, true, now),
        (true, false, now + Duration::from_secs(1)),
    ] {
        let mut notice = Notice {
            id: Some(7),
            deadline: now + Duration::from_secs(1),
        };
        assert!(!notice.action(7, "default", current, stopped, time));
        assert!(!notice.action(7, "default", true, false, now));
    }
}

#[test]
fn closed_id_is_scoped_and_cannot_deliver() {
    let now = Instant::now();
    let mut notice = Notice {
        id: Some(7),
        deadline: now + Duration::from_secs(1),
    };
    assert!(!notice.closed(8));
    assert!(notice.closed(7));
    assert!(!notice.action(7, "default", true, false, now));
}
