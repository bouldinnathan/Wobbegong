use super::*;

#[test]
fn creator_context_refuses_changed_process_user_or_group_without_os_mutation() {
    let mut context = Context::capture().unwrap();
    context.process = Pid::from_raw(1).unwrap();
    assert!(context.check().is_err());
    let mut context = Context::capture().unwrap();
    context.credentials.uid = rustix::process::Uid::from_raw(0);
    assert!(context.check().is_err());
    let mut context = Context::capture().unwrap();
    context.credentials.gid = rustix::process::Gid::from_raw(u32::from(getgid().as_raw() == 0));
    assert!(context.check().is_err());
}

#[test]
fn child_diagnostics_are_content_free_and_do_not_enable_runtime() {
    use std::string::ToString;
    let error = ClientChildErrorV1;
    assert_eq!(std::format!("{error:?}"), "ClientChildErrorV1");
    assert_eq!(error.to_string(), "client child ownership refused");
    const { assert!(!crate::SECURE_CLIENT_CHILD_RUNTIME_ENABLED) };
}
