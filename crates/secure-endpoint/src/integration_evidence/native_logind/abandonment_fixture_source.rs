//! Test-only actual private bus observations; no installed login1/custody claim.
use super::*;
pub(in super::super::super) struct Source {
    bus: PrivateBus,
    service: Option<Connection>,
    data: Arc<Fixture>,
    uid: u32,
}
impl Source {
    pub(in super::super::super) async fn new(pid: u32) -> Self {
        let bus = PrivateBus::start().await;
        let (service, data, uid) = service(&bus).await;
        data.client_pid.store(pid, Ordering::SeqCst);
        Self {
            bus,
            service: Some(service),
            data,
            uid,
        }
    }
    pub(in super::super::super) async fn connection(&self) -> Connection {
        self.bus.connect().await
    }
    pub(in super::super::super) const fn uid(&self) -> u32 {
        self.uid
    }
    pub(in super::super::super) fn lookups(&self) -> u32 {
        self.data.client_lookups.load(Ordering::SeqCst)
    }
    pub(in super::super::super) fn lock(&self) {
        self.data.locked.store(true, Ordering::SeqCst);
    }
    pub(in super::super::super) fn change_account(&self) {
        self.data.account_case.store(1, Ordering::SeqCst);
    }
    pub(in super::super::super) fn disconnect(&mut self) {
        self.service = None;
    }
    pub(in super::super::super) fn released(&self) -> bool {
        self.data.released(0)
    }
    pub(in super::super::super) fn last_exit()
    -> Option<(Option<NativeLogindErrorV1>, Option<NativeLogindErrorV1>)> {
        unlock_context_tests::SOURCE_EXITS.with(|exits| exits.borrow().last().copied())
    }
}
