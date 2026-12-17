//! Check the native interruption seams with the actual fixed working pool.
use super::*;
use crate::integration_evidence::native_carrier_admission::tests::{available, isolated};

#[test]
fn every_projection_checkpoint_requires_actual_work_before_hooks() {
    if isolated(
        "WOBBEGONG_PROJECTION_CHECKPOINT_CHILD",
        concat!(
            module_path!(),
            "::every_projection_checkpoint_requires_actual_work_before_hooks"
        ),
        "projection checkpoints require work",
    ) {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for point in [
        Point::ClientCatalogueBegun,
        Point::ClientCatalogueChecked,
        Point::ClientConversationBegun,
        Point::ClientConversationChecked,
        Point::ClientMessageDraftBegun,
        Point::ClientMessageDraftChecked,
        Point::MessagePageBegun,
        Point::MessagePageChecked,
    ] {
        let work = crate::integration_evidence::native_role_admission::working().unwrap();
        runtime.block_on(checkpoint(point));
        let (guard, mut reached) = arm(point);
        drop(work);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                runtime.block_on(checkpoint(point));
            }))
            .is_err()
        );
        assert!(matches!(
            reached.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        drop(guard);
        available();
    }
    println!("projection checkpoints require work");
}
