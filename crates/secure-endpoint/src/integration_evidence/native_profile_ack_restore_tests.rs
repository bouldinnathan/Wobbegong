//! Real selected-registry lifetime checks with synthetic files, not native custody.
use super::*;
use std::sync::MutexGuard;
use tests::{Files, PROFILE_TEST, registry};
use wobbegong_secure_repository_linux::{NativeProfileRegistryV1, ProfileSlotIntentV1};

pub(in super::super) struct Selected {
    // Release the lease and registry before deleting this fixture's files.
    binding: Option<Rc<Binding>>,
    views: Option<ProfileViews>,
    registry: NativeProfileRegistryV1,
    files: Files,
    _serial: MutexGuard<'static, ()>,
}

impl Selected {
    pub(in super::super) fn new() -> Self {
        let serial = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let mut attachment = registry.attach().unwrap();
        let selected = attachment.select(ProfileSlotV1::One).unwrap();
        let views = ProfileViews::new();
        let binding = Rc::new(Binding::new(attachment, selected, &views).unwrap());
        Self {
            binding: Some(binding),
            views: Some(views),
            registry,
            files,
            _serial: serial,
        }
    }

    pub(in super::super) fn scope(&self) -> CatalogueScope {
        let binding = self.binding.as_ref().unwrap();
        assert_eq!(Rc::strong_count(binding), 1);
        let scope = CatalogueScope::new(binding);
        scope.check().unwrap();
        assert_eq!(Rc::strong_count(binding), 1);
        scope
    }

    pub(in super::super) fn invalidate(&mut self, fault: u8) {
        match fault {
            0 => (),
            1 => self.registry.close(),
            2 => drop(self.views.take()),
            3 => drop(self.binding.take()),
            4 => {
                use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
                fs::rename(self.files.path("one.db"), self.files.path("old.db")).unwrap();
                let mut replacement = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(self.files.path("one.db"))
                    .unwrap();
                replacement
                    .write_all(b"synthetic replacement profile bytes")
                    .unwrap();
            }
            _ => panic!("unknown selected-profile fault"),
        }
    }

    pub(in super::super) fn finish(self) {
        let root = self.files.path("one.db").parent().unwrap().to_path_buf();
        drop(self);
        assert!(!root.exists(), "selected ACK fixture scratch retained");
    }
}
