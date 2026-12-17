//! Literal original-operation description and separate trusted action.
use gtk::prelude::*;

#[cfg(any(
    feature = "linux-gtk-authentication-prompt-client",
    feature = "linux-gtk-authentication-prompt-tests"
))]
const EXPLANATION: &str = "Abandon this unfinished contact verification? This records it as abandoned. It does not add, remove, or verify a contact.";
#[cfg(any(
    feature = "linux-gtk-authentication-prompt-client",
    feature = "linux-gtk-authentication-prompt-tests"
))]
const ACTION: &str = "Abandon verification";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Purpose {
    Account,
    #[cfg(any(
        feature = "linux-gtk-authentication-prompt-client",
        feature = "linux-gtk-authentication-prompt-tests"
    ))]
    Abandonment,
    #[cfg(feature = "linux-gtk-creation-prompt-client")]
    Creation,
}

pub(super) struct Description {
    pub(super) purpose: Purpose,
    expected_explanation: &'static str,
    expected_action: &'static str,
    explanation: gtk::Label,
    peer: gtk::Label,
    operation: gtk::Label,
    expected_peer: String,
    expected_operation: String,
    pub(super) action: gtk::Button,
    // Check original parent identity without retaining its other widgets through
    // window/display disposal.
    parent: gtk::glib::WeakRef<gtk::Box>,
}
impl Description {
    #[cfg(feature = "linux-gtk-authentication-prompt-client")]
    pub(super) fn new(
        view: &endpoint::integration_evidence::NativeAbandonmentConsentViewV1,
    ) -> Self {
        Self::from_fields(view.peer_identity_commitment(), view.operation_reference())
    }
    #[cfg(any(
        feature = "linux-gtk-authentication-prompt-client",
        feature = "linux-gtk-authentication-prompt-tests"
    ))]
    fn from_fields(peer: &[u8; 32], operation: &[u8; 32]) -> Self {
        let expected_peer = format!("Historical peer commitment\n{}", Self::identifier(peer));
        let expected_operation = format!(
            "Pending operation fingerprint\n{}",
            Self::identifier(operation)
        );
        Self::from_labels(
            Purpose::Abandonment,
            EXPLANATION,
            ACTION,
            expected_peer,
            expected_operation,
        )
    }
    #[cfg(any(
        feature = "linux-gtk-authentication-prompt-client",
        feature = "linux-gtk-authentication-prompt-tests"
    ))]
    fn identifier(bytes: &[u8; 32]) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(79);
        for (index, byte) in bytes.iter().enumerate() {
            if index > 0 && index % 2 == 0 {
                out.push(' ');
            }
            // Writing a fixed byte into String cannot fail.
            let _ = write!(&mut out, "{byte:02X}");
        }
        out
    }
    #[cfg(feature = "linux-gtk-creation-prompt-client")]
    pub(super) fn creation(
        view: &endpoint::integration_evidence::NativeProfileCreationConsentViewV1,
    ) -> Self {
        Self::from_labels(
            Purpose::Creation,
            "Create a new Wobbegong account in this profile slot? After checking your local password, choose Create account to authorize this request. The new account remains locked after creation.",
            "Create account",
            format!("Profile slot {}", view.slot().ordinal()),
            format!(
                "Creation request fingerprint\n{}",
                Self::identifier(view.operation_reference())
            ),
        )
    }
    #[cfg(any(
        feature = "linux-gtk-authentication-prompt-client",
        feature = "linux-gtk-authentication-prompt-tests"
    ))]
    fn from_labels(
        purpose: Purpose,
        expected_explanation: &'static str,
        expected_action: &'static str,
        expected_peer: String,
        expected_operation: String,
    ) -> Self {
        let explanation = gtk::Label::new(Some(expected_explanation));
        let peer = gtk::Label::new(Some(&expected_peer));
        let operation = gtk::Label::new(Some(&expected_operation));
        for label in [&explanation, &peer, &operation] {
            label.set_wrap(true);
            label.set_selectable(false);
            label.set_use_markup(false);
            label.set_xalign(0.0);
        }
        let action = gtk::Button::with_label(expected_action);
        action.set_sensitive(false);
        action.set_receives_default(false);
        Self {
            purpose,
            expected_explanation,
            expected_action,
            explanation,
            peer,
            operation,
            expected_peer,
            expected_operation,
            action,
            parent: gtk::glib::WeakRef::new(),
        }
    }
    pub(super) fn intro(&self) -> &'static str {
        match self.purpose {
            #[cfg(feature = "linux-gtk-creation-prompt-client")]
            Purpose::Creation => "Authenticate to review creation of a new account.",
            _ => "Authenticate to review this pending verification.",
        }
    }
    pub(super) fn review_status(&self) -> &'static str {
        match self.purpose {
            #[cfg(feature = "linux-gtk-creation-prompt-client")]
            Purpose::Creation => {
                "Password checked. Review the profile slot, then choose Create account or Cancel."
            }
            _ => {
                "Password checked. Review the identifiers, then choose Abandon verification or Cancel."
            }
        }
    }
    #[cfg(feature = "linux-gtk-authentication-prompt-tests")]
    pub(super) fn fixture() -> Self {
        Self::from_fields(&[7; 32], &[8; 32])
    }
    pub(super) fn append(&self, layout: &gtk::Box) {
        for label in [&self.explanation, &self.peer, &self.operation] {
            layout.append(label);
        }
        layout.append(&self.action);
        self.parent.set(Some(layout));
    }
    pub(super) fn check(&self, window: &gtk::Window) -> Result<(), ()> {
        let original = self.parent.upgrade().ok_or(())?;
        let parent = original.upcast_ref::<gtk::Widget>();
        if window.child().as_ref() != Some(parent) || self.action.parent().as_ref() != Some(parent)
        {
            return Err(());
        }
        for (label, expected) in [
            (&self.explanation, self.expected_explanation),
            (&self.peer, self.expected_peer.as_str()),
            (&self.operation, self.expected_operation.as_str()),
        ] {
            if label.text() != expected
                || label.uses_markup()
                || label.uses_underline()
                // Startup precedes window mapping; enforce the local property
                // here and actual label/action mapping at every active UI edge.
                || !label.get_visible()
                || label.parent().as_ref() != Some(parent)
            {
                return Err(());
            }
        }
        if self.action.label().as_deref() != Some(self.expected_action)
            || self.action.receives_default()
        {
            return Err(());
        }
        Ok(())
    }
    pub(super) fn mapped(&self) -> Result<(), ()> {
        if [&self.explanation, &self.peer, &self.operation]
            .iter()
            .any(|v| !v.is_mapped())
            || !self.action.is_mapped()
        {
            return Err(());
        }
        Ok(())
    }
}
