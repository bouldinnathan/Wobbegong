use super::{
    ConfiguredRole, History, Result, Window, background, button, drive, entry, hex, label,
    parse_hex,
};
use crate::workflow::{open_recovered, open_source};
use gtk::{glib, prelude::*};
use std::{cell::RefCell, collections::BTreeSet, rc::Rc};
use wobbegong_secure_endpoint::integration_evidence::{
    ClientConversationListCursorV1, ClientConversationListRequestV1, ClientConversationListV1,
};
use wobbegong_secure_recovery_wire::MAX_RECOVERY_CONVERSATIONS_V1;
use wobbegong_secure_repository_linux::NativeRepositoryConfig;

const PAGE_SIZE: usize = 8;
const BUCKETS_PER_DAY: u64 = 24 * 60 / 5;
const CONVERSATION_LIMIT: &str = "Choose at most 32 conversations for this recovery.";

pub(super) struct Picker {
    section: gtk::Expander,
    from: gtk::Entry,
    through: gtk::Entry,
    advanced: gtk::Expander,
    ids: gtk::Entry,
    selected: Rc<RefCell<BTreeSet<[u8; 32]>>>,
}

impl Picker {
    pub(super) fn new(ui: &Rc<Window>, parent: &gtk::Box) -> Self {
        let section = gtk::Expander::new(Some("Include selected message history"));
        parent.append(&section);
        let fields = gtk::Box::new(gtk::Orientation::Vertical, 6);
        section.set_child(Some(&fields));
        fields.append(&label(
            "Leave dates blank to include all saved dates for the conversations you select.",
        ));
        let from = entry(&fields, "From UTC date (YYYY-MM-DD)", 10);
        let through = entry(&fields, "Through UTC date (YYYY-MM-DD)", 10);
        let rows = gtk::Box::new(gtk::Orientation::Vertical, 3);
        let count = label("0 conversations selected");
        let load = button(&fields, "Load saved conversations");
        fields.append(&rows);
        fields.append(&count);
        let advanced = gtk::Expander::new(Some("Enter conversation IDs"));
        fields.append(&advanced);
        let manual = gtk::Box::new(gtk::Orientation::Vertical, 3);
        advanced.set_child(Some(&manual));
        let ids = entry(&manual, "Conversation IDs separated by spaces", 2080);
        let selected = Rc::new(RefCell::new(BTreeSet::new()));
        connect_loader(ui, &load, &rows, &count, &selected);
        Self {
            section,
            from,
            through,
            advanced,
            ids,
            selected,
        }
    }

    pub(super) fn selection(&self) -> Result<(Option<History>, String)> {
        if !self.section.is_expanded() {
            return Ok((None, String::new()));
        }
        let mut conversations = self.selected.borrow().clone();
        if self.advanced.is_expanded() {
            for id in self.ids.text().split_whitespace() {
                let id = parse_hex(id).map_err(|_| "A conversation ID is invalid.")?;
                if id == [0; 32] {
                    return Err("A conversation ID is invalid.");
                }
                conversations.insert(id);
            }
        }
        if conversations.is_empty() {
            return Err("Select at least one conversation or close the history section.");
        }
        if conversations.len() > MAX_RECOVERY_CONVERSATIONS_V1 {
            return Err(CONVERSATION_LIMIT);
        }
        let from = self.from.text();
        let through = self.through.text();
        let from = from.trim();
        let through = through.trim();
        let (first, last, dates) = date_range(from, through)?;
        Ok((
            Some(History {
                first,
                last,
                conversations: conversations.into_iter().collect(),
            }),
            dates,
        ))
    }
}

fn utc_start(value: &str) -> Result<u64> {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || !bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 4 | 7) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
    {
        return Err("Enter dates in YYYY-MM-DD format.");
    }
    let date = glib::DateTime::from_iso8601(&format!("{value}T00:00:00Z"), None)
        .map_err(|_| "Choose a valid UTC calendar date.")?;
    u64::try_from(date.to_unix())
        .map(|seconds| seconds / 300)
        .map_err(|_| "Choose a date on or after 1970-01-01.")
}

fn date_range(from: &str, through: &str) -> Result<(u64, u64, String)> {
    let first = if from.is_empty() {
        1
    } else {
        utc_start(from)?.max(1)
    };
    let last = if through.is_empty() {
        u64::MAX
    } else {
        utc_start(through)? + BUCKETS_PER_DAY - 1
    };
    if first > last {
        return Err("The first date must be on or before the last date.");
    }
    let dates = match (from.is_empty(), through.is_empty()) {
        (true, true) => "All saved dates".to_owned(),
        (false, true) => format!("From {from} UTC"),
        (true, false) => format!("Through {through} UTC"),
        (false, false) => format!("From {from} through {through} UTC"),
    };
    Ok((first, last, dates))
}

fn connect_loader(
    ui: &Rc<Window>,
    load: &gtk::Button,
    rows: &gtk::Box,
    count: &gtk::Label,
    selected: &Rc<RefCell<BTreeSet<[u8; 32]>>>,
) {
    let owner = Rc::downgrade(ui);
    let cursor = Rc::new(RefCell::new(None::<ClientConversationListCursorV1>));
    let (rows, count, selected) = (rows.clone(), count.clone(), selected.clone());
    load.connect_clicked(move |load| {
        let Some(ui) = owner.upgrade() else { return };
        let request =
            match ClientConversationListRequestV1::new(PAGE_SIZE, cursor.borrow_mut().take()) {
                Ok(request) => request,
                Err(_) => return ui.status.set_text("Could not open the conversation list."),
            };
        let (profile, role) = (ui.profile.clone(), ui.role);
        let (load, rows, count, selected, cursor, owner) = (
            load.clone(),
            rows.clone(),
            count.clone(),
            selected.clone(),
            cursor.clone(),
            owner.clone(),
        );
        load.set_label("Reload saved conversations");
        background(
            &ui,
            move || drive(conversations(profile, role, &request)),
            move |ui, mut page| {
                while let Some(child) = rows.first_child() {
                    rows.remove(&child);
                }
                for conversation in page.conversations() {
                    let id = conversation.conversation_id().to_bytes();
                    let peer = hex(&conversation.peer_identity().to_bytes());
                    let row = gtk::ToggleButton::with_label(&format!("DM with {}…", &peer[..12]));
                    row.set_halign(gtk::Align::Start);
                    row.set_active(selected.borrow().contains(&id));
                    let (selected, count, owner) = (selected.clone(), count.clone(), owner.clone());
                    row.connect_toggled(move |row| {
                        let mut saved = selected.borrow_mut();
                        if row.is_active() {
                            if saved.len() >= MAX_RECOVERY_CONVERSATIONS_V1 && !saved.contains(&id)
                            {
                                drop(saved);
                                row.set_active(false);
                                if let Some(ui) = owner.upgrade() {
                                    ui.status.set_text(CONVERSATION_LIMIT);
                                }
                                return;
                            }
                            saved.insert(id);
                        } else {
                            saved.remove(&id);
                        }
                        count.set_text(&format!("{} selected", conversation_count(saved.len())));
                    });
                    rows.append(&row);
                }
                let next = page.take_next_cursor();
                if next.is_some() {
                    load.set_label("Load more conversations");
                }
                *cursor.borrow_mut() = next;
                ui.status.set_text(if page.conversations().is_empty() {
                    "There are no saved conversations on this page."
                } else {
                    "Select the conversations to include."
                });
            },
        );
    });
}

pub(super) fn conversation_count(count: usize) -> String {
    let noun = if count == 1 {
        "conversation"
    } else {
        "conversations"
    };
    format!("{count} {noun}")
}

async fn conversations(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    request: &ClientConversationListRequestV1,
) -> Result<ClientConversationListV1> {
    let error = "Could not load conversations. Reload the list to try again.";
    match role {
        ConfiguredRole::FirstDevice => open_source(profile)
            .await?
            .list_client_conversations_v1(request)
            .await
            .map_err(|_| error),
        ConfiguredRole::RecoveredDevice => open_recovered(profile)
            .await?
            .list_client_conversations_v1(request)
            .await
            .map_err(|_| error),
    }
}
