//! Separate fixed-depth canonical grammar; never the command-v1 decoder.
use crate::command::{
    CommandKindV1, RecoveryReferencesV1, ReferenceKindV1 as RK, UntrustedReferenceV1 as Ref,
};
use crate::response::{
    AuthorV1, CONTROL_DOMAIN_V1, CancellationDispositionV1, CompletionV1,
    ContactOperationEntriesV1, ContactOperationEntryV1, ControlDispositionV1, ControlKindV1,
    ConversationEntriesV1, ConversationEntryV1, EffectDispositionV1, LifecycleStateV1,
    MAX_CONTROL_BYTES_V1, MAX_RESPONSE_BYTES_V1, MAX_RESPONSE_ITEMS_V1, MessageItemV1,
    MessageItemsV1, NavigationActionV1, PROTOCOL_DOMAIN_V1, ProfileEntriesV1, ProfileEntryV1,
    ProtocolLaneV1, RESPONSE_DOMAIN_V1, RESPONSE_VERSION_V1, ResponseDecodeLimitsV1,
    ResponseKindV1, ResponseWireErrorCodeV1, ResponseWireErrorV1, UntrustedControlRequestV1,
    UntrustedControlV1 as C, UntrustedProtocolHelloV1, UntrustedResponseEnvelopeV1,
    UntrustedResponseV1 as R, UntrustedViewV1, ViewKindV1,
};
use crate::response_values::{Result, nonzero, persistent, relation, require};
use ResponseWireErrorCodeV1 as Code;
use ResponseWireErrorV1 as Error;

#[cfg(feature = "renderer-startup-evidence")]
#[path = "renderer_startup.rs"]
pub mod renderer_startup;

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    heads: usize,
    limits: ResponseDecodeLimitsV1,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], limits: ResponseDecodeLimitsV1) -> Self {
        Self {
            bytes,
            position: 0,
            heads: 0,
            limits,
        }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(n)
            .ok_or(Error(Code::MalformedEncoding))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or(Error(Code::MalformedEncoding))?;
        self.position = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| Error(Code::MalformedEncoding))
    }
    fn head(&mut self, major: u8) -> Result<u64> {
        self.heads = self.heads.checked_add(1).ok_or(Error(Code::RecordLimit))?;
        if self.heads > MAX_RESPONSE_ITEMS_V1 {
            return Err(Error(Code::RecordLimit));
        }
        let byte = self.array::<1>()?[0];
        if byte >> 5 != major {
            return Err(Error(Code::MalformedEncoding));
        }
        let (value, minimum) = match byte & 31 {
            n @ 0..=23 => return Ok(u64::from(n)),
            24 => (u64::from(self.array::<1>()?[0]), 24),
            25 => (u64::from(u16::from_be_bytes(*self.array()?)), 256),
            26 => (u64::from(u32::from_be_bytes(*self.array()?)), 65536),
            27 => (u64::from_be_bytes(*self.array()?), 4_294_967_296),
            _ => return Err(Error(Code::NonCanonicalEncoding)),
        };
        if value < minimum {
            return Err(Error(Code::NonCanonicalEncoding));
        }
        Ok(value)
    }
    fn key(&mut self, key: u64) -> Result<()> {
        if self.head(0)? != key {
            return Err(Error(Code::MalformedEncoding));
        }
        Ok(())
    }
    fn map(&mut self, n: u64) -> Result<()> {
        if self.head(5)? != n {
            return Err(Error(Code::MalformedEncoding));
        }
        Ok(())
    }
    fn fixed<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        require(self.head(2)? == N as u64)?;
        self.array()
    }
    fn domain(&mut self, domain: &[u8]) -> Result<()> {
        if self.head(2)? != domain.len() as u64 || self.take(domain.len())? != domain {
            return Err(Error(Code::UnsupportedDomain));
        }
        Ok(())
    }
    fn token(&mut self) -> Result<&'a [u8; 16]> {
        let token = self.fixed()?;
        nonzero(token)?;
        Ok(token)
    }
    fn uint(&mut self, min: u64, max: u64) -> Result<u64> {
        let n = self.head(0)?;
        require(n >= min && n <= max)?;
        Ok(n)
    }
    fn selector<T: TryFrom<u64, Error = Error>>(&mut self) -> Result<T> {
        T::try_from(self.head(0)?)
    }
    fn number<T: TryFrom<u64>>(&mut self, min: u64, max: u64) -> Result<T> {
        T::try_from(self.uint(min, max)?).map_err(|_| Error(Code::InvalidField))
    }
    fn command(&mut self) -> Result<CommandKindV1> {
        CommandKindV1::try_from(self.head(0)?).map_err(|_| Error(Code::UnknownSelector))
    }
    fn boolean(&mut self) -> Result<bool> {
        match self.head(7)? {
            20 => Ok(false),
            21 => Ok(true),
            _ => Err(Error(Code::InvalidField)),
        }
    }
    fn text(&mut self, min: usize, max: usize) -> Result<&'a str> {
        let n = self.head(3)?;
        require(n >= min as u64 && n <= max as u64)?;
        core::str::from_utf8(self.take(usize::try_from(n).map_err(|_| Error(Code::InvalidField))?)?)
            .map_err(|_| Error(Code::InvalidField))
    }
    fn bytes(&mut self, min: usize, max: usize) -> Result<&'a [u8]> {
        let n = self.head(2)?;
        require(n >= min as u64 && n <= max as u64)?;
        self.take(usize::try_from(n).map_err(|_| Error(Code::InvalidField))?)
    }
    fn reference(&mut self, expected: Option<RK>) -> Result<Ref<'a>> {
        let raw = self.fixed::<17>()?;
        let kind = RK::try_from(u64::from(raw[0])).map_err(|_| Error(Code::WrongReferenceKind))?;
        if expected.is_some_and(|e| e != kind) {
            return Err(Error(Code::WrongReferenceKind));
        }
        Ref::new(
            kind,
            raw[1..].try_into().map_err(|_| Error(Code::InvalidField))?,
        )
        .map_err(|_| Error(Code::InvalidField))
    }
    fn profile(&mut self) -> Result<ProfileEntryV1<'a>> {
        self.map(2)?;
        self.key(0)?;
        let profile = self.reference(Some(RK::Profile))?;
        self.key(1)?;
        let ordinal = self.number(1, 4)?;
        Ok(ProfileEntryV1 { profile, ordinal })
    }
    fn profiles(&mut self) -> Result<ProfileEntriesV1<'a>> {
        let count = usize::try_from(self.head(4)?).map_err(|_| Error(Code::InvalidField))?;
        require(count <= 4)?;
        let start = self.position;
        for _ in 0..count {
            self.profile()?;
        }
        ProfileEntriesV1::from_encoded(&self.bytes[start..self.position], count)
    }
    fn conversation(&mut self) -> Result<ConversationEntryV1<'a>> {
        self.map(3)?;
        self.key(0)?;
        let conversation = self.reference(Some(RK::Conversation))?;
        self.key(1)?;
        let ordinal = self.number(1, 32)?;
        self.key(2)?;
        let peer_identity = self.fixed::<32>()?;
        Ok(ConversationEntryV1 {
            conversation,
            ordinal,
            peer_identity,
        })
    }
    fn conversations(&mut self) -> Result<ConversationEntriesV1<'a>> {
        let count = usize::try_from(self.head(4)?).map_err(|_| Error(Code::InvalidField))?;
        require(count <= self.limits.page.min(32))?;
        let start = self.position;
        for _ in 0..count {
            self.conversation()?;
        }
        ConversationEntriesV1::from_encoded(&self.bytes[start..self.position], count)
    }
    fn contact_operation(&mut self) -> Result<ContactOperationEntryV1<'a>> {
        self.map(4)?;
        self.key(0)?;
        let operation = self.reference(Some(RK::ContactOperation))?;
        self.key(1)?;
        let ordinal = self.number(1, 32)?;
        self.key(2)?;
        let peer_identity = self.fixed::<32>()?;
        self.key(3)?;
        let phase = self.selector()?;
        Ok(ContactOperationEntryV1 {
            operation,
            ordinal,
            peer_identity,
            phase,
        })
    }
    fn contact_operations(&mut self) -> Result<ContactOperationEntriesV1<'a>> {
        let count = usize::try_from(self.head(4)?).map_err(|_| Error(Code::InvalidField))?;
        require(count <= self.limits.page.min(32))?;
        let start = self.position;
        for _ in 0..count {
            self.contact_operation()?;
        }
        ContactOperationEntriesV1::from_encoded(&self.bytes[start..self.position], count)
    }
    fn message(&mut self) -> Result<MessageItemV1<'a>> {
        let count = self.head(5)?;
        require(matches!(count, 3 | 4))?;
        self.key(0)?;
        let ordinal = self.number(1, 64)?;
        self.key(1)?;
        let author = self.selector()?;
        self.key(2)?;
        let body = self.text(1, self.limits.text)?;
        let owned_event = if count == 4 {
            self.key(3)?;
            Some(self.reference(Some(RK::OwnedEvent))?)
        } else {
            None
        };
        relation(owned_event.is_none() || author == AuthorV1::SelfAuthored)?;
        Ok(MessageItemV1 {
            ordinal,
            author,
            body,
            owned_event,
        })
    }
    fn messages(&mut self) -> Result<MessageItemsV1<'a>> {
        let count = usize::try_from(self.head(4)?).map_err(|_| Error(Code::InvalidField))?;
        require(count <= self.limits.page)?;
        let start = self.position;
        for _ in 0..count {
            self.message()?;
        }
        MessageItemsV1::from_encoded(&self.bytes[start..self.position], count)
    }
    fn recovery(&mut self) -> Result<RecoveryReferencesV1<'a>> {
        let count = usize::try_from(self.head(4)?).map_err(|_| Error(Code::InvalidField))?;
        require((1..=32).contains(&count))?;
        let bytes = self.take(count.checked_mul(18).ok_or(Error(Code::RecordLimit))?)?;
        // Fixed bstr17 items are additionally counted and validated by the existing type.
        self.heads = self
            .heads
            .checked_add(count)
            .ok_or(Error(Code::RecordLimit))?;
        if self.heads > MAX_RESPONSE_ITEMS_V1 {
            return Err(Error(Code::RecordLimit));
        }
        RecoveryReferencesV1::from_encoded(bytes).map_err(|_| Error(Code::InvalidField))
    }
    fn finish(&self) -> Result<()> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(Error(Code::TrailingBytes))
        }
    }
}
pub(crate) fn profile_at(bytes: &[u8], index: usize) -> Result<ProfileEntryV1<'_>> {
    require(index < 4)?;
    let mut r = Reader::new(bytes, ResponseDecodeLimitsV1::default());
    for _ in 0..index {
        r.profile()?;
    }
    r.profile()
}
pub(crate) fn conversation_at(bytes: &[u8], index: usize) -> Result<ConversationEntryV1<'_>> {
    require(index < 32)?;
    let mut r = Reader::new(bytes, ResponseDecodeLimitsV1::default());
    for _ in 0..index {
        r.conversation()?;
    }
    r.conversation()
}
pub(crate) fn contact_operation_at(
    bytes: &[u8],
    index: usize,
) -> Result<ContactOperationEntryV1<'_>> {
    require(index < 32)?;
    let mut r = Reader::new(bytes, ResponseDecodeLimitsV1::default());
    for _ in 0..index {
        r.contact_operation()?;
    }
    r.contact_operation()
}
pub(crate) fn message_at(bytes: &[u8], index: usize) -> Result<MessageItemV1<'_>> {
    require(index < 64)?;
    let mut r = Reader::new(bytes, ResponseDecodeLimitsV1::default());
    for _ in 0..index {
        r.message()?;
    }
    r.message()
}

struct Sink<'a> {
    output: Option<&'a mut [u8]>,
    position: usize,
    limit: usize,
}
impl Sink<'_> {
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .position
            .checked_add(bytes.len())
            .ok_or(Error(Code::RecordLimit))?;
        if end > self.limit {
            return Err(Error(Code::RecordLimit));
        }
        if let Some(output) = &mut self.output {
            output
                .get_mut(self.position..end)
                .ok_or(Error(Code::BufferTooSmall))?
                .copy_from_slice(bytes);
        }
        self.position = end;
        Ok(())
    }
    fn head(&mut self, major: u8, value: u64) -> Result<()> {
        let bytes = value.to_be_bytes();
        let (a, p) = match value {
            0..=23 => return self.write(&[(major << 5) | bytes[7]]),
            24..=255 => (24, &bytes[7..]),
            256..=65535 => (25, &bytes[6..]),
            65_536..=4_294_967_295 => (26, &bytes[4..]),
            _ => (27, &bytes[..]),
        };
        self.write(&[(major << 5) | a])?;
        self.write(p)
    }
    fn key(&mut self, key: u64) -> Result<()> {
        self.head(0, key)
    }
    fn data(&mut self, major: u8, bytes: &[u8]) -> Result<()> {
        self.head(major, bytes.len() as u64)?;
        self.write(bytes)
    }
    fn uint(&mut self, n: u64, min: u64, max: u64) -> Result<()> {
        require(n >= min && n <= max)?;
        self.head(0, n)
    }
    fn token(&mut self, value: &[u8; 16]) -> Result<()> {
        nonzero(value)?;
        self.data(2, value)
    }
    fn reference(&mut self, value: &Ref<'_>, expected: Option<RK>) -> Result<()> {
        if expected.is_some_and(|e| e != value.kind()) {
            return Err(Error(Code::WrongReferenceKind));
        }
        nonzero(value.opaque())?;
        self.head(2, 17)?;
        self.write(&[value.kind().number()])?;
        self.write(value.opaque())
    }
    fn boolean(&mut self, value: bool) -> Result<()> {
        self.write(&[if value { 0xf5 } else { 0xf4 }])
    }
    fn text(&mut self, value: &str, min: usize, max: usize) -> Result<()> {
        require(value.len() >= min && value.len() <= max)?;
        self.data(3, value.as_bytes())
    }
    fn profiles(&mut self, entries: &ProfileEntriesV1<'_>) -> Result<()> {
        require(entries.len() <= 4)?;
        self.head(4, entries.len() as u64)?;
        for index in 0..entries.len() {
            let entry = entries.get(index).ok_or(Error(Code::InvalidField))?;
            self.head(5, 2)?;
            self.key(0)?;
            self.reference(&entry.profile, Some(RK::Profile))?;
            self.key(1)?;
            self.uint(u64::from(entry.ordinal), 1, 4)?;
        }
        Ok(())
    }
    fn conversations(&mut self, entries: &ConversationEntriesV1<'_>) -> Result<()> {
        require(entries.len() <= 32)?;
        self.head(4, entries.len() as u64)?;
        for index in 0..entries.len() {
            let entry = entries.get(index).ok_or(Error(Code::InvalidField))?;
            self.head(5, 3)?;
            self.key(0)?;
            self.reference(&entry.conversation, Some(RK::Conversation))?;
            self.key(1)?;
            self.uint(u64::from(entry.ordinal), 1, 32)?;
            self.key(2)?;
            self.data(2, entry.peer_identity)?;
        }
        Ok(())
    }
    fn contact_operations(&mut self, entries: &ContactOperationEntriesV1<'_>) -> Result<()> {
        require(entries.len() <= 32)?;
        self.head(4, entries.len() as u64)?;
        for index in 0..entries.len() {
            let entry = entries.get(index).ok_or(Error(Code::InvalidField))?;
            self.head(5, 4)?;
            self.key(0)?;
            self.reference(&entry.operation, Some(RK::ContactOperation))?;
            self.key(1)?;
            self.uint(u64::from(entry.ordinal), 1, 32)?;
            self.key(2)?;
            self.data(2, entry.peer_identity)?;
            self.key(3)?;
            self.head(0, u64::from(entry.phase.number()))?;
        }
        Ok(())
    }
    fn messages(&mut self, items: &MessageItemsV1<'_>) -> Result<()> {
        require(items.len() <= 64)?;
        self.head(4, items.len() as u64)?;
        for index in 0..items.len() {
            let item = items.get(index).ok_or(Error(Code::InvalidField))?;
            self.head(5, if item.owned_event.is_some() { 4 } else { 3 })?;
            self.key(0)?;
            self.uint(u64::from(item.ordinal), 1, 64)?;
            self.key(1)?;
            self.head(0, u64::from(item.author.number()))?;
            self.key(2)?;
            self.text(item.body, 1, 8192)?;
            if let Some(reference) = item.owned_event {
                self.key(3)?;
                self.reference(&reference, Some(RK::OwnedEvent))?;
            }
        }
        Ok(())
    }
    fn recovery(&mut self, refs: &RecoveryReferencesV1<'_>) -> Result<()> {
        require((1..=32).contains(&refs.len()))?;
        self.head(4, refs.len() as u64)?;
        for index in 0..refs.len() {
            self.reference(
                &refs.get(index).ok_or(Error(Code::InvalidField))?,
                Some(RK::Conversation),
            )?;
        }
        Ok(())
    }
}
fn terminal_state(state: LifecycleStateV1, terminal: bool) -> Result<()> {
    relation(
        !terminal
            || matches!(
                state,
                LifecycleStateV1::Unavailable | LifecycleStateV1::Fenced
            ),
    )
}
fn view_relations(view: &UntrustedViewV1<'_>) -> Result<()> {
    use UntrustedViewV1 as V;
    match view {
        V::ContactOperationList { entries, cursor } => {
            if let Some(cursor) = cursor {
                relation(entries.len() == 32)?;
                for index in 0..entries.len() {
                    let entry = entries.get(index).ok_or(Error(Code::InvalidField))?;
                    relation(entry.operation.opaque() != cursor.opaque())?;
                }
            }
            Ok(())
        }
        V::ConversationList { entries, cursor } => {
            if let Some(cursor) = cursor {
                for index in 0..entries.len() {
                    let entry = entries.get(index).ok_or(Error(Code::InvalidField))?;
                    relation(entry.conversation.opaque() != cursor.opaque())?;
                }
            }
            Ok(())
        }
        V::RecoveryPreview {
            range_start,
            range_end,
            ..
        } => relation(range_start <= range_end),
        V::InertNavigation {
            action,
            profile,
            conversation,
        } => relation(match action {
            NavigationActionV1::Profile => profile.is_some() && conversation.is_none(),
            NavigationActionV1::Conversation => profile.is_none() && conversation.is_some(),
            NavigationActionV1::Settings | NavigationActionV1::Dismiss => {
                profile.is_none() && conversation.is_none()
            }
        }),
        V::LifecycleObservation { state, terminal } => terminal_state(*state, *terminal),
        V::RedactedDiagnostics {
            pending,
            retained_requests,
            ..
        } => relation(pending <= retained_requests),
        V::Cancellation {
            disposition,
            target_effect,
            ..
        } => relation(match disposition {
            CancellationDispositionV1::CancelledBeforeEffect => matches!(
                target_effect,
                EffectDispositionV1::NotApplicable | EffectDispositionV1::NotApplied
            ),
            CancellationDispositionV1::CancellationRequested => {
                *target_effect != EffectDispositionV1::NotApplied
            }
            CancellationDispositionV1::UnknownTarget => {
                *target_effect == EffectDispositionV1::Indeterminate
            }
            CancellationDispositionV1::AlreadyTerminal => true,
        }),
        _ => Ok(()),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One finite view grammar, reviewed alongside its exact schema."
)]
fn encode_view(s: &mut Sink<'_>, view: &UntrustedViewV1<'_>) -> Result<()> {
    view_relations(view)?;
    match view {
        UntrustedViewV1::ContactOperationList { entries, cursor } => {
            s.head(5, if cursor.is_some() { 2 } else { 1 })?;
            s.key(0)?;
            s.contact_operations(entries)?;
            if let Some(cursor) = cursor {
                s.key(1)?;
                s.reference(cursor, Some(RK::Cursor))?;
            }
        }
        UntrustedViewV1::ContactAbandonmentPreview {
            intent,
            operation,
            peer_identity,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.reference(intent, Some(RK::Intent))?;
            s.key(1)?;
            s.reference(operation, Some(RK::ContactOperation))?;
            s.key(2)?;
            s.data(2, *peer_identity)?;
        }
        UntrustedViewV1::ContactAbandonmentOutcome { operation } => {
            s.head(5, 1)?;
            s.key(0)?;
            s.reference(operation, Some(RK::ContactOperation))?;
        }
        UntrustedViewV1::ConversationList { entries, cursor } => {
            s.head(5, if cursor.is_some() { 2 } else { 1 })?;
            s.key(0)?;
            s.conversations(entries)?;
            if let Some(cursor) = cursor {
                s.key(1)?;
                s.reference(cursor, Some(RK::Cursor))?;
            }
        }
        UntrustedViewV1::ProfileList { entries } => {
            s.head(5, 1)?;
            s.key(0)?;
            s.profiles(entries)?;
        }
        UntrustedViewV1::Lifecycle { state } => {
            s.head(5, 1)?;
            s.key(0)?;
            s.head(0, u64::from(state.number()))?;
        }
        UntrustedViewV1::Initialization { state, progress } => {
            s.head(5, 2)?;
            s.key(0)?;
            s.head(0, u64::from(state.number()))?;
            s.key(1)?;
            s.head(0, u64::from(progress.number()))?;
        }
        UntrustedViewV1::LockStatus { state, cleanup } => {
            s.head(5, 2)?;
            s.key(0)?;
            s.head(0, u64::from(state.number()))?;
            s.key(1)?;
            s.head(0, u64::from(cleanup.number()))?;
        }
        UntrustedViewV1::LifecycleSubscription {
            subscription_token,
            state,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.token(subscription_token)?;
            s.key(1)?;
            s.head(0, 1)?;
            s.key(2)?;
            s.head(0, u64::from(state.number()))?;
        }
        UntrustedViewV1::Detached { cleanup } => {
            s.head(5, 1)?;
            s.key(0)?;
            s.head(0, u64::from(cleanup.number()))?;
        }
        UntrustedViewV1::ContactComparison {
            intent,
            safety_code,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.reference(intent, Some(RK::Intent))?;
            s.key(1)?;
            s.data(2, *safety_code)?;
            s.key(2)?;
            s.head(0, 0)?;
        }
        UntrustedViewV1::Contact {
            contact,
            application,
        } => {
            s.head(5, 2)?;
            s.key(0)?;
            s.reference(contact, Some(RK::Contact))?;
            s.key(1)?;
            s.head(0, u64::from(application.number()))?;
        }
        UntrustedViewV1::Conversation {
            conversation,
            contact,
        } => {
            s.head(5, 2)?;
            s.key(0)?;
            s.reference(conversation, Some(RK::Conversation))?;
            s.key(1)?;
            s.reference(contact, Some(RK::Contact))?;
        }
        UntrustedViewV1::MessagePage {
            conversation,
            items,
            cursor,
        } => {
            s.head(5, 2 + u64::from(cursor.is_some()))?;
            s.key(0)?;
            s.reference(conversation, Some(RK::Conversation))?;
            s.key(1)?;
            s.messages(items)?;
            if let Some(cursor) = cursor {
                s.key(2)?;
                s.reference(cursor, Some(RK::Cursor))?;
            }
        }
        UntrustedViewV1::SearchPage {
            conversation,
            query,
            items,
            cursor,
        } => {
            s.head(5, 3 + u64::from(cursor.is_some()))?;
            s.key(0)?;
            s.reference(conversation, Some(RK::Conversation))?;
            s.key(1)?;
            s.text(query, 1, 256)?;
            s.key(2)?;
            s.messages(items)?;
            if let Some(cursor) = cursor {
                s.key(3)?;
                s.reference(cursor, Some(RK::Cursor))?;
            }
        }
        UntrustedViewV1::DraftPreview {
            draft,
            conversation,
            body,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.reference(draft, Some(RK::Draft))?;
            s.key(1)?;
            s.reference(conversation, Some(RK::Conversation))?;
            s.key(2)?;
            s.text(body, 1, 8192)?;
        }
        UntrustedViewV1::Operation {
            operation,
            application,
            delivery,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.reference(operation, Some(RK::Operation))?;
            s.key(1)?;
            s.head(0, u64::from(application.number()))?;
            s.key(2)?;
            s.head(0, u64::from(delivery.number()))?;
        }
        UntrustedViewV1::DeliverySubscription {
            subscription_token,
            operation,
            delivery,
        } => {
            s.head(5, 4)?;
            s.key(0)?;
            s.token(subscription_token)?;
            s.key(1)?;
            s.head(0, 1)?;
            s.key(2)?;
            s.reference(operation, Some(RK::Operation))?;
            s.key(3)?;
            s.head(0, u64::from(delivery.number()))?;
        }
        UntrustedViewV1::Cancellation {
            target_request,
            disposition,
            target_effect,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.reference(target_request, Some(RK::Request))?;
            s.key(1)?;
            s.head(0, u64::from(disposition.number()))?;
            s.key(2)?;
            s.head(0, u64::from(target_effect.number()))?;
        }
        UntrustedViewV1::RecoveryPreview {
            intent,
            target_device,
            source_device,
            recovery_authority,
            expiry_bucket,
            conversations,
            range_start,
            range_end,
            live_count,
            tombstone_count,
        } => {
            s.head(5, 10)?;
            s.key(0)?;
            s.reference(intent, Some(RK::Intent))?;
            s.key(1)?;
            s.data(2, *target_device)?;
            s.key(2)?;
            s.data(2, *source_device)?;
            s.key(3)?;
            s.data(2, *recovery_authority)?;
            s.key(4)?;
            s.uint(*expiry_bucket, 0, u64::MAX)?;
            s.key(5)?;
            s.recovery(conversations)?;
            s.key(6)?;
            s.uint(*range_start, 0, u64::MAX)?;
            s.key(7)?;
            s.uint(*range_end, 0, u64::MAX)?;
            s.key(8)?;
            s.uint(u64::from(*live_count), 0, u64::from(u32::MAX))?;
            s.key(9)?;
            s.uint(u64::from(*tombstone_count), 0, u64::from(u32::MAX))?;
        }
        UntrustedViewV1::RecoveryCandidate {
            candidate,
            target_device,
            expiry_bucket,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.reference(candidate, Some(RK::RecoveryCandidate))?;
            s.key(1)?;
            s.data(2, *target_device)?;
            s.key(2)?;
            s.uint(*expiry_bucket, 0, u64::MAX)?;
        }
        UntrustedViewV1::RecoveryOutcome {
            operation,
            application,
            propagation,
        }
        | UntrustedViewV1::RevocationOutcome {
            operation,
            application,
            propagation,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.reference(operation, Some(RK::Operation))?;
            s.key(1)?;
            s.head(0, u64::from(application.number()))?;
            s.key(2)?;
            s.head(0, u64::from(propagation.number()))?;
        }
        UntrustedViewV1::RevocationPreview {
            intent,
            device,
            target_device,
            target_is_current_device,
        } => {
            s.head(5, 4)?;
            s.key(0)?;
            s.reference(intent, Some(RK::Intent))?;
            s.key(1)?;
            s.reference(device, Some(RK::Device))?;
            s.key(2)?;
            s.data(2, *target_device)?;
            s.key(3)?;
            s.boolean(*target_is_current_device)?;
        }
        UntrustedViewV1::DeletionPreview {
            intent,
            event,
            conversation,
            preview,
        } => {
            s.head(5, 5)?;
            s.key(0)?;
            s.reference(intent, Some(RK::Intent))?;
            s.key(1)?;
            s.reference(event, Some(RK::OwnedEvent))?;
            s.key(2)?;
            s.reference(conversation, Some(RK::Conversation))?;
            s.key(3)?;
            s.text(preview, 0, 256)?;
            s.key(4)?;
            s.head(0, 0)?;
        }
        UntrustedViewV1::DeletionOutcome {
            operation,
            application,
            propagation,
        } => {
            s.head(5, 4)?;
            s.key(0)?;
            s.reference(operation, Some(RK::Operation))?;
            s.key(1)?;
            s.head(0, u64::from(application.number()))?;
            s.key(2)?;
            s.head(0, u64::from(propagation.number()))?;
            s.key(3)?;
            s.head(0, 0)?;
        }
        UntrustedViewV1::HistoryImport {
            candidate,
            received_bytes,
            total_bytes,
            complete,
        } => {
            relation(
                *received_bytes <= *total_bytes && (!complete || received_bytes == total_bytes),
            )?;
            s.head(5, 4)?;
            s.key(0)?;
            s.reference(candidate, Some(RK::HistoryCandidate))?;
            s.key(1)?;
            s.uint(
                u64::from(*received_bytes),
                0,
                crate::command::MAX_HISTORY_IMPORT_BYTES_V1 as u64,
            )?;
            s.key(2)?;
            s.uint(
                u64::from(*total_bytes),
                1,
                crate::command::MAX_HISTORY_IMPORT_BYTES_V1 as u64,
            )?;
            s.key(3)?;
            s.boolean(*complete)?;
        }
        UntrustedViewV1::ContactInvitation {
            invitation,
            offset,
            total_bytes,
            bytes,
            complete,
        } => {
            let chunk_bytes = u32::try_from(bytes.len()).map_err(|_| Error(Code::InvalidField))?;
            let end = offset
                .checked_add(chunk_bytes)
                .ok_or(Error(Code::InvalidField))?;
            relation(
                !bytes.is_empty()
                    && bytes.len() <= crate::command::MAX_CONTACT_INVITATION_CHUNK_BYTES_V1
                    && u64::from(*total_bytes)
                        <= crate::command::MAX_CONTACT_INVITATION_FILE_BYTES_V1 as u64
                    && end <= *total_bytes
                    && *complete == (end == *total_bytes),
            )?;
            s.head(5, 5)?;
            s.key(0)?;
            s.reference(invitation, Some(RK::ContactInvitation))?;
            s.key(1)?;
            s.uint(
                u64::from(*offset),
                0,
                crate::command::MAX_CONTACT_INVITATION_FILE_BYTES_V1 as u64,
            )?;
            s.key(2)?;
            s.uint(
                u64::from(*total_bytes),
                1,
                crate::command::MAX_CONTACT_INVITATION_FILE_BYTES_V1 as u64,
            )?;
            s.key(3)?;
            s.data(2, bytes)?;
            s.key(4)?;
            s.boolean(*complete)?;
        }
        UntrustedViewV1::RedactedDiagnostics {
            profiles,
            pending,
            retained_requests,
            views,
            subscriptions,
            resource_references,
            lifecycle,
        } => {
            s.head(5, 7)?;
            s.key(0)?;
            s.uint(u64::from(*profiles), 0, 4)?;
            s.key(1)?;
            s.uint(u64::from(*pending), 0, 8)?;
            s.key(2)?;
            s.uint(u64::from(*retained_requests), 0, 64)?;
            s.key(3)?;
            s.uint(u64::from(*views), 0, 8)?;
            s.key(4)?;
            s.uint(u64::from(*subscriptions), 0, 2)?;
            s.key(5)?;
            s.uint(u64::from(*resource_references), 0, 256)?;
            s.key(6)?;
            s.head(0, u64::from(lifecycle.number()))?;
        }
        UntrustedViewV1::InertNavigation {
            action,
            profile,
            conversation,
        } => {
            s.head(
                5,
                1 + u64::from(profile.is_some()) + u64::from(conversation.is_some()),
            )?;
            s.key(0)?;
            s.head(0, u64::from(action.number()))?;
            if let Some(profile) = profile {
                s.key(1)?;
                s.reference(profile, Some(RK::Profile))?;
            }
            if let Some(conversation) = conversation {
                s.key(2)?;
                s.reference(conversation, Some(RK::Conversation))?;
            }
        }
        UntrustedViewV1::LifecycleObservation { state, terminal } => {
            s.head(5, 2)?;
            s.key(0)?;
            s.head(0, u64::from(state.number()))?;
            s.key(1)?;
            s.boolean(*terminal)?;
        }
        UntrustedViewV1::DeliveryObservation {
            operation,
            delivery,
        } => {
            s.head(5, 2)?;
            s.key(0)?;
            s.reference(operation, Some(RK::Operation))?;
            s.key(1)?;
            s.head(0, u64::from(delivery.number()))?;
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Fixed nonrecursive view alternatives preserve exact field order."
)]
fn decode_view<'a>(r: &mut Reader<'a>, kind: ViewKindV1) -> Result<UntrustedViewV1<'a>> {
    let size = r.head(5)?;
    let value = match kind {
        ViewKindV1::ContactOperationList => {
            require(matches!(size, 1 | 2))?;
            r.key(0)?;
            let entries = r.contact_operations()?;
            let cursor = if size == 2 {
                r.key(1)?;
                Some(r.reference(Some(RK::Cursor))?)
            } else {
                None
            };
            UntrustedViewV1::ContactOperationList { entries, cursor }
        }
        ViewKindV1::ContactAbandonmentPreview => {
            require(size == 3)?;
            r.key(0)?;
            let intent = r.reference(Some(RK::Intent))?;
            r.key(1)?;
            let operation = r.reference(Some(RK::ContactOperation))?;
            r.key(2)?;
            let peer_identity = r.fixed::<32>()?;
            UntrustedViewV1::ContactAbandonmentPreview {
                intent,
                operation,
                peer_identity,
            }
        }
        ViewKindV1::ContactAbandonmentOutcome => {
            require(size == 1)?;
            r.key(0)?;
            let operation = r.reference(Some(RK::ContactOperation))?;
            UntrustedViewV1::ContactAbandonmentOutcome { operation }
        }
        ViewKindV1::ConversationList => {
            require(matches!(size, 1 | 2))?;
            r.key(0)?;
            let entries = r.conversations()?;
            let cursor = if size == 2 {
                r.key(1)?;
                Some(r.reference(Some(RK::Cursor))?)
            } else {
                None
            };
            UntrustedViewV1::ConversationList { entries, cursor }
        }
        ViewKindV1::ProfileList => {
            require(size == 1)?;
            r.key(0)?;
            let entries = r.profiles()?;
            UntrustedViewV1::ProfileList { entries }
        }
        ViewKindV1::Lifecycle => {
            require(size == 1)?;
            r.key(0)?;
            let state = r.selector()?;
            UntrustedViewV1::Lifecycle { state }
        }
        ViewKindV1::Initialization => {
            require(size == 2)?;
            r.key(0)?;
            let state = r.selector()?;
            r.key(1)?;
            let progress = r.selector()?;
            UntrustedViewV1::Initialization { state, progress }
        }
        ViewKindV1::LockStatus => {
            require(size == 2)?;
            r.key(0)?;
            let state = r.selector()?;
            r.key(1)?;
            let cleanup = r.selector()?;
            UntrustedViewV1::LockStatus { state, cleanup }
        }
        ViewKindV1::LifecycleSubscription => {
            require(size == 3)?;
            r.key(0)?;
            let subscription_token = r.token()?;
            r.key(1)?;
            r.uint(1, 1)?;
            r.key(2)?;
            let state = r.selector()?;
            UntrustedViewV1::LifecycleSubscription {
                subscription_token,
                state,
            }
        }
        ViewKindV1::Detached => {
            require(size == 1)?;
            r.key(0)?;
            let cleanup = r.selector()?;
            UntrustedViewV1::Detached { cleanup }
        }
        ViewKindV1::ContactComparison => {
            require(size == 3)?;
            r.key(0)?;
            let intent = r.reference(Some(RK::Intent))?;
            r.key(1)?;
            let safety_code = r.fixed::<32>()?;
            r.key(2)?;
            r.uint(0, 0)?;
            UntrustedViewV1::ContactComparison {
                intent,
                safety_code,
            }
        }
        ViewKindV1::Contact => {
            require(size == 2)?;
            r.key(0)?;
            let contact = r.reference(Some(RK::Contact))?;
            r.key(1)?;
            let application = r.selector()?;
            UntrustedViewV1::Contact {
                contact,
                application,
            }
        }
        ViewKindV1::Conversation => {
            require(size == 2)?;
            r.key(0)?;
            let conversation = r.reference(Some(RK::Conversation))?;
            r.key(1)?;
            let contact = r.reference(Some(RK::Contact))?;
            UntrustedViewV1::Conversation {
                conversation,
                contact,
            }
        }
        ViewKindV1::MessagePage => {
            require((2..=3).contains(&size))?;
            r.key(0)?;
            let conversation = r.reference(Some(RK::Conversation))?;
            r.key(1)?;
            let items = r.messages()?;
            let cursor = if size == 3 {
                r.key(2)?;
                Some(r.reference(Some(RK::Cursor))?)
            } else {
                None
            };
            UntrustedViewV1::MessagePage {
                conversation,
                items,
                cursor,
            }
        }
        ViewKindV1::SearchPage => {
            require((3..=4).contains(&size))?;
            r.key(0)?;
            let conversation = r.reference(Some(RK::Conversation))?;
            r.key(1)?;
            let query = r.text(1, 256)?;
            r.key(2)?;
            let items = r.messages()?;
            let cursor = if size == 4 {
                r.key(3)?;
                Some(r.reference(Some(RK::Cursor))?)
            } else {
                None
            };
            UntrustedViewV1::SearchPage {
                conversation,
                query,
                items,
                cursor,
            }
        }
        ViewKindV1::DraftPreview => {
            require(size == 3)?;
            r.key(0)?;
            let draft = r.reference(Some(RK::Draft))?;
            r.key(1)?;
            let conversation = r.reference(Some(RK::Conversation))?;
            r.key(2)?;
            let body = r.text(1, r.limits.text)?;
            UntrustedViewV1::DraftPreview {
                draft,
                conversation,
                body,
            }
        }
        ViewKindV1::Operation => {
            require(size == 3)?;
            r.key(0)?;
            let operation = r.reference(Some(RK::Operation))?;
            r.key(1)?;
            let application = r.selector()?;
            r.key(2)?;
            let delivery = r.selector()?;
            UntrustedViewV1::Operation {
                operation,
                application,
                delivery,
            }
        }
        ViewKindV1::DeliverySubscription => {
            require(size == 4)?;
            r.key(0)?;
            let subscription_token = r.token()?;
            r.key(1)?;
            r.uint(1, 1)?;
            r.key(2)?;
            let operation = r.reference(Some(RK::Operation))?;
            r.key(3)?;
            let delivery = r.selector()?;
            UntrustedViewV1::DeliverySubscription {
                subscription_token,
                operation,
                delivery,
            }
        }
        ViewKindV1::Cancellation => {
            require(size == 3)?;
            r.key(0)?;
            let target_request = r.reference(Some(RK::Request))?;
            r.key(1)?;
            let disposition = r.selector()?;
            r.key(2)?;
            let target_effect = r.selector()?;
            UntrustedViewV1::Cancellation {
                target_request,
                disposition,
                target_effect,
            }
        }
        ViewKindV1::RecoveryPreview => {
            require(size == 10)?;
            r.key(0)?;
            let intent = r.reference(Some(RK::Intent))?;
            r.key(1)?;
            let target_device = r.fixed::<32>()?;
            r.key(2)?;
            let source_device = r.fixed::<32>()?;
            r.key(3)?;
            let recovery_authority = r.fixed::<32>()?;
            r.key(4)?;
            let expiry_bucket = r.number(0, u64::MAX)?;
            r.key(5)?;
            let conversations = r.recovery()?;
            r.key(6)?;
            let range_start = r.number(0, u64::MAX)?;
            r.key(7)?;
            let range_end = r.number(0, u64::MAX)?;
            r.key(8)?;
            let live_count = r.number(0, u64::from(u32::MAX))?;
            r.key(9)?;
            let tombstone_count = r.number(0, u64::from(u32::MAX))?;
            UntrustedViewV1::RecoveryPreview {
                intent,
                target_device,
                source_device,
                recovery_authority,
                expiry_bucket,
                conversations,
                range_start,
                range_end,
                live_count,
                tombstone_count,
            }
        }
        ViewKindV1::RecoveryCandidate => {
            require(size == 3)?;
            r.key(0)?;
            let candidate = r.reference(Some(RK::RecoveryCandidate))?;
            r.key(1)?;
            let target_device = r.fixed::<32>()?;
            r.key(2)?;
            let expiry_bucket = r.number(0, u64::MAX)?;
            UntrustedViewV1::RecoveryCandidate {
                candidate,
                target_device,
                expiry_bucket,
            }
        }
        ViewKindV1::RecoveryOutcome => {
            require(size == 3)?;
            r.key(0)?;
            let operation = r.reference(Some(RK::Operation))?;
            r.key(1)?;
            let application = r.selector()?;
            r.key(2)?;
            let propagation = r.selector()?;
            UntrustedViewV1::RecoveryOutcome {
                operation,
                application,
                propagation,
            }
        }
        ViewKindV1::RevocationPreview => {
            require(size == 4)?;
            r.key(0)?;
            let intent = r.reference(Some(RK::Intent))?;
            r.key(1)?;
            let device = r.reference(Some(RK::Device))?;
            r.key(2)?;
            let target_device = r.fixed::<32>()?;
            r.key(3)?;
            let target_is_current_device = r.boolean()?;
            UntrustedViewV1::RevocationPreview {
                intent,
                device,
                target_device,
                target_is_current_device,
            }
        }
        ViewKindV1::RevocationOutcome => {
            require(size == 3)?;
            r.key(0)?;
            let operation = r.reference(Some(RK::Operation))?;
            r.key(1)?;
            let application = r.selector()?;
            r.key(2)?;
            let propagation = r.selector()?;
            UntrustedViewV1::RevocationOutcome {
                operation,
                application,
                propagation,
            }
        }
        ViewKindV1::DeletionPreview => {
            require(size == 5)?;
            r.key(0)?;
            let intent = r.reference(Some(RK::Intent))?;
            r.key(1)?;
            let event = r.reference(Some(RK::OwnedEvent))?;
            r.key(2)?;
            let conversation = r.reference(Some(RK::Conversation))?;
            r.key(3)?;
            let preview = r.text(0, 256)?;
            r.key(4)?;
            r.uint(0, 0)?;
            UntrustedViewV1::DeletionPreview {
                intent,
                event,
                conversation,
                preview,
            }
        }
        ViewKindV1::DeletionOutcome => {
            require(size == 4)?;
            r.key(0)?;
            let operation = r.reference(Some(RK::Operation))?;
            r.key(1)?;
            let application = r.selector()?;
            r.key(2)?;
            let propagation = r.selector()?;
            r.key(3)?;
            r.uint(0, 0)?;
            UntrustedViewV1::DeletionOutcome {
                operation,
                application,
                propagation,
            }
        }
        ViewKindV1::HistoryImport => {
            require(size == 4)?;
            r.key(0)?;
            let candidate = r.reference(Some(RK::HistoryCandidate))?;
            r.key(1)?;
            let received_bytes: u32 =
                r.number(0, crate::command::MAX_HISTORY_IMPORT_BYTES_V1 as u64)?;
            r.key(2)?;
            let total_bytes: u32 =
                r.number(1, crate::command::MAX_HISTORY_IMPORT_BYTES_V1 as u64)?;
            r.key(3)?;
            let complete = r.boolean()?;
            relation(
                received_bytes <= total_bytes && (!complete || received_bytes == total_bytes),
            )?;
            UntrustedViewV1::HistoryImport {
                candidate,
                received_bytes,
                total_bytes,
                complete,
            }
        }
        ViewKindV1::ContactInvitation => {
            require(size == 5)?;
            r.key(0)?;
            let invitation = r.reference(Some(RK::ContactInvitation))?;
            r.key(1)?;
            let offset: u32 = r.number(
                0,
                crate::command::MAX_CONTACT_INVITATION_FILE_BYTES_V1 as u64,
            )?;
            r.key(2)?;
            let total_bytes: u32 = r.number(
                1,
                crate::command::MAX_CONTACT_INVITATION_FILE_BYTES_V1 as u64,
            )?;
            r.key(3)?;
            let bytes = r.bytes(1, crate::command::MAX_CONTACT_INVITATION_CHUNK_BYTES_V1)?;
            r.key(4)?;
            let complete = r.boolean()?;
            let chunk_bytes = u32::try_from(bytes.len()).map_err(|_| Error(Code::InvalidField))?;
            let end = offset
                .checked_add(chunk_bytes)
                .ok_or(Error(Code::InvalidField))?;
            relation(end <= total_bytes && complete == (end == total_bytes))?;
            UntrustedViewV1::ContactInvitation {
                invitation,
                offset,
                total_bytes,
                bytes,
                complete,
            }
        }
        ViewKindV1::RedactedDiagnostics => {
            require(size == 7)?;
            r.key(0)?;
            let profiles = r.number(0, 4)?;
            r.key(1)?;
            let pending = r.number(0, 8)?;
            r.key(2)?;
            let retained_requests = r.number(0, 64)?;
            r.key(3)?;
            let views = r.number(0, 8)?;
            r.key(4)?;
            let subscriptions = r.number(0, 2)?;
            r.key(5)?;
            let resource_references = r.number(0, 256)?;
            r.key(6)?;
            let lifecycle = r.selector()?;
            UntrustedViewV1::RedactedDiagnostics {
                profiles,
                pending,
                retained_requests,
                views,
                subscriptions,
                resource_references,
                lifecycle,
            }
        }
        ViewKindV1::InertNavigation => {
            require((1..=3).contains(&size))?;
            r.key(0)?;
            let action = r.selector()?;
            let profile = if action == NavigationActionV1::Profile {
                r.key(1)?;
                Some(r.reference(Some(RK::Profile))?)
            } else {
                None
            };
            let conversation = if action == NavigationActionV1::Conversation {
                r.key(2)?;
                Some(r.reference(Some(RK::Conversation))?)
            } else {
                None
            };
            relation(size == 1 + u64::from(profile.is_some()) + u64::from(conversation.is_some()))?;
            UntrustedViewV1::InertNavigation {
                action,
                profile,
                conversation,
            }
        }
        ViewKindV1::LifecycleObservation => {
            require(size == 2)?;
            r.key(0)?;
            let state = r.selector()?;
            r.key(1)?;
            let terminal = r.boolean()?;
            UntrustedViewV1::LifecycleObservation { state, terminal }
        }
        ViewKindV1::DeliveryObservation => {
            require(size == 2)?;
            r.key(0)?;
            let operation = r.reference(Some(RK::Operation))?;
            r.key(1)?;
            let delivery = r.selector()?;
            UntrustedViewV1::DeliveryObservation {
                operation,
                delivery,
            }
        }
    };
    view_relations(&value)?;
    Ok(value)
}

fn response_relations(record: &R<'_>) -> Result<()> {
    match record {
        R::TerminalNotice {
            command,
            completion,
            effect,
            refusal,
            ..
        } => {
            relation(if persistent(*command) {
                *effect != EffectDispositionV1::NotApplicable
            } else {
                *effect == EffectDispositionV1::NotApplicable
            })?;
            relation(match completion {
                CompletionV1::Succeeded => {
                    refusal.is_none()
                        && *effect
                            == if persistent(*command) {
                                EffectDispositionV1::Committed
                            } else {
                                EffectDispositionV1::NotApplicable
                            }
                }
                CompletionV1::Refused => refusal.is_some(),
            })
        }
        R::ViewReady {
            command, view_kind, ..
        } => relation(*view_kind == ViewKindV1::for_command(*command)),
        R::ObservationUpdate { view_kind, .. } => relation(matches!(
            view_kind,
            ViewKindV1::LifecycleObservation | ViewKindV1::DeliveryObservation
        )),
        R::Invalidation {
            state, terminal, ..
        } => terminal_state(*state, *terminal),
        R::ControlReceipt {
            control,
            disposition,
            ..
        } => relation(
            *control != ControlKindV1::ConsumeView
                && !(*control == ControlKindV1::StopObservation
                    && *disposition == ControlDispositionV1::Applied),
        ),
        _ => Ok(()),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the exact ten record shapes together for review."
)]
fn encode_response(s: &mut Sink<'_>, value: &UntrustedResponseEnvelopeV1<'_>) -> Result<()> {
    response_relations(&value.record)?;
    s.head(5, 5)?;
    s.key(0)?;
    s.data(2, RESPONSE_DOMAIN_V1)?;
    s.key(1)?;
    s.head(0, RESPONSE_VERSION_V1)?;
    s.key(2)?;
    s.token(value.attachment)?;
    s.key(3)?;
    s.head(0, u64::from(value.record.kind().number()))?;
    s.key(4)?;
    match &value.record {
        R::RequestRejected {
            request_number,
            command,
            refusal,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.uint(*request_number, 1, u64::MAX)?;
            s.key(1)?;
            s.head(0, u64::from(command.number()))?;
            s.key(2)?;
            s.head(0, u64::from(refusal.number()))?;
        }
        R::RequestAccepted {
            request_number,
            command,
            request,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.uint(*request_number, 1, u64::MAX)?;
            s.key(1)?;
            s.head(0, u64::from(command.number()))?;
            s.key(2)?;
            s.reference(request, Some(RK::Request))?;
        }
        R::TerminalNotice {
            request_number,
            command,
            request,
            terminal_token,
            completion,
            effect,
            refusal,
            view_token,
        } => {
            s.head(
                5,
                6 + u64::from(refusal.is_some()) + u64::from(view_token.is_some()),
            )?;
            s.key(0)?;
            s.uint(*request_number, 1, u64::MAX)?;
            s.key(1)?;
            s.head(0, u64::from(command.number()))?;
            s.key(2)?;
            s.reference(request, Some(RK::Request))?;
            s.key(3)?;
            s.token(terminal_token)?;
            s.key(4)?;
            s.head(0, u64::from(completion.number()))?;
            s.key(5)?;
            s.head(0, u64::from(effect.number()))?;
            if let Some(refusal) = refusal {
                s.key(6)?;
                s.head(0, u64::from(refusal.number()))?;
            }
            if let Some(token) = view_token {
                s.key(7)?;
                s.token(token)?;
            }
        }
        R::ViewReady {
            request_number,
            command,
            view_token,
            view_kind,
            projection_generation,
        } => {
            s.head(5, 5)?;
            s.key(0)?;
            s.uint(*request_number, 1, u64::MAX)?;
            s.key(1)?;
            s.head(0, u64::from(command.number()))?;
            s.key(2)?;
            s.token(view_token)?;
            s.key(3)?;
            s.head(0, u64::from(view_kind.number()))?;
            s.key(4)?;
            s.uint(*projection_generation, 1, u64::MAX)?;
        }
        R::ViewDelivery {
            control_number,
            view_token,
            projection_generation,
            remaining_age_ms,
            payload,
        } => {
            s.head(5, 6)?;
            s.key(0)?;
            s.uint(*control_number, 1, u64::MAX)?;
            s.key(1)?;
            s.token(view_token)?;
            s.key(2)?;
            s.uint(*projection_generation, 1, u64::MAX)?;
            s.key(3)?;
            s.uint(u64::from(*remaining_age_ms), 1, 5000)?;
            s.key(4)?;
            s.head(0, u64::from(payload.kind().number()))?;
            s.key(5)?;
            encode_view(s, payload)?;
        }
        R::ViewUnavailable {
            control_number,
            refusal,
        } => {
            s.head(5, 2)?;
            s.key(0)?;
            s.uint(*control_number, 1, u64::MAX)?;
            s.key(1)?;
            s.head(0, u64::from(refusal.number()))?;
        }
        R::ObservationUpdate {
            subscription_token,
            sequence,
            view_token,
            view_kind,
            projection_generation,
        } => {
            s.head(5, 5)?;
            s.key(0)?;
            s.token(subscription_token)?;
            s.key(1)?;
            s.uint(*sequence, 2, u64::MAX)?;
            s.key(2)?;
            s.token(view_token)?;
            s.key(3)?;
            s.head(0, u64::from(view_kind.number()))?;
            s.key(4)?;
            s.uint(*projection_generation, 1, u64::MAX)?;
        }
        R::ObservationEnded {
            subscription_token,
            sequence,
            reason,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.token(subscription_token)?;
            s.key(1)?;
            s.uint(*sequence, 2, u64::MAX)?;
            s.key(2)?;
            s.head(0, u64::from(reason.number()))?;
        }
        R::Invalidation {
            projection_generation,
            state,
            terminal,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.uint(*projection_generation, 1, u64::MAX)?;
            s.key(1)?;
            s.head(0, u64::from(state.number()))?;
            s.key(2)?;
            s.boolean(*terminal)?;
        }
        R::ControlReceipt {
            control_number,
            control,
            disposition,
        } => {
            s.head(5, 3)?;
            s.key(0)?;
            s.uint(*control_number, 1, u64::MAX)?;
            s.key(1)?;
            s.head(0, u64::from(control.number()))?;
            s.key(2)?;
            s.head(0, u64::from(disposition.number()))?;
        }
    }
    Ok(())
}

impl Reader<'_> {
    fn next_key_is(&self, key: u64) -> Result<bool> {
        let mut probe = Self {
            bytes: self.bytes,
            position: self.position,
            heads: self.heads,
            limits: self.limits,
        };
        Ok(probe.head(0)? == key)
    }
}

/// Decode exact response syntax while borrowing all variable-sized fields.
/// # Errors
/// Refuses wrong domains, noncanonical/oversized/malformed or contradictory values.
/// Success is not peer admission, authorized content, verified effect or cleanup.
#[allow(
    clippy::too_many_lines,
    reason = "Exact finite response grammar with no recursive decoder."
)]
pub fn decode_canonical_response_v1(
    bytes: &[u8],
    limits: ResponseDecodeLimitsV1,
) -> Result<UntrustedResponseEnvelopeV1<'_>> {
    if bytes.len() > limits.record {
        return Err(Error(Code::RecordLimit));
    }
    let mut r = Reader::new(bytes, limits);
    r.map(5)?;
    r.key(0)?;
    r.domain(RESPONSE_DOMAIN_V1)?;
    r.key(1)?;
    if r.head(0)? != RESPONSE_VERSION_V1 {
        return Err(Error(Code::UnsupportedVersion));
    }
    r.key(2)?;
    let attachment = r.token()?;
    r.key(3)?;
    let kind = r.selector()?;
    r.key(4)?;
    if matches!(
        kind,
        ResponseKindV1::ViewUnavailable
            | ResponseKindV1::ObservationEnded
            | ResponseKindV1::Invalidation
            | ResponseKindV1::ControlReceipt
    ) && bytes.len() > MAX_CONTROL_BYTES_V1
    {
        return Err(Error(Code::RecordLimit));
    }
    let record = match kind {
        ResponseKindV1::RequestRejected => {
            r.map(3)?;
            r.key(0)?;
            let request_number = r.uint(1, u64::MAX)?;
            r.key(1)?;
            let command = r.command()?;
            r.key(2)?;
            let refusal = r.selector()?;
            R::RequestRejected {
                request_number,
                command,
                refusal,
            }
        }
        ResponseKindV1::RequestAccepted => {
            r.map(3)?;
            r.key(0)?;
            let request_number = r.uint(1, u64::MAX)?;
            r.key(1)?;
            let command = r.command()?;
            r.key(2)?;
            let request = r.reference(Some(RK::Request))?;
            R::RequestAccepted {
                request_number,
                command,
                request,
            }
        }
        ResponseKindV1::TerminalNotice => {
            let count = r.head(5)?;
            require((6..=8).contains(&count))?;
            r.key(0)?;
            let request_number = r.uint(1, u64::MAX)?;
            r.key(1)?;
            let command = r.command()?;
            r.key(2)?;
            let request = r.reference(Some(RK::Request))?;
            r.key(3)?;
            let terminal_token = r.token()?;
            r.key(4)?;
            let completion = r.selector()?;
            r.key(5)?;
            let effect = r.selector()?;
            let refusal = if count > 6 && r.next_key_is(6)? {
                r.key(6)?;
                Some(r.selector()?)
            } else {
                None
            };
            let view_token = if count > 6 + u64::from(refusal.is_some()) {
                r.key(7)?;
                Some(r.token()?)
            } else {
                None
            };
            relation(count == 6 + u64::from(refusal.is_some()) + u64::from(view_token.is_some()))?;
            R::TerminalNotice {
                request_number,
                command,
                request,
                terminal_token,
                completion,
                effect,
                refusal,
                view_token,
            }
        }
        ResponseKindV1::ViewReady => {
            r.map(5)?;
            r.key(0)?;
            let request_number = r.uint(1, u64::MAX)?;
            r.key(1)?;
            let command = r.command()?;
            r.key(2)?;
            let view_token = r.token()?;
            r.key(3)?;
            let view_kind = r.selector()?;
            r.key(4)?;
            let projection_generation = r.uint(1, u64::MAX)?;
            R::ViewReady {
                request_number,
                command,
                view_token,
                view_kind,
                projection_generation,
            }
        }
        ResponseKindV1::ViewDelivery => {
            r.map(6)?;
            r.key(0)?;
            let control_number = r.uint(1, u64::MAX)?;
            r.key(1)?;
            let view_token = r.token()?;
            r.key(2)?;
            let projection_generation = r.uint(1, u64::MAX)?;
            r.key(3)?;
            let remaining_age_ms = r.number(1, 5000)?;
            r.key(4)?;
            let view_kind = r.selector()?;
            r.key(5)?;
            let payload = decode_view(&mut r, view_kind)?;
            R::ViewDelivery {
                control_number,
                view_token,
                projection_generation,
                remaining_age_ms,
                payload,
            }
        }
        ResponseKindV1::ViewUnavailable => {
            r.map(2)?;
            r.key(0)?;
            let control_number = r.uint(1, u64::MAX)?;
            r.key(1)?;
            let refusal = r.selector()?;
            R::ViewUnavailable {
                control_number,
                refusal,
            }
        }
        ResponseKindV1::ObservationUpdate => {
            r.map(5)?;
            r.key(0)?;
            let subscription_token = r.token()?;
            r.key(1)?;
            let sequence = r.uint(2, u64::MAX)?;
            r.key(2)?;
            let view_token = r.token()?;
            r.key(3)?;
            let view_kind = r.selector()?;
            r.key(4)?;
            let projection_generation = r.uint(1, u64::MAX)?;
            R::ObservationUpdate {
                subscription_token,
                sequence,
                view_token,
                view_kind,
                projection_generation,
            }
        }
        ResponseKindV1::ObservationEnded => {
            r.map(3)?;
            r.key(0)?;
            let subscription_token = r.token()?;
            r.key(1)?;
            let sequence = r.uint(2, u64::MAX)?;
            r.key(2)?;
            let reason = r.selector()?;
            R::ObservationEnded {
                subscription_token,
                sequence,
                reason,
            }
        }
        ResponseKindV1::Invalidation => {
            r.map(3)?;
            r.key(0)?;
            let projection_generation = r.uint(1, u64::MAX)?;
            r.key(1)?;
            let state = r.selector()?;
            r.key(2)?;
            let terminal = r.boolean()?;
            R::Invalidation {
                projection_generation,
                state,
                terminal,
            }
        }
        ResponseKindV1::ControlReceipt => {
            r.map(3)?;
            r.key(0)?;
            let control_number = r.uint(1, u64::MAX)?;
            r.key(1)?;
            let control = r.selector()?;
            r.key(2)?;
            let disposition = r.selector()?;
            R::ControlReceipt {
                control_number,
                control,
                disposition,
            }
        }
    };
    r.finish()?;
    UntrustedResponseEnvelopeV1::new(attachment, record)
}

fn encode_control(s: &mut Sink<'_>, value: &UntrustedControlRequestV1<'_>) -> Result<()> {
    s.head(5, 6)?;
    s.key(0)?;
    s.data(2, CONTROL_DOMAIN_V1)?;
    s.key(1)?;
    s.head(0, 1)?;
    s.key(2)?;
    s.token(value.attachment)?;
    s.key(3)?;
    s.uint(value.number, 1, u64::MAX)?;
    s.key(4)?;
    s.head(0, u64::from(value.control.kind().number()))?;
    s.key(5)?;
    match &value.control {
        C::ConsumeView { view_token } | C::ReleaseView { view_token } => {
            s.head(5, 1)?;
            s.key(0)?;
            s.token(view_token)?;
        }
        C::AcknowledgeTerminal {
            request,
            terminal_token,
        } => {
            s.head(5, 2)?;
            s.key(0)?;
            s.reference(request, Some(RK::Request))?;
            s.key(1)?;
            s.token(terminal_token)?;
        }
        C::StopObservation { subscription_token } => {
            s.head(5, 1)?;
            s.key(0)?;
            s.token(subscription_token)?;
        }
        C::ReleaseResource { resource } => {
            relation(resource.kind() != RK::Request)?;
            s.head(5, 1)?;
            s.key(0)?;
            s.reference(resource, None)?;
        }
    }
    Ok(())
}
fn small_reader(bytes: &[u8], maximum: usize) -> Result<Reader<'_>> {
    if !(1..=MAX_CONTROL_BYTES_V1).contains(&maximum) {
        return Err(Error(Code::InvalidLimits));
    }
    if bytes.len() > maximum {
        return Err(Error(Code::RecordLimit));
    }
    Ok(Reader::new(bytes, ResponseDecodeLimitsV1::default()))
}
/// Decode a GUI control candidate, never consume a resource or advance a sequence.
/// # Errors
/// Refuses noncanonical, wrong-kind, oversized or malformed data. The caller's
/// maximum must be 1..=1024; it cannot enlarge the compiled control budget.
pub fn decode_canonical_control_v1(
    bytes: &[u8],
    maximum: usize,
) -> Result<UntrustedControlRequestV1<'_>> {
    let mut r = small_reader(bytes, maximum)?;
    r.map(6)?;
    r.key(0)?;
    r.domain(CONTROL_DOMAIN_V1)?;
    r.key(1)?;
    if r.head(0)? != 1 {
        return Err(Error(Code::UnsupportedVersion));
    }
    r.key(2)?;
    let attachment = r.token()?;
    r.key(3)?;
    let number = r.uint(1, u64::MAX)?;
    r.key(4)?;
    let kind = r.selector()?;
    r.key(5)?;
    let control = match kind {
        ControlKindV1::ConsumeView => {
            r.map(1)?;
            r.key(0)?;
            C::ConsumeView {
                view_token: r.token()?,
            }
        }
        ControlKindV1::ReleaseView => {
            r.map(1)?;
            r.key(0)?;
            C::ReleaseView {
                view_token: r.token()?,
            }
        }
        ControlKindV1::AcknowledgeTerminal => {
            r.map(2)?;
            r.key(0)?;
            let request = r.reference(Some(RK::Request))?;
            r.key(1)?;
            C::AcknowledgeTerminal {
                request,
                terminal_token: r.token()?,
            }
        }
        ControlKindV1::StopObservation => {
            r.map(1)?;
            r.key(0)?;
            C::StopObservation {
                subscription_token: r.token()?,
            }
        }
        ControlKindV1::ReleaseResource => {
            r.map(1)?;
            r.key(0)?;
            C::ReleaseResource {
                resource: r.reference(None)?,
            }
        }
    };
    r.finish()?;
    UntrustedControlRequestV1::new(attachment, number, control)
}

fn encode_hello(s: &mut Sink<'_>, value: &UntrustedProtocolHelloV1<'_>) -> Result<()> {
    s.head(5, 6)?;
    s.key(0)?;
    s.data(2, PROTOCOL_DOMAIN_V1)?;
    s.key(1)?;
    s.head(0, 1)?;
    s.key(2)?;
    s.token(value.attachment)?;
    s.key(3)?;
    s.head(0, u64::from(value.role.number()))?;
    s.key(4)?;
    s.head(0, u64::from(value.lane.number()))?;
    s.key(5)?;
    s.head(0, 1)
}
/// Decode the exact fixed-suite declaration; this does not negotiate/admit a peer.
/// # Errors
/// Refuses wrong suite, role/lane, scope or syntax; maximum must be 1..=1024.
pub fn decode_canonical_protocol_hello_v1(
    bytes: &[u8],
    maximum: usize,
) -> Result<UntrustedProtocolHelloV1<'_>> {
    let mut r = small_reader(bytes, maximum)?;
    r.map(6)?;
    r.key(0)?;
    r.domain(PROTOCOL_DOMAIN_V1)?;
    r.key(1)?;
    if r.head(0)? != 1 {
        return Err(Error(Code::UnsupportedVersion));
    }
    r.key(2)?;
    let attachment = r.token()?;
    r.key(3)?;
    let role = r.selector()?;
    r.key(4)?;
    let lane = r.selector()?;
    r.key(5)?;
    if r.head(0)? != 1 {
        return Err(Error(Code::UnsupportedVersion));
    }
    r.finish()?;
    UntrustedProtocolHelloV1::new(attachment, role, lane)
}

fn response_limit(value: &UntrustedResponseEnvelopeV1<'_>) -> usize {
    if value.record.lane() == ProtocolLaneV1::Control {
        MAX_CONTROL_BYTES_V1
    } else {
        MAX_RESPONSE_BYTES_V1
    }
}
/// Preflight the exact encoded size, enforcing fields and complete lane budget.
/// # Errors
/// Refuses invalid/contradictory fields and oversize before any output writes.
pub fn encoded_response_len_v1(value: &UntrustedResponseEnvelopeV1<'_>) -> Result<usize> {
    let mut sink = Sink {
        output: None,
        position: 0,
        limit: response_limit(value),
    };
    encode_response(&mut sink, value)?;
    Ok(sink.position)
}
/// Encode one complete response into caller storage after a no-write preflight.
/// # Errors
/// Invalid fields or insufficient capacity leave the complete output unchanged.
pub fn encode_response_into_v1(
    value: &UntrustedResponseEnvelopeV1<'_>,
    output: &mut [u8],
) -> Result<usize> {
    let length = encoded_response_len_v1(value)?;
    if output.len() < length {
        return Err(Error(Code::BufferTooSmall));
    }
    let mut sink = Sink {
        output: Some(output),
        position: 0,
        limit: response_limit(value),
    };
    encode_response(&mut sink, value)?;
    Ok(sink.position)
}
/// Preflight a separate small control without writing or executing it.
/// # Errors
/// Refuses invalid control syntax or its complete 1024-byte budget.
pub fn encoded_control_len_v1(value: &UntrustedControlRequestV1<'_>) -> Result<usize> {
    let mut sink = Sink {
        output: None,
        position: 0,
        limit: MAX_CONTROL_BYTES_V1,
    };
    encode_control(&mut sink, value)?;
    Ok(sink.position)
}
/// Encode a control; short/invalid output is unchanged, unused tail untouched.
/// # Errors
/// Refuses invalid syntax or insufficient caller storage before writing.
pub fn encode_control_into_v1(
    value: &UntrustedControlRequestV1<'_>,
    output: &mut [u8],
) -> Result<usize> {
    let length = encoded_control_len_v1(value)?;
    if output.len() < length {
        return Err(Error(Code::BufferTooSmall));
    }
    let mut sink = Sink {
        output: Some(output),
        position: 0,
        limit: MAX_CONTROL_BYTES_V1,
    };
    encode_control(&mut sink, value)?;
    Ok(sink.position)
}
/// Preflight a fixed-suite declaration; no authority or runtime state is created.
/// # Errors
/// Refuses zero attachment or encoded-size overflow.
pub fn encoded_protocol_hello_len_v1(value: &UntrustedProtocolHelloV1<'_>) -> Result<usize> {
    let mut sink = Sink {
        output: None,
        position: 0,
        limit: MAX_CONTROL_BYTES_V1,
    };
    encode_hello(&mut sink, value)?;
    Ok(sink.position)
}
/// Encode a fixed-suite declaration into caller-owned storage, never transmit it.
/// # Errors
/// Invalid values or insufficient output refuse before writing any bytes.
pub fn encode_protocol_hello_into_v1(
    value: &UntrustedProtocolHelloV1<'_>,
    output: &mut [u8],
) -> Result<usize> {
    let length = encoded_protocol_hello_len_v1(value)?;
    if output.len() < length {
        return Err(Error(Code::BufferTooSmall));
    }
    let mut sink = Sink {
        output: Some(output),
        position: 0,
        limit: MAX_CONTROL_BYTES_V1,
    };
    encode_hello(&mut sink, value)?;
    Ok(sink.position)
}
