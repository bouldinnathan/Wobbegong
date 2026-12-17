//! Real Linux pipe evidence for the bounded TLS attachment owner.
//!
//! Public test certificates and opaque synthetic records establish only local
//! transport behavior. They are not native admission, unlock or invalidation.

use super::*;
use crate::tls::fixtures::{CA_DER, CORE_DER, GUI_DER, public_test_pkcs8};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::AsFd,
    pipe::{PipeFlags, pipe_with},
};
use std::{thread, time::Duration, vec, vec::Vec};

const ATTACHMENT: [u8; 16] = [0x91; 16];
const ITERATIONS: usize = 32_768;
const WALL_BOUND: Duration = Duration::from_secs(10);
const CORE_CONTROL: [u8; 48] = [0xc4; 48];
const GUI_DATA: [u8; 64] = [0xd6; 64];
const RESERVED_CONTROL: [u8; 64] = [0xa7; 64];
const SHORT_DEADLINE_NS: u64 = SECOND_NS / 10;
const SHORT_UPPER_BOUND: Duration = Duration::from_millis(900);

fn pipe() -> (OwnedFd, OwnedFd) {
    pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC)
        .expect("nonblocking close-on-exec pipe must be available")
}

fn materials() -> (TlsPeerMaterialV1, TlsPeerMaterialV1) {
    let core_key = public_test_pkcs8(34);
    let core = TlsPeerMaterialV1::new(CORE_DER, &core_key, CA_DER, GUI_DER)
        .expect("public core material must be accepted");
    let gui_key = public_test_pkcs8(51);
    let gui = TlsPeerMaterialV1::new(GUI_DER, &gui_key, CA_DER, CORE_DER)
        .expect("public GUI material must be accepted");
    (core, gui)
}

fn owners() -> (LinuxPipeOwnerV1, LinuxPipeOwnerV1) {
    let (core_control_input, gui_control_output) = pipe();
    let (gui_control_input, core_control_output) = pipe();
    let (core_data_input, gui_data_output) = pipe();
    let (gui_data_input, core_data_output) = pipe();
    let core_pipes = LinuxPipeDescriptorsV1::new(
        core_control_input,
        core_control_output,
        core_data_input,
        core_data_output,
    )
    .expect("core pipe set must be valid");
    let gui_pipes = LinuxPipeDescriptorsV1::new(
        gui_control_input,
        gui_control_output,
        gui_data_input,
        gui_data_output,
    )
    .expect("GUI pipe set must be valid");
    let (core_material, gui_material) = materials();
    let core = LinuxPipeOwnerV1::core(core_material, ATTACHMENT, core_pipes)
        .expect("core owner must start");
    let gui =
        LinuxPipeOwnerV1::gui(gui_material, ATTACHMENT, gui_pipes).expect("GUI owner must start");
    (core, gui)
}

fn drive_pair(core: &mut LinuxPipeOwnerV1, gui: &mut LinuxPipeOwnerV1) {
    let started = std::time::Instant::now();
    for _ in 0..ITERATIONS {
        assert!(
            started.elapsed() < WALL_BOUND,
            "TLS owner pairing timed out"
        );
        let core_progress = core.poll_once().expect("core owner must remain available");
        let gui_progress = gui.poll_once().expect("GUI owner must remain available");
        if core.is_paired().expect("core pairing query must succeed")
            && gui.is_paired().expect("GUI pairing query must succeed")
        {
            return;
        }
        if !core_progress && !gui_progress {
            thread::yield_now();
        }
    }
    panic!("TLS owner pairing exceeded its iteration bound");
}

fn same(actual: &[u8], expected: &[u8], message: &str) {
    assert!(actual.eq(expected), "{message}");
}

#[test]
fn actual_owned_pipes_pair_and_exchange_opaque_records() {
    let (mut core, mut gui) = owners();
    drive_pair(&mut core, &mut gui);
    assert_eq!(
        core.queue_control(&CORE_CONTROL),
        Ok(TlsQueueResultV1::Queued)
    );
    assert_eq!(gui.queue_data(&GUI_DATA), Ok(TlsQueueResultV1::Queued));
    let started = std::time::Instant::now();
    let mut control = false;
    let mut data = false;
    for _ in 0..ITERATIONS {
        assert!(started.elapsed() < WALL_BOUND, "opaque exchange timed out");
        let mut progressed = core.poll_once().expect("core owner must remain available");
        progressed |= gui.poll_once().expect("GUI owner must remain available");
        if !control
            && let Some(record) = gui
                .take_application(TlsLaneV1::Control)
                .expect("GUI control receive must succeed")
        {
            same(record.as_bytes(), &CORE_CONTROL, "control body changed");
            control = true;
        }
        if !data
            && let Some(record) = core
                .take_application(TlsLaneV1::Data)
                .expect("core data receive must succeed")
        {
            same(record.as_bytes(), &GUI_DATA, "data body changed");
            data = true;
        }
        if control && data {
            core.close();
            gui.close();
            assert!(core.is_closed() && gui.is_closed(), "owners must close");
            return;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    panic!("opaque exchange exceeded its iteration bound");
}

struct PeerLane {
    input: OwnedFd,
    output: OwnedFd,
    write_pending: Vec<u8>,
    write_offset: usize,
    read_pending: Vec<u8>,
    read_offset: usize,
}

impl PeerLane {
    fn new(input: OwnedFd, output: OwnedFd) -> Self {
        Self {
            input,
            output,
            write_pending: Vec::with_capacity(CHUNK),
            write_offset: 0,
            read_pending: Vec::with_capacity(CHUNK),
            read_offset: 0,
        }
    }

    fn write_to_owner(&mut self, tls: &mut SecureClientTlsPairV1, lane: TlsLaneV1) -> bool {
        self.write_to_owner_limit(tls, lane, CHUNK)
    }

    fn write_to_owner_limit(
        &mut self,
        tls: &mut SecureClientTlsPairV1,
        lane: TlsLaneV1,
        limit: usize,
    ) -> bool {
        let mut progressed = false;
        if self.write_offset == self.write_pending.len() {
            self.write_pending.clear();
            self.write_offset = 0;
            let mut output = [0_u8; CHUNK];
            let count = tls
                .drain_tls(lane, &mut output)
                .expect("peer TLS drain must succeed");
            self.write_pending.extend_from_slice(&output[..count]);
            progressed = count != 0;
        }
        if self.write_offset < self.write_pending.len() {
            let end = self
                .write_offset
                .saturating_add(limit)
                .min(self.write_pending.len());
            match write(&self.output, &self.write_pending[self.write_offset..end]) {
                Ok(0) => panic!("live peer pipe must not make a zero write"),
                Ok(count) => {
                    self.write_offset += count;
                    progressed = true;
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(error) => panic!("peer pipe write failed: {error:?}"),
            }
        }
        assert!(
            self.write_pending.len() <= CHUNK,
            "peer write remainder grew"
        );
        progressed
    }

    fn read_from_owner(&mut self, tls: &mut SecureClientTlsPairV1, lane: TlsLaneV1) -> bool {
        let mut progressed = false;
        if self.read_offset < self.read_pending.len() {
            let used = tls
                .ingest_tls(lane, &self.read_pending[self.read_offset..])
                .expect("peer TLS ingest must succeed");
            self.read_offset += used;
            progressed = used != 0;
        }
        if self.read_offset == self.read_pending.len() {
            self.read_pending.clear();
            self.read_offset = 0;
            let mut input = [0_u8; CHUNK];
            match read(&self.input, &mut input) {
                Ok(0) => panic!("live peer pipe must not report EOF"),
                Ok(count) => {
                    self.read_pending.extend_from_slice(&input[..count]);
                    let used = tls
                        .ingest_tls(lane, &self.read_pending)
                        .expect("peer TLS ingest must succeed");
                    self.read_offset = used;
                    progressed = true;
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(error) => panic!("peer pipe read failed: {error:?}"),
            }
        }
        assert!(self.read_pending.len() <= CHUNK, "peer read remainder grew");
        progressed
    }
}

struct RawPeer {
    tls: SecureClientTlsPairV1,
    control: PeerLane,
    data: PeerLane,
}

impl RawPeer {
    fn step(&mut self, owner: &mut LinuxPipeOwnerV1, read_data: bool) -> bool {
        let mut progressed = self
            .control
            .write_to_owner(&mut self.tls, TlsLaneV1::Control);
        progressed |= self.data.write_to_owner(&mut self.tls, TlsLaneV1::Data);
        progressed |= owner.poll_once().expect("owner must remain available");
        progressed |= self
            .control
            .read_from_owner(&mut self.tls, TlsLaneV1::Control);
        if read_data {
            progressed |= self.data.read_from_owner(&mut self.tls, TlsLaneV1::Data);
        }
        progressed
    }
}

fn owner_with_raw_peer() -> (LinuxPipeOwnerV1, RawPeer) {
    let (owner_control_input, peer_control_output) = pipe();
    let (peer_control_input, owner_control_output) = pipe();
    let (owner_data_input, peer_data_output) = pipe();
    let (peer_data_input, owner_data_output) = pipe();
    let descriptors = LinuxPipeDescriptorsV1::new(
        owner_control_input,
        owner_control_output,
        owner_data_input,
        owner_data_output,
    )
    .expect("owner pipe set must be valid");
    let (core_material, gui_material) = materials();
    let owner = LinuxPipeOwnerV1::core(core_material, ATTACHMENT, descriptors)
        .expect("core owner must start");
    let peer_tls =
        SecureClientTlsPairV1::gui(gui_material, ATTACHMENT).expect("raw GUI peer must start");
    (
        owner,
        RawPeer {
            tls: peer_tls,
            control: PeerLane::new(peer_control_input, peer_control_output),
            data: PeerLane::new(peer_data_input, peer_data_output),
        },
    )
}

fn drive_raw_pair(owner: &mut LinuxPipeOwnerV1, peer: &mut RawPeer) {
    let started = std::time::Instant::now();
    for _ in 0..ITERATIONS {
        assert!(started.elapsed() < WALL_BOUND, "raw-peer pairing timed out");
        let progressed = peer.step(owner, true);
        if owner.is_paired().expect("owner pairing query must succeed") && peer.tls.is_paired() {
            return;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    panic!("raw-peer pairing exceeded its iteration bound");
}

fn witness_owner_data_would_block(owner: &mut LinuxPipeOwnerV1) -> bool {
    let state = owner.state.as_mut().expect("owner must remain open");
    if state.data.output.empty() {
        return false;
    }
    match write(&state.data.ends.output, state.data.output.remaining()) {
        Err(Errno::AGAIN) => true,
        Err(Errno::INTR) => false,
        Err(error) => panic!("retained owner data write failed: {error:?}"),
        Ok(0) => panic!("live owner pipe must not make a zero write"),
        Ok(count) => {
            state
                .data
                .output
                .advance(count)
                .expect("successful fixture write must advance exactly");
            false
        }
    }
}

// Deliberately make this owned pipe unusable as a TLS receive stream. Only the
// synthetic output-age fixture may discard this public padding; no TLS peer
// ingests it. Filling the actual pipe avoids assuming a particular capacity or
// changing pipe sizes, record limits or production retention policy.
fn prefill_output_age_pipe(owner: &LinuxPipeOwnerV1) {
    let state = owner.state.as_ref().expect("owner must remain open");
    let capacity = rustix::pipe::fcntl_getpipe_size(&state.data.ends.output)
        .expect("owned pipe capacity must be readable");
    assert!(
        (1..=1_048_576).contains(&capacity),
        "fixture pipe capacity out of bounds"
    );
    let padding = [0x5a_u8; CHUNK];
    let mut written = 0;
    let started = std::time::Instant::now();
    for _ in 0..ITERATIONS {
        assert!(started.elapsed() < WALL_BOUND, "raw padding fill timed out");
        match write(&state.data.ends.output, &padding) {
            Ok(0) => panic!("live fixture pipe made a zero write"),
            Ok(count) => {
                written += count;
                assert!(written <= capacity, "fixture exceeded actual pipe capacity");
            }
            Err(Errno::AGAIN) => return,
            Err(Errno::INTR) => {}
            Err(error) => panic!("fixture padding write failed: {error:?}"),
        }
    }
    panic!("raw padding fill exceeded its iteration bound");
}

#[test]
fn reserved_control_progresses_from_sender_with_actually_blocked_data() {
    let (mut owner, mut peer) = owner_with_raw_peer();
    drive_raw_pair(&mut owner, &mut peer);
    let data = vec![0xe3; 65_536];
    assert_eq!(owner.queue_data(&data), Ok(TlsQueueResultV1::Queued));
    let started = std::time::Instant::now();
    for _ in 0..ITERATIONS {
        assert!(started.elapsed() < WALL_BOUND, "data blockage timed out");
        let progressed = peer.step(&mut owner, false);
        if witness_owner_data_would_block(&mut owner) {
            break;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    assert!(
        witness_owner_data_would_block(&mut owner),
        "data pipe never returned EAGAIN"
    );

    for value in [1_u8, 2, 3] {
        assert_eq!(
            owner.queue_control(&[value; 32]),
            Ok(TlsQueueResultV1::Queued)
        );
    }
    assert_eq!(
        owner.queue_reserved_control(&RESERVED_CONTROL),
        Ok(TlsQueueResultV1::Queued)
    );
    let expected: [&[u8]; 4] = [&[1; 32], &[2; 32], &[3; 32], &RESERVED_CONTROL];
    let mut received = 0;
    let control_started = std::time::Instant::now();
    for _ in 0..ITERATIONS {
        assert!(
            control_started.elapsed() < WALL_BOUND,
            "reserved control progress timed out"
        );
        let progressed = peer.step(&mut owner, false);
        if let Some(record) = peer
            .tls
            .take_application(TlsLaneV1::Control)
            .expect("raw peer control receive must succeed")
        {
            same(
                record.as_bytes(),
                expected[received],
                "control FIFO changed",
            );
            received += 1;
        }
        assert!(
            witness_owner_data_would_block(&mut owner),
            "fresh data write did not remain blocked while control progressed"
        );
        if received == expected.len() {
            break;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    assert_eq!(received, expected.len(), "not all controls progressed");

    let recovery_started = std::time::Instant::now();
    for _ in 0..ITERATIONS {
        assert!(
            recovery_started.elapsed() < WALL_BOUND,
            "blocked data recovery timed out"
        );
        let progressed = peer.step(&mut owner, true);
        if let Some(record) = peer
            .tls
            .take_application(TlsLaneV1::Data)
            .expect("raw peer data receive must succeed")
        {
            same(record.as_bytes(), &data, "retained data body changed");
            peer.step(&mut owner, true);
            let state = owner.state.as_ref().expect("owner must remain open");
            assert!(state.data.queue.is_empty(), "data queue did not retire");
            assert!(
                !state.data.front_started,
                "data queue front remained active"
            );
            owner.close();
            peer.tls.close();
            return;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    panic!("blocked data recovery exceeded its iteration bound");
}

fn unpaired_owner() -> (LinuxPipeOwnerV1, [OwnedFd; 4]) {
    let (control_input, control_peer_output) = pipe();
    let (control_peer_input, control_output) = pipe();
    let (data_input, data_peer_output) = pipe();
    let (data_peer_input, data_output) = pipe();
    let descriptors =
        LinuxPipeDescriptorsV1::new(control_input, control_output, data_input, data_output)
            .expect("owner pipe set must be valid");
    let (material, _) = materials();
    let owner =
        LinuxPipeOwnerV1::core(material, ATTACHMENT, descriptors).expect("quiet owner must start");
    (
        owner,
        [
            control_peer_output,
            control_peer_input,
            data_peer_output,
            data_peer_input,
        ],
    )
}

#[test]
fn every_peer_end_loss_closes_the_owner() {
    for lost in 0..4 {
        let (mut owner, peers) = unpaired_owner();
        let mut peers: Vec<_> = peers.into();
        let removed = peers.swap_remove(lost);
        drop(removed);
        assert!(owner.poll_once().is_err(), "peer EOF/HUP was not refused");
        assert!(owner.is_closed(), "peer loss must close the owner");
    }
}

#[test]
fn held_application_is_withheld_after_peer_closure() {
    for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
        let (mut core, mut gui) = owners();
        drive_pair(&mut core, &mut gui);
        let body = if lane == TlsLaneV1::Control {
            CORE_CONTROL.as_slice()
        } else {
            GUI_DATA.as_slice()
        };
        let result = if lane == TlsLaneV1::Control {
            core.queue_control(body)
        } else {
            core.queue_data(body)
        };
        assert_eq!(result, Ok(TlsQueueResultV1::Queued));
        let started = std::time::Instant::now();
        loop {
            assert!(started.elapsed() < WALL_BOUND, "held record timed out");
            core.poll_once().expect("sender must remain available");
            gui.poll_once().expect("receiver must remain available");
            let held = gui
                .state
                .as_mut()
                .expect("GUI owner must remain open")
                .tls
                .owner_progress(lane)
                .expect("held-state query must succeed")
                .held_application;
            if held {
                break;
            }
        }
        drop(core);
        assert!(
            gui.take_application(lane).is_err(),
            "held record escaped after peer closure"
        );
        assert!(gui.is_closed(), "receiver must close after peer loss");
    }
}

fn assert_peer_observes_all_closed(peers: &[OwnedFd; 4]) {
    let mut descriptors = [
        PollFd::new(&peers[0], PollFlags::OUT),
        PollFd::new(&peers[1], PollFlags::IN),
        PollFd::new(&peers[2], PollFlags::OUT),
        PollFd::new(&peers[3], PollFlags::IN),
    ];
    poll(
        &mut descriptors,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .expect("peer close observation must succeed");
    for (index, descriptor) in descriptors.iter().enumerate() {
        let expected = if index % 2 == 0 {
            PollFlags::ERR
        } else {
            PollFlags::HUP
        };
        assert!(
            descriptor.revents().contains(expected),
            "owned end remained open"
        );
    }
}

#[test]
fn explicit_close_and_drop_release_all_four_owned_ends() {
    for explicit in [false, true] {
        let (mut owner, peers) = unpaired_owner();
        if explicit {
            owner.close();
            assert!(owner.is_closed(), "explicit close must fence owner");
        } else {
            drop(owner);
        }
        assert_peer_observes_all_closed(&peers);
    }
}

#[test]
fn quiet_handshake_expires_via_real_absolute_timerfd() {
    let (mut owner, _peers) = unpaired_owner();
    let started = std::time::Instant::now();
    while owner.wait_once().is_ok() {
        assert!(started.elapsed() < WALL_BOUND, "quiet wait exceeded bound");
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(4) && elapsed < WALL_BOUND,
        "quiet handshake did not use its fixed real deadline"
    );
    assert!(owner.is_closed(), "expired handshake must close owner");
}

#[test]
fn supplemental_timer_wakes_without_being_consumed_or_rearming_transport() {
    let (mut owner, _peers) = unpaired_owner();
    // Retire initial ClientHello output before measuring an otherwise quiet wait.
    for _ in 0..8 {
        if !owner.poll_once().unwrap() {
            break;
        }
    }
    let original = owner.state.as_ref().unwrap().handshake_deadline;
    let timer = timerfd_create(
        TimerfdClockId::Boottime,
        TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
    )
    .unwrap();
    timerfd_settime(
        &timer,
        TimerfdTimerFlags::empty(),
        &Itimerspec {
            it_interval: ns_timespec(0).unwrap(),
            it_value: ns_timespec(SHORT_DEADLINE_NS).unwrap(),
        },
    )
    .unwrap();
    let started = std::time::Instant::now();
    assert_eq!(owner.wait_once_with_wakeup(timer.as_fd()), Ok(false));
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(started.elapsed() < SHORT_UPPER_BOUND);
    assert_eq!(owner.state.as_ref().unwrap().handshake_deadline, original);
    let mut expirations = [0; 8];
    assert_eq!(read(&timer, &mut expirations), Ok(8));
    assert_eq!(u64::from_ne_bytes(expirations), 1);
    assert!(!owner.is_closed());
}

#[test]
fn supplementary_readiness_never_renews_original_age_and_hup_closes() {
    for lose_wakeup in [false, true] {
        let (mut owner, _peers) = unpaired_owner();
        for _ in 0..8 {
            if !owner.poll_once().unwrap() {
                break;
            }
        }
        let (wakeup, writer) = pipe();
        if lose_wakeup {
            drop(writer);
            assert!(owner.wait_once_with_wakeup(wakeup.as_fd()).is_err());
        } else {
            write(&writer, &[1]).unwrap();
            let state = owner.state.as_mut().unwrap();
            let deadline = state.clock.read().unwrap() + SHORT_DEADLINE_NS;
            // Synthetic shortened private deadline, no OS clock mutation.
            state.handshake_deadline = Some(deadline);
            state.arm_timer().unwrap();
            for _ in 0..4 {
                assert_eq!(owner.wait_once_with_wakeup(wakeup.as_fd()), Ok(false));
                assert_eq!(
                    owner.state.as_ref().unwrap().handshake_deadline,
                    Some(deadline)
                );
                thread::sleep(Duration::from_millis(10));
            }
            thread::sleep(Duration::from_millis(100));
            assert!(owner.wait_once_with_wakeup(wakeup.as_fd()).is_err());
            let mut unread = [0];
            assert_eq!(read(&wakeup, &mut unread), Ok(1));
            assert_eq!(unread, [1]);
        }
        assert!(owner.is_closed());
    }
}

#[test]
fn scoped_callback_cannot_retire_expired_receive_age_or_return_its_result() {
    use std::{cell::Cell, rc::Rc};
    struct ResultWitness(Rc<Cell<bool>>);
    impl Drop for ResultWitness {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    for explicitly_recheck in [false, true] {
        let (mut core, mut gui) = owners();
        drive_pair(&mut core, &mut gui);
        core.queue_control(&CORE_CONTROL).unwrap();
        for _ in 0..3 {
            core.poll_once().unwrap();
        }
        gui.poll_once().unwrap();
        let state = gui.state.as_mut().unwrap();
        assert!(
            state
                .tls
                .owner_progress(TlsLaneV1::Control)
                .unwrap()
                .held_application
        );
        let deadline = state.clock.read().unwrap() + SHORT_DEADLINE_NS;
        state.control.incoming_deadline = Some(deadline);
        state.arm_timer().unwrap();
        let dropped = Rc::new(Cell::new(false));
        let result = gui.with_application(TlsLaneV1::Control, |bytes, fence| {
            same(bytes, &CORE_CONTROL, "scoped input changed");
            assert_eq!(fence.deadline, deadline);
            fence.check_current()?;
            thread::sleep(Duration::from_millis(150));
            if explicitly_recheck {
                assert!(fence.check_current().is_err());
            }
            // Even ignoring a failed check cannot publish callback output.
            Ok(ResultWitness(Rc::clone(&dropped)))
        });
        assert!(result.is_err());
        assert!(dropped.get());
        assert!(gui.is_closed());
        assert!(core.poll_once().is_err());
        // This proves ordinary Drop, not erased caller copies or rolled-back effects.
    }
}

#[test]
fn shortened_quiet_handshake_uses_timerfd_before_fallback_poll() {
    let (mut owner, _peers) = unpaired_owner();
    {
        let state = owner.state.as_mut().expect("quiet owner must be open");
        let now = state.clock.read().expect("BOOTTIME must be readable");
        state.handshake_deadline = Some(
            now.checked_add(SHORT_DEADLINE_NS)
                .expect("short fixture deadline must fit"),
        );
        state.arm_timer().expect("short timer must arm");
    }
    let started = std::time::Instant::now();
    assert!(owner.wait_once().is_err(), "short quiet deadline survived");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(50) && elapsed < SHORT_UPPER_BOUND,
        "absolute timer did not wake before the ordinary poll fallback"
    );
    assert!(owner.is_closed(), "expired handshake must close owner");
}

#[test]
fn synthetic_short_output_age_is_not_renewed_by_pipe_trickle() {
    let (mut owner, mut peer) = owner_with_raw_peer();
    drive_raw_pair(&mut owner, &mut peer);
    prefill_output_age_pipe(&owner);
    let body = vec![0x74; 65_536];
    assert_eq!(owner.queue_data(&body), Ok(TlsQueueResultV1::Queued));
    let fill_started = std::time::Instant::now();
    while !witness_owner_data_would_block(&mut owner) {
        assert!(fill_started.elapsed() < WALL_BOUND, "data fill timed out");
        peer.step(&mut owner, false);
    }
    let retained_output = |owner: &mut LinuxPipeOwnerV1| {
        let state = owner.state.as_mut().expect("owner must remain open");
        let tls_bytes = state
            .tls
            .owner_progress(TlsLaneV1::Data)
            .expect("TLS output observation must succeed")
            .output_bytes;
        state
            .data
            .output
            .remaining()
            .len()
            .checked_add(tls_bytes)
            .expect("bounded retained output must fit")
    };
    let drain_limit = body.len() / 2;
    assert!(
        retained_output(&mut owner) > drain_limit,
        "measured record must remain blocked beyond the total drain budget"
    );
    let mut expiry_clock = OwnerClock::new().expect("independent pinned clock must open");
    let fixed_deadline = {
        let state = owner.state.as_mut().expect("owner must remain open");
        let now = state.clock.read().expect("BOOTTIME must be readable");
        let deadline = now
            .checked_add(SHORT_DEADLINE_NS)
            .expect("short fixture deadline must fit");
        state.data.wire_deadline = Some(deadline);
        state.arm_timer().expect("short output timer must arm");
        deadline
    };
    let started = std::time::Instant::now();
    let mut drained = 0;
    let mut sender_progress = false;
    let mut buffer = [0_u8; CHUNK];
    loop {
        assert!(
            started.elapsed() < SHORT_UPPER_BOUND,
            "synthetic output expiry loop exceeded its bound"
        );
        thread::sleep(Duration::from_millis(20));
        if drained < drain_limit {
            let limit = buffer.len().min(drain_limit - drained);
            match read(&peer.data.input, &mut buffer[..limit]) {
                Ok(0) => panic!("live data pipe reported EOF"),
                Ok(count) => drained += count,
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(error) => panic!("fixture data drain failed: {error:?}"),
            }
        }
        let pending_before = retained_output(&mut owner);
        if owner.poll_once().is_err() {
            let now = expiry_clock
                .read()
                .expect("expiry clock must remain current");
            assert!(
                now >= fixed_deadline,
                "owner failed before the original output deadline"
            );
            break;
        }
        let pending_after = retained_output(&mut owner);
        sender_progress |= pending_after < pending_before;
        assert!(
            pending_after != 0,
            "measured output fully drained before expiry"
        );
        let state = owner.state.as_ref().expect("owner must remain open");
        assert_eq!(
            state.data.wire_deadline,
            Some(fixed_deadline),
            "output progress renewed the retained deadline"
        );
    }
    assert!(
        drained != 0 && drained <= drain_limit,
        "fixture drain budget was not respected"
    );
    assert!(
        sender_progress,
        "fixture witnessed no retained sender output progress"
    );
    assert!(
        started.elapsed() < SHORT_UPPER_BOUND,
        "synthetic output deadline exceeded its bounded test window"
    );
    assert!(owner.is_closed(), "expired output must close owner");
}

#[test]
fn fully_drained_output_retires_wire_deadline() {
    let (mut owner, mut peer) = owner_with_raw_peer();
    drive_raw_pair(&mut owner, &mut peer);
    let body = vec![0x74; 65_536];
    assert_eq!(owner.queue_data(&body), Ok(TlsQueueResultV1::Queued));
    owner.poll_once().expect("first output turn must succeed");
    assert!(
        owner
            .state
            .as_ref()
            .expect("owner must remain open")
            .data
            .wire_deadline
            .is_some(),
        "queued output must establish a wire deadline"
    );
    let started = std::time::Instant::now();
    let mut received = false;
    for _ in 0..ITERATIONS {
        assert!(
            started.elapsed() < WALL_BOUND,
            "normal output retirement timed out"
        );
        let progressed = peer.step(&mut owner, true);
        if let Some(record) = peer
            .tls
            .take_application(TlsLaneV1::Data)
            .expect("valid TLS data receive must succeed")
        {
            assert!(!received, "peer received an unexpected extra record");
            same(record.as_bytes(), &body, "normal output body changed");
            received = true;
        }
        if received
            && owner
                .is_output_idle(TlsLaneV1::Data)
                .expect("output idle query must succeed")
        {
            assert!(
                owner
                    .state
                    .as_ref()
                    .expect("owner must remain open")
                    .data
                    .wire_deadline
                    .is_none(),
                "fully flushed output retained a wire deadline"
            );
            let state = owner.state.as_ref().expect("owner must remain open");
            assert!(state.data.queue.is_empty() && !state.data.front_started);
            assert!(state.data.output.empty());
            owner.close();
            assert!(owner.is_closed());
            return;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    panic!("normal output retirement exceeded its iteration bound");
}

#[test]
fn synthetic_short_input_age_is_not_renewed_by_tls_trickle() {
    let (mut owner, mut peer) = owner_with_raw_peer();
    drive_raw_pair(&mut owner, &mut peer);
    assert_eq!(
        peer.tls.queue_application(TlsLaneV1::Data, &GUI_DATA),
        Ok(TlsQueueResultV1::Queued)
    );
    assert!(
        peer.data
            .write_to_owner_limit(&mut peer.tls, TlsLaneV1::Data, 1),
        "first TLS byte was not written"
    );
    owner.poll_once().expect("first TLS byte must be retained");
    let fixed_deadline = {
        let state = owner.state.as_mut().expect("owner must remain open");
        assert!(
            state.data.incoming_deadline.is_some(),
            "partial TLS input did not establish retention"
        );
        let now = state.clock.read().expect("BOOTTIME must be readable");
        let deadline = now
            .checked_add(SHORT_DEADLINE_NS)
            .expect("short fixture deadline must fit");
        state.data.incoming_deadline = Some(deadline);
        state.arm_timer().expect("short input timer must arm");
        deadline
    };
    let started = std::time::Instant::now();
    let mut trickles = 1;
    loop {
        assert!(
            started.elapsed() < SHORT_UPPER_BOUND,
            "synthetic input expiry loop exceeded its bound"
        );
        thread::sleep(Duration::from_millis(20));
        if peer
            .data
            .write_to_owner_limit(&mut peer.tls, TlsLaneV1::Data, 1)
        {
            trickles += 1;
        }
        match owner.poll_once() {
            Ok(_) => {
                assert_eq!(
                    owner
                        .state
                        .as_ref()
                        .expect("owner must remain open")
                        .data
                        .incoming_deadline,
                    Some(fixed_deadline),
                    "input trickle renewed the retained deadline"
                );
                assert!(
                    !owner
                        .state
                        .as_mut()
                        .expect("owner must remain open")
                        .tls
                        .owner_progress(TlsLaneV1::Data)
                        .expect("partial input state must remain inspectable")
                        .held_application,
                    "partial TLS record became held application data"
                );
            }
            Err(_) => break,
        }
    }
    assert!(
        trickles > 1,
        "fixture did not exercise repeated input trickle"
    );
    assert!(
        started.elapsed() < SHORT_UPPER_BOUND,
        "synthetic input deadline exceeded its bounded test window"
    );
    assert!(owner.is_closed(), "expired input must close owner");
}
