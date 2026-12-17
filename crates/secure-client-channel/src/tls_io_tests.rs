//! Linux anonymous-pipe evidence for independently driven TLS lanes.
//!
//! These tests use only public deterministic fixture credentials. They establish
//! transport mechanics, not native invalidation, authorization, unlock or runtime
//! admission.

use super::{
    SecureClientTlsPairV1, TlsLaneV1, TlsPeerMaterialV1, TlsQueueResultV1,
    fixtures::{CA_DER, CORE_DER, GUI_DER, public_test_pkcs8},
};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use std::{
    io::{ErrorKind, PipeReader, PipeWriter, Read, Write, pipe},
    thread,
    time::{Duration, Instant},
    vec,
    vec::Vec,
};

const IO_BOUND: Duration = Duration::from_secs(5);
const ITERATION_BOUND: usize = 16_384;
const MAX_PENDING_CIPHERTEXT: usize = 4096;
const MAX_BLOCKING_RECORDS: usize = 32;
const CORE_CONTROL_APPLICATION: [u8; 48] = [0xc7; 48];
const GUI_DATA_APPLICATION: [u8; 48] = [0xd3; 48];
const SYNTHETIC_INVALIDATION: [u8; 64] = [0xb5; 64];
const BLOCKED_DATA_CANARY: [u8; 32] = [0xe9; 32];
const MAX_CANARY_BYTES: usize = SYNTHETIC_INVALIDATION.len();

struct Direction {
    reader: PipeReader,
    writer: PipeWriter,
    write_pending: Vec<u8>,
    write_offset: usize,
    read_pending: Vec<u8>,
    read_offset: usize,
    scan_tail: Vec<u8>,
    saw_would_block: bool,
}

impl Direction {
    fn new() -> Self {
        let (reader, writer) = pipe().expect("anonymous pipe must be available");
        set_nonblocking(&reader);
        set_nonblocking(&writer);
        Self {
            reader,
            writer,
            write_pending: Vec::with_capacity(MAX_PENDING_CIPHERTEXT),
            write_offset: 0,
            read_pending: Vec::with_capacity(MAX_PENDING_CIPHERTEXT),
            read_offset: 0,
            scan_tail: Vec::with_capacity(MAX_CANARY_BYTES - 1),
            saw_would_block: false,
        }
    }

    #[allow(
        clippy::match_wild_err_arm,
        reason = "OS errors terminate with fixed test diagnostics, not backend text"
    )]
    fn transfer(
        &mut self,
        sender: &mut SecureClientTlsPairV1,
        receiver: &mut SecureClientTlsPairV1,
        lane: TlsLaneV1,
        drain_reader: bool,
    ) -> bool {
        let mut progressed = false;
        if self.write_offset == self.write_pending.len() {
            self.write_pending.clear();
            self.write_offset = 0;
            let mut output = [0_u8; MAX_PENDING_CIPHERTEXT];
            let count = sender
                .drain_tls(lane, &mut output)
                .expect("TLS output drain must remain available");
            if count != 0 {
                self.observe_ciphertext(&output[..count]);
                self.write_pending.extend_from_slice(&output[..count]);
                progressed = true;
            }
        }
        assert!(
            self.write_pending.len() <= MAX_PENDING_CIPHERTEXT,
            "ciphertext write remainder must stay bounded"
        );

        if self.write_offset < self.write_pending.len() {
            match self.writer.write(&self.write_pending[self.write_offset..]) {
                Ok(0) => panic!("live anonymous pipe must not make a zero write"),
                Ok(count) => {
                    self.write_offset += count;
                    progressed = true;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    self.saw_would_block = true;
                }
                Err(_) => panic!("anonymous pipe write must remain available"),
            }
        }

        if drain_reader {
            if self.read_offset < self.read_pending.len() {
                let consumed = receiver
                    .ingest_tls(lane, &self.read_pending[self.read_offset..])
                    .expect("TLS input must remain valid");
                self.read_offset += consumed;
                progressed |= consumed != 0;
            }
            if self.read_offset == self.read_pending.len() {
                self.read_pending.clear();
                self.read_offset = 0;
                let mut input = [0_u8; MAX_PENDING_CIPHERTEXT];
                match self.reader.read(&mut input) {
                    Ok(0) => panic!("live anonymous pipe must not report EOF"),
                    Ok(count) => {
                        self.read_pending.extend_from_slice(&input[..count]);
                        let consumed = receiver
                            .ingest_tls(lane, &self.read_pending)
                            .expect("TLS input must remain valid");
                        self.read_offset = consumed;
                        progressed = true;
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => panic!("anonymous pipe read must remain available"),
                }
            }
        }
        assert!(
            self.read_pending.len() <= MAX_PENDING_CIPHERTEXT,
            "ciphertext read remainder must stay bounded"
        );
        progressed
    }

    fn pending_ciphertext(&self) -> usize {
        self.write_pending.len() - self.write_offset
    }

    fn observe_ciphertext(&mut self, bytes: &[u8]) {
        let mut observed = Vec::with_capacity(self.scan_tail.len() + bytes.len());
        observed.extend_from_slice(&self.scan_tail);
        observed.extend_from_slice(bytes);
        for forbidden in [
            CORE_CONTROL_APPLICATION.as_slice(),
            GUI_DATA_APPLICATION.as_slice(),
            SYNTHETIC_INVALIDATION.as_slice(),
            BLOCKED_DATA_CANARY.as_slice(),
        ] {
            assert!(
                !observed
                    .windows(forbidden.len())
                    .any(|window| window == forbidden),
                "synthetic application canary must not appear in TLS bytes"
            );
        }
        let retained = observed.len().min(MAX_CANARY_BYTES - 1);
        self.scan_tail.clear();
        self.scan_tail
            .extend_from_slice(&observed[observed.len() - retained..]);
    }
}

struct PipePair {
    core_to_gui_control: Direction,
    gui_to_core_control: Direction,
    core_to_gui_data: Direction,
    gui_to_core_data: Direction,
}

impl PipePair {
    fn new() -> Self {
        Self {
            core_to_gui_control: Direction::new(),
            gui_to_core_control: Direction::new(),
            core_to_gui_data: Direction::new(),
            gui_to_core_data: Direction::new(),
        }
    }

    fn step(
        &mut self,
        core: &mut SecureClientTlsPairV1,
        gui: &mut SecureClientTlsPairV1,
        drain_core_to_gui_data: bool,
    ) -> bool {
        let mut progressed = self
            .core_to_gui_control
            .transfer(core, gui, TlsLaneV1::Control, true);
        progressed |= self
            .gui_to_core_control
            .transfer(gui, core, TlsLaneV1::Control, true);
        progressed |=
            self.core_to_gui_data
                .transfer(core, gui, TlsLaneV1::Data, drain_core_to_gui_data);
        progressed |= self
            .gui_to_core_data
            .transfer(gui, core, TlsLaneV1::Data, true);
        progressed
    }
}

fn set_nonblocking(fd: &impl std::os::fd::AsFd) {
    let flags = fcntl_getfl(fd).expect("anonymous pipe status flags must be readable");
    fcntl_setfl(fd, flags | OFlags::NONBLOCK)
        .expect("anonymous pipe must support nonblocking mode");
}

fn pair() -> (SecureClientTlsPairV1, SecureClientTlsPairV1, PipePair) {
    let core_key = public_test_pkcs8(34);
    let core_material = TlsPeerMaterialV1::new(CORE_DER, &core_key, CA_DER, GUI_DER)
        .expect("public core fixture must be accepted");
    let gui_key = public_test_pkcs8(51);
    let gui_material = TlsPeerMaterialV1::new(GUI_DER, &gui_key, CA_DER, CORE_DER)
        .expect("public GUI fixture must be accepted");
    let attachment = [0x6d; 16];
    let core = SecureClientTlsPairV1::core(core_material, attachment)
        .expect("core fixture configuration must succeed");
    let gui = SecureClientTlsPairV1::gui(gui_material, attachment)
        .expect("GUI fixture configuration must succeed");
    (core, gui, PipePair::new())
}

fn drive_pair(
    core: &mut SecureClientTlsPairV1,
    gui: &mut SecureClientTlsPairV1,
    pipes: &mut PipePair,
) {
    let deadline = Instant::now() + IO_BOUND;
    for _ in 0..ITERATION_BOUND {
        if core.is_paired() && gui.is_paired() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "anonymous-pipe TLS pairing timed out"
        );
        if !pipes.step(core, gui, true) {
            thread::yield_now();
        }
    }
    panic!("anonymous-pipe TLS pairing exceeded its iteration bound");
}

#[test]
fn actual_nonblocking_pipes_exchange_opaque_application_records() {
    let (mut core, mut gui, mut pipes) = pair();
    drive_pair(&mut core, &mut gui, &mut pipes);

    assert_eq!(
        core.queue_application(TlsLaneV1::Control, &CORE_CONTROL_APPLICATION),
        Ok(TlsQueueResultV1::Queued)
    );
    assert_eq!(
        gui.queue_application(TlsLaneV1::Data, &GUI_DATA_APPLICATION),
        Ok(TlsQueueResultV1::Queued)
    );
    let deadline = Instant::now() + IO_BOUND;
    let mut control_received = false;
    let mut data_received = false;
    for _ in 0..ITERATION_BOUND {
        assert!(Instant::now() < deadline, "application exchange timed out");
        let progressed = pipes.step(&mut core, &mut gui, true);
        if !control_received
            && let Some(record) = gui
                .take_application(TlsLaneV1::Control)
                .expect("GUI control receive must remain available")
        {
            assert!(
                record.as_bytes().eq(&CORE_CONTROL_APPLICATION),
                "GUI must decrypt the exact synthetic control body"
            );
            control_received = true;
        }
        if !data_received
            && let Some(record) = core
                .take_application(TlsLaneV1::Data)
                .expect("core data receive must remain available")
        {
            assert!(
                record.as_bytes().eq(&GUI_DATA_APPLICATION),
                "core must decrypt the exact synthetic data body"
            );
            data_received = true;
        }
        if control_received && data_received {
            core.close();
            gui.close();
            assert!(
                core.is_closed() && gui.is_closed(),
                "explicit close must fence both pairs"
            );
            return;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    panic!("application exchange exceeded its iteration bound");
}

#[test]
fn blocked_data_pipe_does_not_prevent_encrypted_control_progress() {
    let (mut core, mut gui, mut pipes) = pair();
    drive_pair(&mut core, &mut gui, &mut pipes);
    let blocked_data = vec![0xe9; 65_536];
    let deadline = Instant::now() + IO_BOUND;
    let mut queued_records = 0_usize;

    for _ in 0..ITERATION_BOUND {
        assert!(
            Instant::now() < deadline,
            "data-pipe backpressure witness timed out"
        );
        if queued_records < MAX_BLOCKING_RECORDS {
            match core
                .queue_application(TlsLaneV1::Data, &blocked_data)
                .expect("bounded data queueing must remain available")
            {
                TlsQueueResultV1::Queued => queued_records += 1,
                TlsQueueResultV1::Backpressure => {}
            }
        }
        let progressed = pipes.step(&mut core, &mut gui, false);
        if pipes.core_to_gui_data.saw_would_block {
            break;
        }
        assert!(
            queued_records < MAX_BLOCKING_RECORDS,
            "anonymous pipe did not exhibit bounded nonblocking backpressure"
        );
        if !progressed {
            thread::yield_now();
        }
    }
    assert!(
        pipes.core_to_gui_data.saw_would_block,
        "actual anonymous-pipe write must report WouldBlock"
    );
    assert!(
        pipes.core_to_gui_data.pending_ciphertext() != 0,
        "WouldBlock must retain pending ciphertext"
    );

    // Exercise control from the same sender whose data stream is blocked. Reset
    // the observation so success requires a fresh OS WouldBlock during control.
    pipes.core_to_gui_data.saw_would_block = false;
    assert_eq!(
        core.queue_application(TlsLaneV1::Control, &SYNTHETIC_INVALIDATION),
        Ok(TlsQueueResultV1::Queued)
    );
    let control_deadline = Instant::now() + IO_BOUND;
    let mut control_received = false;
    for _ in 0..ITERATION_BOUND {
        assert!(
            Instant::now() < control_deadline,
            "independent control progress timed out"
        );
        let progressed = pipes.step(&mut core, &mut gui, false);
        if let Some(record) = gui
            .take_application(TlsLaneV1::Control)
            .expect("GUI control receive must remain available")
        {
            assert!(
                record.as_bytes().eq(&SYNTHETIC_INVALIDATION),
                "GUI must decrypt the exact synthetic invalidation body"
            );
            assert!(
                pipes.core_to_gui_data.saw_would_block
                    && pipes.core_to_gui_data.pending_ciphertext() != 0,
                "blocked data ciphertext must remain pending during control progress"
            );
            control_received = true;
            break;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    assert!(
        control_received,
        "control exchange exceeded its iteration bound"
    );

    recover_first_record_and_close(&mut core, &mut gui, &mut pipes, &blocked_data);
}

fn recover_first_record_and_close(
    core: &mut SecureClientTlsPairV1,
    gui: &mut SecureClientTlsPairV1,
    pipes: &mut PipePair,
    blocked_data: &[u8],
) {
    let recovery_deadline = Instant::now() + IO_BOUND;
    for _ in 0..ITERATION_BOUND {
        assert!(
            Instant::now() < recovery_deadline,
            "retained data recovery timed out"
        );
        let progressed = pipes.step(core, gui, true);
        if let Some(record) = gui
            .take_application(TlsLaneV1::Data)
            .expect("GUI data receive must remain available")
        {
            assert!(
                record.as_bytes().eq(blocked_data),
                "GUI must decrypt the first retained maximum data record exactly"
            );
            core.close();
            gui.close();
            assert!(
                core.is_closed() && gui.is_closed(),
                "close must fence recovered pairs"
            );
            return;
        }
        if !progressed {
            thread::yield_now();
        }
    }
    panic!("retained data recovery exceeded its iteration bound");
}
