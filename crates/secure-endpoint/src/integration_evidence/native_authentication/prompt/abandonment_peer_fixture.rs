//! Explicit false-consent peer for transport tests. Never a PAM/credential provider.
use super::super::{
    channel::{LocalTlsIdentityV1, TlsChannelErrorV1, TlsQueueResultV1},
    clock::Clock,
    process::Process,
};
use super::{
    ACK, AsFd, CONSENTED, Configuration, READY, REFUSED, Result, TlsLaneV1, Transport, bootstrap,
    checked, packet, parse_packet, receive_artifact, reject_lane,
};
use std::time::{Duration, Instant};

/// Execute an explicitly enabled process-protocol fixture with no credential/PAM.
/// Its CONSENTED record is a controlled false claim, never human/account acceptance.
/// Only the separate fixture binary calls this; the normal host has no fixture branch.
/// # Errors
/// Entry, exact-parent, protocol, artifact, clock or terminal-exchange refusal.
pub fn run_abandonment_peer_fixture() -> Result<()> {
    let process = Process::harden()?;
    let (parent, socket) = bootstrap::claim_prompt()?;
    let mut clock = Clock::new(Instant::now() + Duration::from_secs(15))?;
    let desktop = checked(
        wobbegong_secure_client_session::TrustedDesktopWaylandV1::from_renderer_environment(),
    )?;
    let _ = desktop;
    let (binding, public, fds) = loop {
        parent.check()?;
        process.check_startup()?;
        clock.check()?;
        if let Some((bytes, fds)) = bootstrap::receive_prompt(socket.as_fd(), parent.expected(), 6)?
        {
            let (binding, public) = parse_packet(&bytes, 1)?;
            break (binding, public, fds);
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    clock.bind(&binding)?;
    let identity = checked(LocalTlsIdentityV1::authentication_worker())?;
    let bytes = packet(2, &binding, identity.public_identity())?;
    while !bootstrap::send_prompt(socket.as_fd(), &bytes, &[])? {
        parent.check()?;
        process.check_startup()?;
        clock.check()?;
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(socket);
    let mut fds = fds.into_iter();
    let mut next = || fds.next().ok_or(REFUSED);
    let pipes = checked(super::super::channel::LinuxPipeDescriptorsV1::new(
        next()?,
        next()?,
        next()?,
        next()?,
    ))?;
    let assets = [next()?, next()?];
    let mut transport = checked(Transport::worker(
        checked(identity.bind_peer(public))?,
        binding.attempt,
        binding.challenge,
        binding.digest,
        pipes,
    ))?;
    let mut sent_ready = false;
    let configuration = loop {
        parent.check()?;
        process.check_startup()?;
        clock.check()?;
        checked(transport.poll_once())?;
        if checked(transport.is_paired())? {
            reject_lane(&mut transport, TlsLaneV1::Control)?;
            if !sent_ready {
                if checked(transport.queue_control(READY))? != TlsQueueResultV1::Queued {
                    return Err(REFUSED);
                }
                sent_ready = true;
            }
            if let Some(configuration) =
                checked(transport.with_application(TlsLaneV1::Data, |bytes, fence| {
                    fence.check_current()?;
                    Configuration::parse(bytes, &binding).map_err(|_| TlsChannelErrorV1)
                }))?
            {
                break configuration;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let [worker, exec] = assets;
    let _worker = receive_artifact(worker, configuration.worker)?;
    let _exec = receive_artifact(exec, configuration.exec)?;
    clock.ready()?;
    finish_fixture(
        &process,
        &parent,
        &mut clock,
        &mut transport,
        &configuration,
    )
}

fn finish_fixture(
    process: &Process,
    parent: &bootstrap::Parent,
    clock: &mut Clock,
    transport: &mut Transport,
    configuration: &Configuration,
) -> Result<()> {
    if configuration.abandonment.is_none() {
        return Err(REFUSED);
    }
    if configuration.request.username == "fixture_refuse" {
        return Err(REFUSED);
    }
    if configuration.request.username == "fixture_hold" {
        loop {
            parent.check()?;
            process.check_startup()?;
            clock.check()?;
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    if configuration.request.username != "fixture" {
        return Err(REFUSED);
    }
    // Explicitly synthetic: no password, broker, worker or PAM transaction runs.
    if checked(transport.queue_control(CONSENTED))? != TlsQueueResultV1::Queued {
        return Err(REFUSED);
    }
    loop {
        parent.check()?;
        process.check_startup()?;
        clock.check()?;
        checked(transport.poll_once())?;
        reject_lane(transport, TlsLaneV1::Data)?;
        if checked(
            transport.with_application(TlsLaneV1::Control, |bytes, fence| {
                fence.check_current()?;
                if bytes != ACK {
                    return Err(TlsChannelErrorV1);
                }
                Ok(())
            }),
        )?
        .is_some()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
