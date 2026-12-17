//! Fixed process entry: harden, one encrypted request, actual PAM, then exit.
use super::{
    ACK, CHECKED, READY, REFUSED, Result, bootstrap,
    channel::{
        LinuxAuthenticationPipeOwnerV1 as Transport, LinuxPipeDescriptorsV1, LocalTlsIdentityV1,
        TlsChannelErrorV1, TlsLaneV1, TlsQueueResultV1,
    },
    checked,
    clock::Clock,
    parse_request,
};
use crate::integration_evidence::{NativePamPolicySnapshotV1, NativePamWorkerV1};
use rustix::fd::{AsFd, OwnedFd};
use std::{
    thread,
    time::{Duration, Instant},
};

/// Fixed no-argument, empty-environment worker entry; always terminates the process.
///
/// Call only from the independently authorized dedicated executable, never from
/// a renderer, multithreaded embedding or in-process test runner. Requires the
/// checked private stdin bootstrap, null output, root cwd and no surplus fds.
/// Hardening precedes key generation and receipt of any credential. Public
/// certificates/binding metadata are the only unencrypted bootstrap content.
/// Actual PAM checking is fixed and cannot be replaced by a supplied callback.
///
/// The trusted broker must own the earlier deadline, lifecycle revocation and
/// exact kill/reaping. Synchronous PAM/NSS/filesystem calls cannot be preempted
/// here. Exit zero follows actual checks AND the encrypted retirement ACK; it is
/// not human presence, native authorization or proof of descendant quiescence.
/// No credential or diagnostic content is printed, including on caught panic.
pub fn run_native_authentication_worker_v1() -> ! {
    std::panic::set_hook(Box::new(|_| {}));
    let ok = std::panic::catch_unwind(run).is_ok_and(|result| result.is_ok());
    std::process::exit(i32::from(!ok));
}
fn tick(parent: &bootstrap::Parent, clock: &mut Clock) -> Result<()> {
    parent.check()?;
    clock.check()?;
    thread::sleep(Duration::from_millis(1));
    parent.check()?;
    clock.check()
}
fn forbid(transport: &mut Transport, lane: TlsLaneV1) -> Result<()> {
    checked(transport.with_application::<()>(lane, |_, _| Err(TlsChannelErrorV1)))?;
    Ok(())
}
fn run() -> Result<()> {
    let (parent, socket) = bootstrap::claim()?;
    let mut pam = checked(NativePamWorkerV1::harden())?;
    let mut clock = Clock::new(
        Instant::now()
            .checked_add(Duration::from_secs(120))
            .ok_or(REFUSED)?,
    )?;
    let (binding, public, pipes) = loop {
        parent.check()?;
        clock.check()?;
        checked(pam.check_environment())?;
        if let Some((bytes, fds)) = bootstrap::receive(socket.as_fd(), parent.expected(), 4)? {
            parent.check()?;
            clock.check()?;
            let (binding, public) = bootstrap::parse(&bytes, 1)?;
            clock.bind(&binding)?;
            let [ci, co, di, d_o]: [OwnedFd; 4] = checked(fds.try_into())?;
            break (
                binding,
                public,
                checked(LinuxPipeDescriptorsV1::new(ci, co, di, d_o))?,
            );
        }
        tick(&parent, &mut clock)?;
    };
    parent.check()?;
    clock.check()?;
    checked(pam.check_environment())?;
    let identity = checked(LocalTlsIdentityV1::authentication_worker())?;
    let bytes = bootstrap::packet(2, &binding, identity.public_identity())?;
    while !bootstrap::send(socket.as_fd(), &bytes, &[])? {
        tick(&parent, &mut clock)?;
    }
    parent.check()?;
    clock.check()?;
    drop(socket);
    let mut transport = checked(Transport::worker(
        checked(identity.bind_peer(public))?,
        binding.attempt,
        binding.challenge,
        binding.digest,
        pipes,
    ))?;
    let mut ready = false;
    let (request, password) = loop {
        parent.check()?;
        clock.check()?;
        checked(pam.check_environment())?;
        checked(transport.poll_once())?;
        if checked(transport.is_paired())? {
            if !ready {
                clock.ready()?;
                if checked(transport.queue_control(READY))? != TlsQueueResultV1::Queued {
                    return Err(REFUSED);
                }
                ready = true;
            }
            forbid(&mut transport, TlsLaneV1::Control)?;
            if let Some(request) =
                checked(transport.with_application(TlsLaneV1::Data, |bytes, fence| {
                    fence.check_current()?;
                    parse_request(bytes, &binding).map_err(|_| TlsChannelErrorV1)
                }))?
            {
                break request;
            }
        }
        tick(&parent, &mut clock)?;
    };
    parent.check()?;
    clock.check()?;
    checked(pam.check_environment())?;
    // No configurable policy path, backend or result injector exists here.
    let policy = checked(NativePamPolicySnapshotV1::open(
        request.module,
        request.helper,
    ))?;
    parent.check()?;
    clock.check()?;
    let deadline = clock.pam_deadline()?;
    checked(pam.check_password_and_account_once(policy, &request.username, password, deadline))?;
    parent.check()?;
    clock.check()?;
    finish(&parent, &mut clock, &mut transport)
}
fn finish(parent: &bootstrap::Parent, clock: &mut Clock, transport: &mut Transport) -> Result<()> {
    // Refuse already delivered duplicate credentials or unsolicited controls.
    checked(transport.poll_once())?;
    forbid(transport, TlsLaneV1::Data)?;
    forbid(transport, TlsLaneV1::Control)?;
    parent.check()?;
    clock.retiring()?;
    if checked(transport.queue_control(CHECKED))? != TlsQueueResultV1::Queued {
        return Err(REFUSED);
    }
    loop {
        parent.check()?;
        clock.check()?;
        checked(transport.poll_once())?;
        forbid(transport, TlsLaneV1::Data)?;
        let ack = checked(
            transport.with_application(TlsLaneV1::Control, |bytes, fence| {
                fence.check_current()?;
                if bytes != ACK {
                    return Err(TlsChannelErrorV1);
                }
                Ok(())
            }),
        )?
        .is_some();
        parent.check()?;
        clock.check()?;
        if ack {
            transport.close();
            return Ok(());
        }
        tick(parent, clock)?;
    }
}
