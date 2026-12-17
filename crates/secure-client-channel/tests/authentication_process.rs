//! Owned-process transport fixture only. No PAM, credentials or native permit.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux {
    use rustix::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        io::Errno,
        net::{
            AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
            SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, UCred,
            recvmsg, sendmsg, socketpair, sockopt,
        },
        pipe::{PipeFlags, pipe_with},
    };
    use std::{
        fs::File,
        io::{IoSlice, IoSliceMut},
        mem::MaybeUninit,
        process::{Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    use wobbegong_secure_client_channel::{
        LinuxAuthenticationPipeOwnerV1 as Owner, LinuxPipeDescriptorsV1, LocalTlsIdentityV1,
        TlsChannelErrorV1, TlsLaneV1, TlsPublicIdentityV1,
    };

    const DOMAIN: &[u8] = b"owned-authentication-transport-fixture/1";
    const REQUEST: &[u8] = b"public synthetic request; not a credential";
    const RESPONSE: &[u8] = b"public synthetic echo; not an authentication result";
    const FINISH: &[u8] = b"public finish";
    const FINISHED: &[u8] = b"public finished";
    type Result<T> = std::result::Result<T, ()>;

    fn check<T, E>(value: std::result::Result<T, E>) -> Result<T> {
        value.map_err(|_| ())
    }
    fn tick(deadline: Instant) -> Result<()> {
        if Instant::now() >= deadline {
            return Err(());
        }
        thread::sleep(Duration::from_millis(1));
        if Instant::now() >= deadline {
            return Err(());
        }
        Ok(())
    }
    struct OwnedChild(Child);
    impl OwnedChild {
        fn terminal(&mut self, deadline: Instant, success: bool) -> Result<()> {
            loop {
                if let Some(status) = check(self.0.try_wait())? {
                    return if status.success() == success {
                        Ok(())
                    } else {
                        Err(())
                    };
                }
                tick(deadline)?;
            }
        }
    }
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            // Only this unreaped direct fixture child; no PID lookup, group or
            // unrelated process. The fixture never spawns descendants.
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            let _ = self.0.kill();
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if matches!(self.0.try_wait(), Ok(Some(_))) {
                    return;
                }
                if tick(deadline).is_err() {
                    eprintln!("owned authentication fixture cleanup failed");
                    std::process::exit(1);
                }
            }
        }
    }
    fn public_packet(identity: &LocalTlsIdentityV1) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        for cert in [
            identity.public_identity().root_der(),
            identity.public_identity().leaf_der(),
        ] {
            bytes.extend_from_slice(&u16::try_from(cert.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(cert);
        }
        bytes
    }
    fn parse(mut bytes: &[u8]) -> Result<TlsPublicIdentityV1> {
        fn cert<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8]> {
            let n = usize::from(u16::from_be_bytes(
                bytes.get(..2).ok_or(())?.try_into().map_err(|_| ())?,
            ));
            if !(1..=4096).contains(&n) {
                return Err(());
            }
            let value = bytes.get(2..2 + n).ok_or(())?;
            *bytes = bytes.get(2 + n..).ok_or(())?;
            Ok(value)
        }
        bytes = bytes.strip_prefix(DOMAIN).ok_or(())?;
        let root = cert(&mut bytes)?;
        let leaf = cert(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(());
        }
        check(TlsPublicIdentityV1::new(root, leaf))
    }
    fn send(
        socket: BorrowedFd<'_>,
        bytes: &[u8],
        fds: &[BorrowedFd<'_>],
        deadline: Instant,
    ) -> Result<()> {
        loop {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut ancillary = SendAncillaryBuffer::new(&mut space);
            if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
                return Err(());
            }
            match sendmsg(
                socket,
                &[IoSlice::new(bytes)],
                &mut ancillary,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            ) {
                Ok(n) if n == bytes.len() => {
                    return if Instant::now() < deadline {
                        Ok(())
                    } else {
                        Err(())
                    };
                }
                Err(Errno::AGAIN) => tick(deadline)?,
                _ => return Err(()),
            }
        }
    }
    fn receive(
        socket: BorrowedFd<'_>,
        identity: UCred,
        pid: u32,
        rights: usize,
        deadline: Instant,
    ) -> Result<(TlsPublicIdentityV1, Vec<OwnedFd>)> {
        loop {
            let mut bytes = [0; 8300];
            let mut space =
                [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4), ScmCredentials(1))];
            let mut ancillary = RecvAncillaryBuffer::new(&mut space);
            let result = match recvmsg(
                socket,
                &mut [IoSliceMut::new(&mut bytes)],
                &mut ancillary,
                RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(result) => result,
                Err(Errno::AGAIN | Errno::INTR) => {
                    tick(deadline)?;
                    continue;
                }
                Err(_) => return Err(()),
            };
            let mut fds = Vec::new();
            let mut credential = false;
            let mut valid = result.bytes != 0
                && !result
                    .flags
                    .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
            for message in ancillary.drain() {
                match message {
                    RecvAncillaryMessage::ScmCredentials(actual) => {
                        valid &= !credential
                            && u32::try_from(actual.pid.as_raw_nonzero().get()) == Ok(pid)
                            && actual.uid == identity.uid
                            && actual.gid == identity.gid;
                        credential = true;
                    }
                    RecvAncillaryMessage::ScmRights(got) => fds.extend(got),
                    _ => valid = false,
                }
            }
            if !valid || !credential || fds.len() != rights || Instant::now() >= deadline {
                return Err(());
            }
            return Ok((parse(&bytes[..result.bytes])?, fds));
        }
    }
    fn pipe_set() -> Result<(LinuxPipeDescriptorsV1, [OwnedFd; 4])> {
        let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
        let (bi, wo) = check(pipe_with(flags))?;
        let (wi, bo) = check(pipe_with(flags))?;
        let (bdi, wdo) = check(pipe_with(flags))?;
        let (wdi, bdo) = check(pipe_with(flags))?;
        Ok((
            check(LinuxPipeDescriptorsV1::new(bi, bo, bdi, bdo))?,
            [wi, wo, wdi, wdo],
        ))
    }
    fn body(owner: &mut Owner, lane: TlsLaneV1, expected: &[u8]) -> Result<bool> {
        check(owner.with_application(lane, |bytes, fence| {
            fence.check_current()?;
            if !bytes.eq(expected) {
                return Err(TlsChannelErrorV1);
            }
            Ok(())
        }))
        .map(|v| v.is_some())
    }
    fn peer(case: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(8);
        let stdin = std::io::stdin();
        let socket = stdin.as_fd();
        let parent = check(sockopt::socket_peercred(socket))?;
        check(sockopt::set_socket_passcred(socket, true))?;
        // Generated here after exec. Only public certificates leave this process.
        let identity = check(LocalTlsIdentityV1::authentication_worker())?;
        send(socket, &public_packet(&identity), &[], deadline)?;
        let (public, fds) = receive(
            socket,
            parent,
            check(u32::try_from(parent.pid.as_raw_nonzero().get()))?,
            4,
            deadline,
        )?;
        let [ci, co, di, d_o]: [OwnedFd; 4] = fds.try_into().map_err(|_| ())?;
        let pipes = check(LinuxPipeDescriptorsV1::new(ci, co, di, d_o))?;
        if case == "exit" {
            return Ok(());
        }
        if case == "stall" {
            loop {
                tick(deadline)?;
            }
        }
        let mut owner = check(Owner::worker(
            check(identity.bind_peer(public))?,
            [1; 16],
            [2; 32],
            if case == "mismatch" { [9; 32] } else { [3; 32] },
            pipes,
        ))?;
        let mut seen = [false; 2];
        let mut finished = false;
        loop {
            let step = (|| {
                check(owner.poll_once())?;
                check(owner.is_paired())
            })();
            let Ok(paired) = step else {
                return if matches!(case, "mismatch" | "cancel") || finished {
                    Ok(())
                } else {
                    Err(())
                };
            };
            if paired && case != "cancel" {
                for (index, lane) in [TlsLaneV1::Control, TlsLaneV1::Data]
                    .into_iter()
                    .enumerate()
                {
                    if !seen[index] && body(&mut owner, lane, REQUEST)? {
                        check(if index == 0 {
                            owner.queue_control(RESPONSE)
                        } else {
                            owner.queue_data(RESPONSE)
                        })?;
                        seen[index] = true;
                    }
                }
                if seen.iter().all(|v| *v)
                    && !finished
                    && body(&mut owner, TlsLaneV1::Control, FINISH)?
                {
                    check(owner.queue_control(FINISHED))?;
                    finished = true;
                }
            }
            tick(deadline)?;
        }
    }
    fn spawn_peer(socket: OwnedFd, case: &str) -> Result<OwnedChild> {
        Ok(OwnedChild(check(
            Command::new(check(std::env::current_exe())?)
                .arg("--peer")
                .arg(case)
                .env_clear()
                .current_dir("/")
                .stdin(Stdio::from(File::from(socket)))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn(),
        )?))
    }
    fn parent(case: &str) -> Result<()> {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(6);
        let (socket, child_socket) = check(socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        ))?;
        check(sockopt::set_socket_passcred(&socket, true))?;
        check(sockopt::set_socket_passcred(&child_socket, true))?;
        let uid = check(sockopt::socket_peercred(&socket))?;
        let mut child = spawn_peer(child_socket, case)?;
        let identity = check(LocalTlsIdentityV1::authentication_broker())?;
        let (public, _) = receive(socket.as_fd(), uid, child.0.id(), 0, deadline)?;
        let (pipes, ends) = pipe_set()?;
        send(
            socket.as_fd(),
            &public_packet(&identity),
            &ends.each_ref().map(AsFd::as_fd),
            deadline,
        )?;
        drop(ends);
        drop(socket);
        let constructed = Owner::broker(
            check(identity.bind_peer(public))?,
            [1; 16],
            [2; 32],
            [3; 32],
            pipes,
        );
        let mut owner = match constructed {
            Ok(owner) => owner,
            Err(_) if case == "exit" => return child.terminal(deadline, true),
            Err(_) => return Err(()),
        };
        let mut queued = false;
        let mut finish_queued = false;
        let mut seen = [false; 2];
        loop {
            if Instant::now() >= deadline {
                return Err(());
            }
            if case == "stall" && start.elapsed() >= Duration::from_millis(200) {
                owner.close();
                check(child.0.kill())?;
                return child.terminal(Instant::now() + Duration::from_secs(2), false);
            }
            let step = owner.poll_once().and_then(|_| owner.is_paired());
            let Ok(paired) = step else {
                if !matches!(case, "mismatch" | "exit") {
                    return Err(());
                }
                owner.close();
                return child.terminal(deadline, true);
            };
            if Instant::now() >= deadline {
                return Err(());
            }
            if paired {
                if matches!(case, "mismatch" | "exit" | "stall") {
                    return Err(());
                }
                if case == "cancel" {
                    owner.close();
                    return child.terminal(deadline, true);
                }
                if !queued {
                    check(owner.queue_control(REQUEST))?;
                    check(owner.queue_data(REQUEST))?;
                    queued = true;
                }
                for (index, lane) in [TlsLaneV1::Control, TlsLaneV1::Data]
                    .into_iter()
                    .enumerate()
                {
                    if !seen[index] {
                        seen[index] = body(&mut owner, lane, RESPONSE)?;
                    }
                }
                if seen.iter().all(|v| *v) {
                    if !finish_queued {
                        check(owner.queue_control(FINISH))?;
                        finish_queued = true;
                    } else if body(&mut owner, TlsLaneV1::Control, FINISHED)? {
                        if check(child.0.try_wait())?.is_some() {
                            return Err(());
                        }
                        owner.close();
                        return child.terminal(deadline, true);
                    }
                }
            }
            tick(deadline)?;
        }
    }
    pub fn run() -> Result<()> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args.len() == 2
            && args[0] == "--peer"
            && ["normal", "mismatch", "exit", "stall", "cancel"].contains(&args[1].as_str())
        {
            return peer(&args[1]);
        }
        if !args.is_empty() {
            return Err(());
        }
        for case in ["normal", "mismatch", "exit", "stall", "cancel"] {
            parent(case).map_err(|()| {
                eprintln!("public transport fixture case failed: {case}");
            })?;
        }
        println!(
            "five owned-process authentication transport cases passed; no PAM or human admission"
        );
        Ok(())
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    if linux::run().is_err() {
        eprintln!("owned authentication transport fixture failed");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("Linux native fixture required");
        std::process::exit(1);
    }
}
