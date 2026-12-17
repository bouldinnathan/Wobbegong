//! Encrypted Secret Service proxies bound to one broker-resolved unique owner.
//! This binding alone supplies neither backend admission nor terminal authority.
use super::{ErrorKind, ErrorStage, LinuxStorageError, Service, error, map_secret_error};
use super::{
    external_write::witness::{Writer, process},
    writer_backend,
};
use std::os::fd::{AsFd, OwnedFd};
use zbus::{
    fdo::DBusProxy,
    names::{OwnedUniqueName, WellKnownName},
};

pub(super) async fn encrypted() -> Result<Session, LinuxStorageError> {
    let connection = zbus::Connection::session()
        .await
        .map_err(|_| unavailable())?;
    let broker = DBusProxy::new(&connection)
        .await
        .map_err(|_| unavailable())?;
    let name = WellKnownName::try_from("org.freedesktop.secrets").map_err(|_| unavailable())?;
    let owner = match broker.get_name_owner(name.clone().into()).await {
        Ok(owner) => owner,
        Err(zbus::fdo::Error::NameHasNoOwner(_)) => {
            // Preserve ordinary service activation, but never dispatch a secret
            // method to the well-known name or fall back to a plaintext session.
            broker
                .start_service_by_name(name.clone(), 0)
                .await
                .map_err(|_| unavailable())?;
            broker
                .get_name_owner(name.clone().into())
                .await
                .map_err(|_| unavailable())?
        }
        Err(_) => return Err(unavailable()),
    };
    let service = Service::encrypted_for_owner(&connection, owner.clone())
        .await
        .map_err(|value| map_secret_error(&value, ErrorStage::SecretServiceSession))?;
    let current = broker
        .get_name_owner(name.into())
        .await
        .map_err(|_| unavailable())?;
    if current != owner || connection.is_closed() {
        return Err(unavailable());
    }
    Ok(Session {
        connection,
        owner,
        service,
    })
}

fn unavailable() -> LinuxStorageError {
    error(
        ErrorKind::SecretServiceUnavailable,
        ErrorStage::SecretServiceSession,
    )
}

pub(super) struct Session {
    connection: zbus::Connection,
    owner: OwnedUniqueName,
    service: Service<'static>,
}

pub(super) struct QualifiedWriter {
    admitted: writer_backend::Admitted,
    pidfd: OwnedFd,
}
impl QualifiedWriter {
    pub(super) fn writer(&self) -> &Writer {
        self.admitted.writer()
    }
    pub(super) fn backend(&self) -> [u8; 32] {
        self.admitted.backend()
    }
}
impl Session {
    pub(super) fn service(&self) -> &Service<'static> {
        &self.service
    }
    pub(super) async fn validate(&self) -> Result<(), LinuxStorageError> {
        let broker = DBusProxy::new(&self.connection)
            .await
            .map_err(|_| unavailable())?;
        let owner = broker
            .get_name_owner(
                "org.freedesktop.secrets"
                    .try_into()
                    .map_err(|_| unavailable())?,
            )
            .await
            .map_err(|_| unavailable())?;
        if self.connection.is_closed() || owner != self.owner {
            return Err(unavailable());
        }
        Ok(())
    }
    pub(super) async fn qualify(&self) -> Result<Option<QualifiedWriter>, LinuxStorageError> {
        self.validate().await?;
        // Failure to admit this optional capability leaves the original conservative
        // journal path in place. A changed connection/owner still refuses dispatch.
        let result = self.capture_qualified().await.ok();
        self.validate().await?;
        Ok(result)
    }
    async fn capture_qualified(&self) -> Result<QualifiedWriter, LinuxStorageError> {
        let broker = DBusProxy::new(&self.connection)
            .await
            .map_err(|_| unavailable())?;
        let epoch = epoch(broker.get_id().await.map_err(|_| unavailable())?.as_str())?;
        let credentials = broker
            .get_connection_credentials(self.owner.clone().into())
            .await
            .map_err(|_| unavailable())?;
        let pid = credentials.process_id().ok_or_else(unavailable)?;
        let fd = credentials
            .process_fd()
            .ok_or_else(unavailable)?
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| unavailable())?;
        let writer = process::capture(&fd, pid, epoch, self.owner.as_str().to_owned())
            .map_err(|_| unavailable())?;
        let admitted = writer_backend::admit(&writer, &fd).map_err(|_| unavailable())?;
        Ok(QualifiedWriter {
            admitted,
            pidfd: fd,
        })
    }
    pub(super) async fn validate_qualified(
        &self,
        qualified: Option<&QualifiedWriter>,
    ) -> Result<(), LinuxStorageError> {
        self.validate().await?;
        if let Some(qualified) = qualified {
            let broker = DBusProxy::new(&self.connection)
                .await
                .map_err(|_| unavailable())?;
            let epoch = epoch(broker.get_id().await.map_err(|_| unavailable())?.as_str())?;
            if epoch != qualified.writer().bus_epoch
                || self.owner.as_str() != qualified.writer().unique_owner
            {
                return Err(unavailable());
            }
            let current = writer_backend::admit(qualified.writer(), &qualified.pidfd)
                .map_err(|_| unavailable())?;
            if current.backend() != qualified.backend() || current.writer() != qualified.writer() {
                return Err(unavailable());
            }
        }
        self.validate().await
    }
}
fn epoch(text: &str) -> Result<[u8; 16], LinuxStorageError> {
    if text.len() != 32 {
        return Err(unavailable());
    }
    let mut result = [0; 16];
    for (out, pair) in result.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let nibble = |b| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(unavailable()),
        };
        *out = nibble(pair[0])? * 16 + nibble(pair[1])?;
    }
    if result == [0; 16] {
        return Err(unavailable());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn broker_epoch_requires_canonical_nonzero_identity() {
        assert_eq!(
            epoch("0102030405060708090a0b0c0d0e0f10").unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
        for value in [
            "",
            "00000000000000000000000000000000",
            "0102030405060708090A0b0c0d0e0f10",
            "0102030405060708090a0b0c0d0e0f1",
            "é102030405060708090a0b0c0d0e0f10",
        ] {
            assert!(epoch(value).is_err());
        }
    }
}
