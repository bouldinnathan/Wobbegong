//! Cooperative per-handle exclusion on the session bus used by Secret Service.
//! No filesystem path or capability is published. This is not authorization
//! against a hostile same-UID process or coordination across independent buses.

use super::{ErrorKind, ErrorStage, LinuxStorageError, SecretStoreHandle, encode_hex, error};
use zbus::fdo::{DBusProxy, RequestNameFlags, RequestNameReply};
use zbus::names::OwnedUniqueName;

pub(super) struct HandleFence {
    connection: zbus::Connection,
    name: String,
    service_owner: Option<OwnedUniqueName>,
}

impl HandleFence {
    #[cfg(feature = "profile-creation-evidence")]
    pub(super) async fn release(self) -> Result<(), LinuxStorageError> {
        self.validate().await?;
        if !self
            .connection
            .release_name(self.name.as_str())
            .await
            .map_err(|_| unavailable())?
        {
            return Err(error(ErrorKind::RepositoryFenced, ErrorStage::WriterFence));
        }
        Ok(())
    }

    pub(super) async fn acquire(handle: SecretStoreHandle) -> Result<Self, LinuxStorageError> {
        let connection = zbus::Connection::session()
            .await
            .map_err(|_| unavailable())?;
        let name = format!(
            "org.wobbegong.Repository.h{}",
            encode_hex(&handle.as_bytes())
        );
        let reply = connection
            .request_name_with_flags(name.as_str(), RequestNameFlags::DO_NOT_QUEUE)
            .await
            .map_err(|value| match value {
                zbus::Error::NameTaken => {
                    error(ErrorKind::ConcurrentWriter, ErrorStage::WriterFence)
                }
                _ => unavailable(),
            })?;
        if reply != RequestNameReply::PrimaryOwner {
            return Err(error(ErrorKind::ConcurrentWriter, ErrorStage::WriterFence));
        }
        Ok(Self {
            connection,
            name,
            service_owner: None,
        })
    }

    // First use must follow the encrypted-service connection, which may activate
    // the service. Subsequent calls never accept a different observed owner.
    pub(super) async fn pin_service(&mut self) -> Result<(), LinuxStorageError> {
        let proxy = DBusProxy::new(&self.connection)
            .await
            .map_err(|_| unavailable())?;
        let owner = proxy
            .get_name_owner(
                "org.freedesktop.secrets"
                    .try_into()
                    .map_err(|_| unavailable())?,
            )
            .await
            .map_err(|_| unavailable())?;
        match &self.service_owner {
            None => self.service_owner = Some(owner),
            Some(expected) if expected == &owner => {}
            Some(_) => return Err(error(ErrorKind::RepositoryFenced, ErrorStage::WriterFence)),
        }
        self.validate().await
    }

    pub(super) async fn validate(&self) -> Result<(), LinuxStorageError> {
        if self.connection.is_closed() {
            return Err(error(ErrorKind::RepositoryFenced, ErrorStage::WriterFence));
        }
        let proxy = DBusProxy::new(&self.connection)
            .await
            .map_err(|_| unavailable())?;
        let owner = proxy
            .get_name_owner(self.name.as_str().try_into().map_err(|_| unavailable())?)
            .await
            .map_err(|_| error(ErrorKind::RepositoryFenced, ErrorStage::WriterFence))?;
        if Some(&owner) != self.connection.unique_name() {
            return Err(error(ErrorKind::RepositoryFenced, ErrorStage::WriterFence));
        }
        if let Some(expected) = &self.service_owner {
            let owner = proxy
                .get_name_owner(
                    "org.freedesktop.secrets"
                        .try_into()
                        .map_err(|_| unavailable())?,
                )
                .await
                .map_err(|_| error(ErrorKind::RepositoryFenced, ErrorStage::WriterFence))?;
            if &owner != expected {
                return Err(error(ErrorKind::RepositoryFenced, ErrorStage::WriterFence));
            }
        }
        Ok(())
    }
}

const fn unavailable() -> LinuxStorageError {
    error(ErrorKind::SecretServiceUnavailable, ErrorStage::WriterFence)
}
