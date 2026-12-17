//! Private-fixture client: synthetic secrets only, explicit private bus and owner.
use std::{collections::HashMap, io::{self, Write}, time::Duration};
use oo7::{Secret, dbus::Service};

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 3);
    let connection = zbus::connection::Builder::address(args[1].as_str())?.build().await?;
    let owner = zbus::names::OwnedUniqueName::try_from(args[2].clone())?;
    let service = Service::encrypted_for_owner(&connection, owner.clone()).await?;
    let collection = service.session_collection().await?;
    assert!(!collection.is_locked().await?);
    let attrs = HashMap::from([("wbg-test", "owner-bound-synthetic-v1")]);
    let item = collection.create_item("Synthetic owner binding", &attrs,
        Secret::blob(b"synthetic-initial"), false, None).await?;
    assert_eq!(item.secret().await?.as_bytes(), b"synthetic-initial");
    item.set_secret(Secret::blob(b"synthetic-updated")).await?;
    assert_eq!(item.secret().await?.as_bytes(), b"synthetic-updated");
    let found = collection.search_items(&attrs).await?;
    assert_eq!(found.len(), 1);
    found[0].set_secret(Secret::blob(b"synthetic-searched")).await?;
    assert_eq!(found[0].secret().await?.as_bytes(), b"synthetic-searched");
    println!("READY encrypted-create-read-set-search-read");
    io::stdout().flush()?;
    let mut replacement = String::new();
    io::stdin().read_line(&mut replacement)?;
    let replacement = zbus::names::OwnedUniqueName::try_from(replacement.trim().to_owned())?;
    assert_ne!(owner, replacement);
    // An old object must not follow the well-known service to the replacement.
    assert!(item.set_secret(Secret::blob(b"must-not-reach-replacement")).await.is_err());
    assert!(found[0].secret().await.is_err());
    assert!(collection.search_items(&attrs).await.is_err());
    assert!(Service::encrypted_for_owner(&connection, owner).await.is_err());
    let fresh = Service::encrypted_for_owner(&connection, replacement).await?;
    let fresh_collection = fresh.session_collection().await?;
    assert!(fresh_collection.search_items(&attrs).await?.is_empty());
    let fresh_item = fresh_collection.create_item("Synthetic replacement", &attrs,
        Secret::blob(b"replacement-only"), false, None).await?;
    assert_eq!(fresh_item.secret().await?.as_bytes(), b"replacement-only");
    fresh_item.delete(None).await?;
    assert!(fresh_collection.search_items(&attrs).await?.is_empty());
    println!("PASS encrypted-owner-exit-refusal-replacement-create-read-delete");
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(25), run()).await?
}
