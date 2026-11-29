//! `backup-restore`: import secrets with the recovery key, then download every
//! room key of the server-side key backup, for joined and left rooms alike.

use std::collections::{BTreeMap, BTreeSet};
use std::pin::pin;

use anyhow::{Context, Result, bail};
use futures_util::{FutureExt, StreamExt};
use matrix_sdk::ruma::OwnedRoomId;
use matrix_sdk::ruma::api::client::backup::{get_backup_keys, get_latest_backup_info};
use matrix_sdk::{Client, EncryptionState};

use crate::commands::sync_once;
use crate::config::load_config;
use crate::session::{KeySharing, Paths, read_secret, restore};

pub async fn run() -> Result<()> {
    let config = load_config()?;
    let paths = Paths::from_env()?;
    let _lock = paths.lock().await?;
    let restored = restore(&config, &paths, KeySharing::VerifiedOnly).await?;
    let client = restored.client;
    sync_once(&client).await?;
    let encryption = client.encryption();
    encryption.wait_for_e2ee_initialization_tasks().await;

    // Like the Python skill: a passphrase may come from its own variable.
    let from_env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let key = match (
        from_env("MATRIX_RECOVERY_KEY"),
        from_env("MATRIX_RECOVERY_PASSPHRASE"),
    ) {
        (Some(key), _) => key,
        (None, Some(passphrase)) => passphrase,
        (None, None) => read_secret("MATRIX_RECOVERY_KEY", "Recovery key (or passphrase): ")?,
    };
    encryption
        .recovery()
        .recover(&key)
        .await
        .context("recovery from secret storage failed")?;
    drop(key);
    eprintln!(
        "Secrets imported; recovery state: {:?}",
        encryption.recovery().state()
    );

    // download_room_keys_for_room() returns Ok without downloading anything
    // when the store holds no backup key or version: require an active backup.
    let backups = encryption.backups();
    if !backups.are_enabled().await {
        bail!(
            "secrets imported, but key backup is not active on this device (no backup on the server, or the secret storage holds no backup key); no room keys downloaded"
        );
    }

    let summary = import_room_keys(&client).await;
    // Ok also when the backup holds no keys for a room: count rooms checked.
    println!(
        "Key backup checked for {} encrypted room(s); the keys found there were imported.",
        summary.checked
    );
    println!(
        "Room keys imported: {} new in {} joined room(s), {} new in {} other room(s) (left or never joined).",
        summary.joined.keys, summary.joined.rooms, summary.other.keys, summary.other.rooms
    );
    if let Some((keys, rooms)) = summary.held {
        println!("The key backup holds {keys} room key(s) for {rooms} room(s).");
    }
    println!(
        "Key backup enabled: {}",
        if backups.are_enabled().await {
            "yes"
        } else {
            "no"
        }
    );
    if !summary.failed.is_empty() {
        bail!(
            "key download failed for {} room(s): {}",
            summary.failed.len(),
            summary.failed.join("; ")
        );
    }
    Ok(())
}

/// Rooms checked and room keys newly imported, of one kind of room.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Imported {
    pub rooms: usize,
    pub keys: usize,
}

#[derive(Debug, Default)]
pub(crate) struct Summary {
    /// Rooms whose keys were downloaded without an error.
    pub checked: usize,
    pub joined: Imported,
    /// Rooms the account is not joined to: left, invited, or never known.
    pub other: Imported,
    /// Room keys and rooms the backup holds, when it could be listed.
    pub held: Option<(usize, usize)>,
    /// One line per room (or for the listing) that failed.
    pub failed: Vec<String>,
}

/// Download the room keys of every room the key backup holds, joined or not,
/// into the store of CLIENT, whose key backup must be enabled.
///
/// matrix-sdk 0.20 downloads the whole backup only on its own
/// (`BackupDownloadStrategy::OneShot`, once, when a backup is first enabled,
/// errors only logged); its public import is per room. So the backup is
/// listed with one `GET /room_keys/keys`, and each of its rooms is
/// downloaded and imported with `Backups::download_room_keys_for_room`. When
/// the listing fails, the joined encrypted rooms are downloaded as before.
pub(crate) async fn import_room_keys(client: &Client) -> Summary {
    let backups = client.encryption().backups();
    let joined: BTreeSet<OwnedRoomId> = client
        .joined_rooms()
        .iter()
        .map(|room| room.room_id().to_owned())
        .collect();
    let mut summary = Summary::default();

    let rooms: Vec<OwnedRoomId> = match list_backup(client).await {
        Ok(held) => {
            summary.held = Some((held.values().sum(), held.len()));
            held.into_keys().collect()
        }
        Err(err) => {
            summary
                .failed
                .push(format!("listing the key backup: {err:#}"));
            let mut rooms = Vec::new();
            for room in client.joined_rooms() {
                // As read and send do: ask the server when the state is not
                // cached yet. A state that stays unknown counts as encrypted.
                match room.latest_encryption_state().await {
                    Ok(EncryptionState::NotEncrypted) => {}
                    Ok(EncryptionState::Encrypted | EncryptionState::Unknown) => {
                        rooms.push(room.room_id().to_owned())
                    }
                    Err(err) => summary.failed.push(format!(
                        "{}: cannot read the encryption state: {err}",
                        room.room_id()
                    )),
                }
            }
            rooms
        }
    };

    for room_id in rooms {
        // The keys this download imports, as matrix-sdk reports them. It
        // reports nothing when no key was new: read without waiting.
        let mut imported = pin!(backups.room_keys_for_room_stream(&room_id));
        if let Err(err) = backups.download_room_keys_for_room(&room_id).await {
            summary.failed.push(format!("{room_id}: {err}"));
            continue;
        }
        let mut keys = 0;
        while let Some(Some(Ok(sessions))) = imported.next().now_or_never() {
            keys += sessions.values().map(BTreeSet::len).sum::<usize>();
        }
        summary.checked += 1;
        let kind = if joined.contains(&room_id) {
            &mut summary.joined
        } else {
            &mut summary.other
        };
        kind.rooms += 1;
        kind.keys += keys;
    }
    summary
}

/// The rooms of the current key backup, each with the number of its keys.
async fn list_backup(client: &Client) -> Result<BTreeMap<OwnedRoomId, usize>> {
    let version = client
        .send(get_latest_backup_info::v3::Request::new())
        .await
        .context("reading the backup version")?
        .version;
    let response = client
        .send(get_backup_keys::v3::Request::new(version))
        .await
        .context("downloading the key backup")?;
    Ok(response
        .rooms
        .into_iter()
        .map(|(room_id, backup)| (room_id, backup.sessions.len()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_homeserver::MockHomeserver;
    use matrix_sdk::ruma::{RoomId, UserId};
    use matrix_sdk_base::crypto::backups::MegolmV1BackupKey;
    use matrix_sdk_base::crypto::{EncryptionSettings, OlmMachine};
    use serde_json::{Value, json};

    /// The backup holds the key of a room this account is not joined to (it
    /// left, or never joined on this device): the key is imported anyway.
    #[tokio::test]
    async fn imports_the_keys_of_a_room_the_account_is_not_joined_to() {
        let me = UserId::parse("@me:example.org").unwrap();
        let left = RoomId::parse("!left:example.org").unwrap();
        let server = MockHomeserver::start();
        server
            .route(
                "POST",
                "/_matrix/client/v3/room_keys/version",
                200,
                r#"{"version": "1"}"#,
            )
            .route(
                "PUT",
                "/_matrix/client/v3/room_keys/keys",
                200,
                r#"{"count": 0, "etag": "0"}"#,
            );
        let client = server.client(me.as_str()).await;
        client
            .encryption()
            .wait_for_e2ee_initialization_tasks()
            .await;
        client.encryption().backups().create().await.unwrap();
        let created: Value = server
            .received()
            .iter()
            .find(|r| r.method == "POST" && r.path.ends_with("/room_keys/version"))
            .map(|r| serde_json::from_str(&r.body).unwrap())
            .expect("a new backup version");
        let public_key = created["auth_data"]["public_key"].as_str().unwrap();

        // Another device of ours, which took part in the room and backed up
        // its room key, encrypted to the backup's public key.
        let other = OlmMachine::new(&me, "OTHER".into()).await;
        other
            .share_room_key(&left, std::iter::empty(), EncryptionSettings::default())
            .await
            .unwrap();
        let backup_key = MegolmV1BackupKey::from_base64(public_key).unwrap();
        backup_key.set_version("1".into());
        other
            .backup_machine()
            .enable_backup_v1(backup_key)
            .await
            .unwrap();
        let (_, request) = other
            .backup_machine()
            .backup()
            .await
            .unwrap()
            .expect("a room key to back up");
        let rooms = serde_json::to_value(&request.rooms).unwrap();
        let room_backup = rooms[left.as_str()].clone();
        assert_eq!(room_backup["sessions"].as_object().unwrap().len(), 1);

        let version = json!({"algorithm": created["algorithm"], "auth_data": created["auth_data"],
            "count": 1, "etag": "1", "version": "1"});
        server
            .route(
                "GET",
                "/_matrix/client/v3/room_keys/version",
                200,
                &version.to_string(),
            )
            .route(
                "GET",
                &format!("/_matrix/client/v3/room_keys/keys/{left}"),
                200,
                &room_backup.to_string(),
            )
            .route(
                "GET",
                "/_matrix/client/v3/room_keys/keys",
                200,
                &json!({ "rooms": rooms }).to_string(),
            );
        assert!(client.joined_rooms().is_empty());

        let summary = import_room_keys(&client).await;
        assert!(summary.failed.is_empty(), "{:?}", summary.failed);
        assert_eq!(summary.other, Imported { rooms: 1, keys: 1 });
        assert_eq!(summary.joined, Imported::default());
        assert_eq!(summary.held, Some((1, 1)));
        assert_eq!(summary.checked, 1);

        // The key is in the store now: a second run imports nothing new.
        let again = import_room_keys(&client).await;
        assert!(again.failed.is_empty(), "{:?}", again.failed);
        assert_eq!(again.other, Imported { rooms: 1, keys: 0 });
    }
}
