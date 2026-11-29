//! `backup-restore`: import secrets with the recovery key, then download every
//! room key of the server-side key backup, for joined and left rooms alike.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::pin::pin;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::{FutureExt, StreamExt};
use matrix_sdk::config::RequestConfig;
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
    let enabled = backups.are_enabled().await;
    report(&summary, enabled, &mut std::io::stdout().lock())
}

/// Print SUMMARY to OUT, and fail when the backup could not be listed or a
/// room's keys could not be downloaded.
fn report(summary: &Summary, backup_enabled: bool, out: &mut impl Write) -> Result<()> {
    // Ok also when the backup holds no keys for a room: count rooms checked.
    writeln!(
        out,
        "Key backup checked for {} encrypted room(s); the keys found there were imported.",
        summary.checked
    )?;
    writeln!(
        out,
        "Room keys imported: {} new in {} joined room(s), {} new in {} other room(s) (left or never joined).",
        summary.joined.keys, summary.joined.rooms, summary.other.keys, summary.other.rooms
    )?;
    if let Some((keys, rooms)) = summary.held {
        writeln!(
            out,
            "The key backup holds {keys} room key(s) for {rooms} room(s)."
        )?;
    }
    writeln!(
        out,
        "Key backup enabled: {}",
        if backup_enabled { "yes" } else { "no" }
    )?;
    if let Some(err) = &summary.listing_failed {
        bail!(
            "cannot list the key backup, so only the joined encrypted rooms were checked: {err}{}",
            if summary.failed.is_empty() {
                String::new()
            } else {
                format!(
                    "; key download also failed for {} room(s): {}",
                    summary.failed.len(),
                    summary.failed.join("; ")
                )
            }
        );
    }
    if let Some(err) = &summary.version_changed {
        bail!("{err}");
    }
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
    /// Why the backup could not be listed (only joined rooms were checked).
    pub listing_failed: Option<String>,
    /// The listed backup version was replaced during the run, or could not
    /// be read again: the rooms listed may not be the rooms downloaded.
    pub version_changed: Option<String>,
    /// One line per room that failed.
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
///
/// The listing reads the server's current backup version, while each room
/// download uses the version matrix-sdk stored when the backup was enabled;
/// matrix-sdk 0.20 does not expose the stored one. So the current version is
/// read again after the downloads, and a change is reported as a failure.
pub(crate) async fn import_room_keys(client: &Client) -> Summary {
    let backups = client.encryption().backups();
    let joined: BTreeSet<OwnedRoomId> = client
        .joined_rooms()
        .iter()
        .map(|room| room.room_id().to_owned())
        .collect();
    let mut summary = Summary::default();

    let mut listed_version = None;
    let rooms: Vec<OwnedRoomId> = match list_backup(client).await {
        Ok((version, held)) => {
            listed_version = Some(version);
            summary.held = Some((held.values().sum(), held.len()));
            held.into_keys().collect()
        }
        Err(err) => {
            summary.listing_failed = Some(format!("{err:#}"));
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
    if let Some(listed) = listed_version {
        summary.version_changed = match current_backup_version(client).await {
            Ok(now) if now == listed => None,
            Ok(now) => Some(format!(
                "the key backup version changed from {listed} to {now} during the run, so the rooms listed may not be the rooms of the backup this device uses; run backup-restore again"
            )),
            Err(err) => Some(format!(
                "cannot check that the key backup version stayed {listed}: {err:#}"
            )),
        };
    }
    summary
}

/// The version of the server's current key backup.
async fn current_backup_version(client: &Client) -> Result<String> {
    Ok(client
        .send(get_latest_backup_info::v3::Request::new())
        .await
        .context("reading the backup version")?
        .version)
}

/// How long the download of the whole key backup may take.
const LISTING_TIMEOUT: Duration = Duration::from_secs(600);

/// The version of the current key backup, and its rooms, each with the
/// number of its keys.
async fn list_backup(client: &Client) -> Result<(String, BTreeMap<OwnedRoomId, usize>)> {
    let version = current_backup_version(client).await?;
    // One response holds the whole backup: more than the default 30 s.
    let response = client
        .send(get_backup_keys::v3::Request::new(version.clone()))
        .with_request_config(RequestConfig::new().timeout(LISTING_TIMEOUT))
        .await
        .context("downloading the key backup")?;
    let rooms = response
        .rooms
        .into_iter()
        .map(|(room_id, backup)| (room_id, backup.sessions.len()))
        .collect();
    Ok((version, rooms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::send::tests::room_server;
    use crate::commands::sync_once;
    use crate::mock_homeserver::MockHomeserver;
    use matrix_sdk::ruma::{RoomId, UserId};
    use matrix_sdk_base::crypto::backups::MegolmV1BackupKey;
    use matrix_sdk_base::crypto::{EncryptionSettings, OlmMachine};
    use serde_json::{Value, json};

    /// A client of @me:example.org joined to the encrypted room
    /// !r:example.org, with a new key backup, and the backup's content: one
    /// room key of !r:example.org and one of !left:example.org, a room the
    /// client is not joined to. Returns the backup's `rooms` object.
    async fn client_and_backup(server: &MockHomeserver) -> (Client, Value) {
        let me = UserId::parse("@me:example.org").unwrap();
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
        sync_once(&client).await.unwrap();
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

        // Another device of ours, which took part in both rooms and backed up
        // their room keys, encrypted to the backup's public key.
        let other = OlmMachine::new(&me, "OTHER".into()).await;
        for room in ["!r:example.org", "!left:example.org"] {
            other
                .share_room_key(
                    &RoomId::parse(room).unwrap(),
                    std::iter::empty(),
                    EncryptionSettings::default(),
                )
                .await
                .unwrap();
        }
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
            .expect("room keys to back up");
        let rooms = serde_json::to_value(&request.rooms).unwrap();
        assert_eq!(rooms.as_object().unwrap().len(), 2, "{rooms}");

        let version = json!({"algorithm": created["algorithm"], "auth_data": created["auth_data"],
            "count": 2, "etag": "2", "version": "1"});
        server.route(
            "GET",
            "/_matrix/client/v3/room_keys/version",
            200,
            &version.to_string(),
        );
        // Per room first: the routes match by path prefix, the first one wins.
        for (room_id, room_backup) in rooms.as_object().unwrap() {
            server.route(
                "GET",
                &format!("/_matrix/client/v3/room_keys/keys/{room_id}"),
                200,
                &room_backup.to_string(),
            );
        }
        let joined: Vec<_> = client
            .joined_rooms()
            .iter()
            .map(|r| r.room_id().to_owned())
            .collect();
        assert_eq!(joined, ["!r:example.org"]);
        (client, rooms)
    }

    /// The backup holds the key of a room this account is not joined to (it
    /// left, or never joined on this device): the key is imported anyway,
    /// and counted apart from the joined room's.
    #[tokio::test]
    async fn imports_the_keys_of_a_room_the_account_is_not_joined_to() {
        let server = room_server(true);
        let (client, rooms) = client_and_backup(&server).await;
        server.route(
            "GET",
            "/_matrix/client/v3/room_keys/keys",
            200,
            &json!({ "rooms": rooms }).to_string(),
        );

        let summary = import_room_keys(&client).await;
        assert!(summary.failed.is_empty(), "{:?}", summary.failed);
        assert_eq!(summary.listing_failed, None);
        assert_eq!(summary.version_changed, None);
        assert_eq!(summary.joined, Imported { rooms: 1, keys: 1 });
        assert_eq!(summary.other, Imported { rooms: 1, keys: 1 });
        assert_eq!(summary.held, Some((2, 2)));
        assert_eq!(summary.checked, 2);

        // The keys are in the store now: a second run imports nothing new.
        let again = import_room_keys(&client).await;
        assert!(again.failed.is_empty(), "{:?}", again.failed);
        assert_eq!(again.joined, Imported { rooms: 1, keys: 0 });
        assert_eq!(again.other, Imported { rooms: 1, keys: 0 });
    }

    /// When the backup cannot be listed, the joined encrypted rooms are still
    /// downloaded, and the failure is reported.
    #[tokio::test]
    async fn a_failed_listing_still_restores_the_joined_rooms() {
        let server = room_server(true);
        let (client, _) = client_and_backup(&server).await;
        server.route(
            "GET",
            "/_matrix/client/v3/room_keys/keys",
            403,
            r#"{"errcode": "M_FORBIDDEN", "error": "no"}"#,
        );

        let summary = import_room_keys(&client).await;
        assert!(summary.listing_failed.is_some());
        assert!(summary.failed.is_empty(), "{:?}", summary.failed);
        assert_eq!(summary.joined, Imported { rooms: 1, keys: 1 });
        assert_eq!(summary.other, Imported::default());
        assert_eq!(summary.held, None);
    }

    /// Another device replaces the backup version while the rooms are
    /// downloaded: the run fails instead of reporting success.
    #[tokio::test]
    async fn a_backup_version_replaced_during_the_run_fails_it() {
        let server = room_server(true);
        let (client, rooms) = client_and_backup(&server).await;
        server
            .route(
                "GET",
                "/_matrix/client/v3/room_keys/keys",
                200,
                &json!({ "rooms": rooms }).to_string(),
            )
            .route_once_after(
                "GET",
                "/_matrix/client/v3/room_keys/version",
                "/_matrix/client/v3/room_keys/keys/",
                r#"{"algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                    "auth_data": {"public_key": "x"}, "count": 0, "etag": "0", "version": "2"}"#,
                Duration::ZERO,
            );

        let summary = import_room_keys(&client).await;
        assert!(summary.failed.is_empty(), "{:?}", summary.failed);
        let err = summary
            .version_changed
            .as_deref()
            .expect("the replaced version must be reported");
        assert!(err.contains("from 1 to 2"), "{err}");
        let mut out = Vec::new();
        let result = report(&summary, true, &mut out);
        assert!(result.is_err(), "{}", String::from_utf8_lossy(&out));
    }

    fn report_text(summary: &Summary) -> (Result<()>, String) {
        let mut out = Vec::new();
        let result = report(summary, true, &mut out);
        (result, String::from_utf8(out).unwrap())
    }

    #[test]
    fn report_prints_the_counts_and_succeeds() {
        let summary = Summary {
            checked: 3,
            joined: Imported { rooms: 2, keys: 5 },
            other: Imported { rooms: 1, keys: 4 },
            held: Some((9, 3)),
            ..Summary::default()
        };
        let (result, out) = report_text(&summary);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            out,
            "Key backup checked for 3 encrypted room(s); the keys found there were imported.\n\
             Room keys imported: 5 new in 2 joined room(s), 4 new in 1 other room(s) (left or never joined).\n\
             The key backup holds 9 room key(s) for 3 room(s).\n\
             Key backup enabled: yes\n"
        );
    }

    #[test]
    fn report_fails_when_the_backup_could_not_be_listed() {
        let summary = Summary {
            checked: 1,
            joined: Imported { rooms: 1, keys: 1 },
            listing_failed: Some("downloading the key backup: timed out".into()),
            ..Summary::default()
        };
        let (result, out) = report_text(&summary);
        let err = result.expect_err("a failed listing must fail the command");
        assert!(
            err.to_string().contains("cannot list the key backup")
                && err.to_string().contains("timed out"),
            "{err}"
        );
        assert!(!out.contains("The key backup holds"), "{out}");
        assert!(out.contains("1 new in 1 joined room(s)"), "{out}");
    }

    #[test]
    fn report_fails_when_a_room_download_failed() {
        let summary = Summary {
            held: Some((2, 2)),
            failed: vec!["!r:example.org: boom".into()],
            ..Summary::default()
        };
        let (result, _) = report_text(&summary);
        let err = result.expect_err("a failed room must fail the command");
        assert!(
            err.to_string()
                .contains("key download failed for 1 room(s): !r:example.org: boom"),
            "{err}"
        );
    }
}
