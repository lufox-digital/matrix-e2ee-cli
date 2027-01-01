//! `send`: one message, encrypted when the room is encrypted, at parity
//! with the matrix-skill's matrix-send-e2ee.py: Markdown rendered as HTML
//! (`formatted_body`), mentions, threads and replies, `--to` for a direct
//! chat, and the bot prefix of config.json.
//!
//! Room keys go to verified devices only (`CollectStrategy::OnlyTrustedDevices`).
//! `--trust-unverified-devices` builds this process's client with
//! `CollectStrategy::AllDevices` instead, and discards the room key after the
//! send, so the next message starts a new megolm session. `edit` sends
//! through the same [`send_guarded`].
//!
//! `--plaintext` sends the message unencrypted also in an encrypted room
//! ([`send_plaintext`]), for bots that cannot decrypt, such as a
//! matrix-hookshot bridge without encryption. Its request has an op of its
//! own, [`PLAINTEXT_OP`]: a watch daemon that does not know it refuses the
//! request, where a field it does not read would be ignored and the message
//! encrypted.
//!
//! `--formatted-body-file` sends the caller's own HTML as `formatted_body`,
//! encrypted like any message. For the same reason its request has the op
//! [`FORMATTED_OP`]: in a "send", a body that renders to more than its text
//! replaces the request's `formatted_body` with the HTML rendered from it.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use matrix_sdk::encryption::identities::Device;
use matrix_sdk::ruma::api::client::message::send_message_event;
use matrix_sdk::ruma::events::MessageLikeEventContent;
use matrix_sdk::ruma::events::direct::DirectEventContent;
use matrix_sdk::ruma::events::room::member::MembershipState;
use matrix_sdk::ruma::events::room::message::RoomMessageEventContent;
use matrix_sdk::ruma::{OwnedEventId, RoomId, TransactionId, UserId};
use matrix_sdk::{Client, EncryptionState, Room, RoomMemberships, RoomState};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::SendArgs;
use crate::commands::{resolve_room, sync_once, via_daemon};
use crate::config::{load_bot_prefix, load_config};
use crate::formatting::{
    add_bot_prefix, add_plain_prefix, escape_html, inject_pills, markdown_to_html,
};
use crate::session::{KeySharing, Paths, restore};
use crate::text::{json_line, term};

pub async fn run(args: SendArgs) -> Result<()> {
    let paths = Paths::from_env()?;
    // Like matrix-send-e2ee.py: no prefix on an emote.
    let prefix = if args.no_prefix || args.emote {
        None
    } else {
        load_bot_prefix()?
    };
    // The request the watch daemon takes (matrix-watchd.py's "send"); the
    // direct path executes the same request.
    let request = send_request(&args, prefix.as_deref())?;
    let routed = via_daemon::<SendOutcome>(&paths, request.clone(), "message").await;
    let outcome = match routed.map_err(|err| daemon_refusal(err, &request))? {
        Some(outcome) => outcome,
        None => {
            let config = load_config()?;
            let _lock = paths.lock().await?;
            let restored =
                restore(&config, &paths, key_sharing(args.trust_unverified_devices)).await?;
            sync_once(&restored.client).await?;
            // The plaintext warning goes out before the message does.
            execute_reporting(&restored.client, &request, Some(&print_warning)).await?
        }
    };
    print_warnings(&outcome.warnings);
    // The confirmation names what was given: the room as typed, or the
    // person of --to.
    let target = args
        .to
        .as_deref()
        .or(args.room.as_deref())
        .unwrap_or_default();
    for line in outcome_lines(&outcome, target, args.json, args.quiet)? {
        println!("{line}");
    }
    Ok(())
}

/// The "send" request for these arguments, as matrix-send-e2ee.py builds
/// it: the bot prefix (none given: none added) before anything else, then
/// the HTML of the prefixed text with pills for the --mention users, sent as
/// `formatted_body` when it differs from the text.
/// With `--plaintext` the op is [`PLAINTEXT_OP`] instead of "send".
/// With `--formatted-body-file` it is [`FORMATTED_OP`], and `formatted_body`
/// is the file's HTML: neither the HTML nor the text is rendered, both only
/// get the prefix.
pub fn send_request(args: &SendArgs, bot_prefix: Option<&str>) -> Result<Value> {
    let msgtype = if args.notice {
        "m.notice"
    } else if args.emote {
        "m.emote"
    } else {
        "m.text"
    };
    let prefix = bot_prefix.filter(|p| !p.is_empty() && !args.no_prefix && !args.emote);
    let (op, body, html) = if let Some(file) = &args.formatted_body_file {
        let html = read_formatted_body(file)?;
        let (body, html) = match prefix {
            Some(prefix) => (
                add_plain_prefix(&args.message, prefix),
                add_plain_prefix(&html, &escape_html(prefix)),
            ),
            None => (args.message.clone(), html),
        };
        (FORMATTED_OP, body, Some(html))
    } else {
        let body = match prefix {
            Some(prefix) => add_bot_prefix(&args.message, prefix)?,
            None => args.message.clone(),
        };
        let html = markdown_to_html(&inject_pills(&body, &args.mention)?)?;
        let op = if args.plaintext { PLAINTEXT_OP } else { "send" };
        let html = (html != body).then_some(html);
        (op, body, html)
    };
    let mut request = json!({
        "op": op,
        "body": body,
        "msgtype": msgtype,
        "trust_unverified_devices": args.trust_unverified_devices,
    });
    let fields = [
        ("room", args.room.as_deref()),
        ("to", args.to.as_deref()),
        ("reply_to", args.reply.as_deref()),
        ("thread_root", args.thread.as_deref()),
    ];
    for (key, value) in fields {
        if let Some(value) = value {
            request[key] = json!(value);
        }
    }
    if !args.mention.is_empty() {
        request["mentions"] = json!(args.mention);
    }
    if args.mention_room {
        request["mention_room"] = json!(true);
    }
    if let Some(html) = html {
        request["formatted_body"] = json!(html);
    }
    Ok(request)
}

/// The HTML of `--formatted-body-file`, as the file holds it. A file with
/// nothing but whitespace is refused: clients that render HTML would show an
/// empty message.
fn read_formatted_body(file: &Path) -> Result<String> {
    let html = std::fs::read_to_string(file).with_context(|| {
        format!(
            "cannot read --formatted-body-file {}; nothing was sent",
            file.display()
        )
    })?;
    if html.trim().is_empty() {
        bail!(
            "--formatted-body-file {} is empty; nothing was sent",
            file.display()
        );
    }
    Ok(html)
}

/// What a sent message is reported as, on the direct path and in the
/// daemon's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendOutcome {
    pub event_id: String,
    pub room_id: String,
    pub encrypted: bool,
    /// Printed to stderr as "warning: ...".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// What `send` prints on stdout: by default matrix-send-e2ee.py's two lines
/// (callers match `Event ID: (\$\S+)`), with `--quiet` the event id alone,
/// with `--json` (which wins) one JSON object.
pub fn outcome_lines(
    outcome: &SendOutcome,
    target: &str,
    json: bool,
    quiet: bool,
) -> Result<Vec<String>> {
    Ok(if json {
        // json_line escapes DEL and C1, which a hostile server can put into a
        // room id and serde_json leaves raw.
        vec![json_line(&json!({
            "event_id": outcome.event_id,
            "room_id": outcome.room_id,
            "encrypted": outcome.encrypted,
        }))?]
    } else if quiet {
        vec![term(&outcome.event_id).into_owned()]
    } else {
        vec![
            format!("Message sent to {}", term(target)),
            format!("Event ID: {}", term(&outcome.event_id)),
        ]
    })
}

pub fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        print_warning(warning);
    }
}

fn print_warning(warning: &str) {
    eprintln!("warning: {}", term(warning));
}

/// The op of a "send" request for `--plaintext`.
pub const PLAINTEXT_OP: &str = "send_plaintext";

/// The warning of a plaintext send into an encrypted room.
pub const PLAINTEXT_WARNING: &str = "the room is encrypted, but --plaintext sends this message unencrypted: the homeserver and everyone who joins the room later can read it";

/// The op of a "send" request for `--formatted-body-file`.
pub const FORMATTED_OP: &str = "send_formatted";

/// Whether the request asks for a plaintext send ([`PLAINTEXT_OP`]).
pub fn request_is_plaintext(request: &Value) -> bool {
    request.get("op").and_then(Value::as_str) == Some(PLAINTEXT_OP)
}

/// Whether the request carries the caller's own HTML ([`FORMATTED_OP`]).
pub fn request_is_formatted(request: &Value) -> bool {
    request.get("op").and_then(Value::as_str) == Some(FORMATTED_OP)
}

/// A watch daemon's refusal of `request`, explained where a daemon older
/// than `--plaintext` or `--formatted-body-file` refused the op it does not
/// know. The message was not sent then: the refusal is an error, never a
/// reason to take the direct path, which could send it a second time.
pub fn daemon_refusal(err: anyhow::Error, request: &Value) -> anyhow::Error {
    let option = if request_is_plaintext(request) {
        "--plaintext"
    } else if request_is_formatted(request) {
        "--formatted-body-file"
    } else {
        return err;
    };
    if !err.to_string().contains("unknown op") {
        return err;
    }
    let hint = format!(
        "the running watch daemon is older than {option} and did not send the message; restart the watch daemon, or stop it to send directly"
    );
    err.context(hint)
}

/// Carry out a "send" request with `client`, which must have been built with
/// [`key_sharing`] of the request's `trust_unverified_devices`.
// The watch daemon (Unix only) and the tests call it.
#[cfg_attr(not(unix), allow(dead_code))]
pub async fn execute(client: &Client, request: &Value) -> Result<SendOutcome> {
    execute_reporting(client, request, None).await
}

/// [`execute`]; given `warn_now`, the warning of a plaintext send into an
/// encrypted room goes to it before the message is sent, not into the
/// outcome's warnings.
pub async fn execute_reporting(
    client: &Client,
    request: &Value,
    warn_now: Option<&(dyn Fn(&str) + Sync)>,
) -> Result<SendOutcome> {
    let plaintext = request_is_plaintext(request);
    if plaintext && request_trusts_unverified(request) {
        bail!("a plaintext message has no room key, so trust_unverified_devices does not apply");
    }
    let room = match request_opt(request, "to") {
        Some(user) => find_direct_room(client, user).await?,
        None => resolve_room(client, request_str(request, "room")?).await?,
    };
    let content = message_content(request)?;
    let Sent {
        event_id,
        encrypted,
        warnings,
    } = if plaintext {
        send_plaintext(&room, &content, warn_now).await?
    } else {
        send_guarded(
            &room,
            content,
            request_trusts_unverified(request),
            "message",
            |_| Ok(()),
        )
        .await?
    };
    Ok(SendOutcome {
        event_id: event_id.to_string(),
        room_id: room.room_id().to_string(),
        encrypted,
        warnings,
    })
}

/// A required string field of a request.
pub fn request_str<'a>(request: &'a Value, key: &str) -> Result<&'a str> {
    request
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("the request has no {key:?}"))
}

/// An optional, non-empty string field of a request.
pub fn request_opt<'a>(request: &'a Value, key: &str) -> Option<&'a str> {
    request
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

/// The request's `trust_unverified_devices` (absent: false).
pub fn request_trusts_unverified(request: &Value) -> bool {
    request
        .get("trust_unverified_devices")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// The message a "send" request describes, built the way
/// matrix-send-e2ee.py builds it: `msgtype` (default `m.text`), `mentions` and
/// `mention_room` as `m.mentions`, the body rendered as HTML with pills for
/// the mentioned users (matrix-watchd.py's `op_send` renders it the same way;
/// a request's own `formatted_body` is used only when the body renders to
/// itself), and `thread_root` (with `m.in_reply_to` the `reply_to` event, or
/// the root as a fallback) or else `reply_to` as the relation. With
/// [`FORMATTED_OP`] nothing is rendered: the request's `formatted_body` is
/// the HTML, as it is.
///
/// Unlike matrix-watchd.py, which lets `reply_to` win and writes no fallback,
/// both paths of this tool build the event of the script's direct path.
pub fn message_content(request: &Value) -> Result<RoomMessageEventContent> {
    let body = request_str(request, "body")?;
    let msgtype = request_opt(request, "msgtype").unwrap_or("m.text");
    if !matches!(msgtype, "m.text" | "m.notice" | "m.emote") {
        bail!("msgtype {msgtype:?} is not supported; use m.text, m.notice or m.emote");
    }
    let mut content = json!({"msgtype": msgtype, "body": body});
    let mut mentions = serde_json::Map::new();
    let mut ids: Vec<String> = Vec::new();
    if let Some(users) = request.get("mentions").filter(|v| !v.is_null()) {
        let users = users
            .as_array()
            .context("mentions must be a list of user ids")?;
        for user in users {
            let user = user
                .as_str()
                .context("mentions must be a list of user ids")?;
            if !ids.iter().any(|id| id == user) {
                ids.push(user.to_owned());
            }
        }
        if !ids.is_empty() {
            mentions.insert("user_ids".into(), json!(ids));
        }
    }
    if request.get("mention_room").and_then(Value::as_bool) == Some(true) {
        mentions.insert("room".into(), json!(true));
    }
    if !mentions.is_empty() {
        content["m.mentions"] = Value::Object(mentions);
    }
    let given = request_opt(request, "formatted_body");
    let rendered;
    let html = if request_is_formatted(request) {
        Some(given.context("the request has no \"formatted_body\"")?)
    } else {
        rendered = markdown_to_html(&inject_pills(body, &ids)?)?;
        if rendered != body {
            Some(rendered.as_str())
        } else {
            given
        }
    };
    if let Some(html) = html {
        content["format"] = json!("org.matrix.custom.html");
        content["formatted_body"] = json!(html);
    }
    let reply_to = request_opt(request, "reply_to");
    if let Some(root) = request_opt(request, "thread_root") {
        content["m.relates_to"] = json!({
            "rel_type": "m.thread",
            "event_id": root,
            // true only when m.in_reply_to merely repeats the root; matrix-send-e2ee.py
            // (lines 350-355) also sets it beside --reply, so clients drop that reply.
            "is_falling_back": reply_to.is_none(),
            "m.in_reply_to": {"event_id": reply_to.unwrap_or(root)},
        });
    } else if let Some(reply_to) = reply_to {
        content["m.relates_to"] = json!({"m.in_reply_to": {"event_id": reply_to}});
    }
    serde_json::from_value(content).context("the request does not describe a valid message")
}

/// The room ids `m.direct` (its content as JSON, absent: none) lists for
/// `user`, as `find_direct_room` of the matrix-skill reads them: the key must
/// be the user id exactly; anything but a string in the list is skipped.
pub fn listed_direct_rooms(direct: Option<&Value>, user: &str) -> Vec<String> {
    direct
        .and_then(|d| d.get(user))
        .and_then(Value::as_array)
        .map(|rooms| {
            rooms
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The one usable direct room, with the errors of the matrix-skill's
/// `find_direct_room`: none listed, none usable, or several.
pub fn choose_direct_room(user: &str, listed: &[String], usable: &[String]) -> Result<String> {
    if listed.is_empty() {
        bail!("No direct chat with {user} in m.direct");
    }
    match usable {
        [one] => Ok(one.clone()),
        [] => bail!(
            "No usable direct chat with {user}: m.direct lists {}, but you or they have left each of them",
            listed.join(", ")
        ),
        many => bail!(
            "Several direct chats with {user}: {}. Pass the room ID instead of --to",
            many.join(", ")
        ),
    }
}

/// The direct chat with `user` for `--to`: a room `m.direct` lists for them,
/// which this account has joined and `user` has joined or been invited to.
/// Never creates a room. Read from the synced store; matrix-send-e2ee.py
/// asks the server for the same three things.
pub async fn find_direct_room(client: &Client, user: &str) -> Result<Room> {
    let direct = client
        .account()
        .account_data::<DirectEventContent>()
        .await
        .context("cannot read m.direct")?
        .map(|raw| serde_json::from_str::<Value>(raw.json().get()))
        .transpose()
        .context("m.direct is not valid JSON")?;
    let listed = listed_direct_rooms(direct.as_ref(), user);
    let user_id = UserId::parse(user).with_context(|| format!("invalid user id {user:?}"))?;
    let mut usable = Vec::new();
    for listed_id in &listed {
        let Ok(room_id) = RoomId::parse(listed_id) else {
            continue;
        };
        let Some(room) = client
            .get_room(&room_id)
            .filter(|r| r.state() == RoomState::Joined)
        else {
            continue;
        };
        // As the Python helper: a member lookup that fails makes the room
        // unusable, not the command.
        if let Ok(Some(member)) = room.get_member(&user_id).await
            && matches!(
                member.membership(),
                MembershipState::Join | MembershipState::Invite
            )
        {
            usable.push(listed_id.clone());
        }
    }
    let chosen = choose_direct_room(user, &listed, &usable)?;
    let room_id = RoomId::parse(&chosen)?;
    client
        .get_room(&room_id)
        .with_context(|| format!("not joined to room {room_id}"))
}

/// The room-key sharing rule for a command that sends an encrypted event:
/// verified devices only, unless `--trust-unverified-devices` was given.
pub fn key_sharing(trust_unverified_devices: bool) -> KeySharing {
    if trust_unverified_devices {
        KeySharing::IncludeUnverified
    } else {
        KeySharing::VerifiedOnly
    }
}

/// A sent event.
pub struct Sent {
    pub event_id: OwnedEventId,
    /// The room is encrypted, so the event was sent encrypted.
    pub encrypted: bool,
    /// For stderr ("warning: ..."); the daemon hands them to the client.
    pub warnings: Vec<String>,
}

/// Send one message-like event the way `send` does. The client must have
/// been built with [`key_sharing`]`(trust_unverified_devices)`.
///
/// - The room's encryption state must be known; never plaintext on doubt.
/// - In an encrypted room without `trust_unverified_devices`, refuse while
///   devices are known that are neither verified nor blacklisted, and warn
///   afterwards about devices the key was withheld from.
/// - With `trust_unverified_devices`, discard the room key after the send
///   (also after a failed one), so the opt-in covers this event only.
///
/// `what` names the event in the refusal ("message", "edit").
/// `check_encryption` gets whether the event will be sent encrypted and may
/// refuse before anything is sent.
pub async fn send_guarded(
    room: &Room,
    content: impl MessageLikeEventContent,
    trust_unverified_devices: bool,
    what: &str,
    check_encryption: impl FnOnce(bool) -> Result<()>,
) -> Result<Sent> {
    let encrypted = match room
        .latest_encryption_state()
        .await
        .context("cannot read the room's encryption state")?
    {
        EncryptionState::Encrypted => true,
        EncryptionState::NotEncrypted => false,
        // Never fall back to plaintext on a room whose state is unknown.
        other => bail!(
            "the encryption state of {} is unknown ({other:?}); not sending",
            room.room_id()
        ),
    };
    check_encryption(encrypted)?;

    if encrypted && !trust_unverified_devices {
        let untrusted = untrusted_devices(room).await?;
        if !untrusted.is_empty() {
            bail!(
                "the room has devices that are not verified ({}), so the {what} was not sent. Verify them, or pass --trust-unverified-devices to share this {what}'s key with them anyway. The devices:{}",
                per_server(untrusted.iter().map(|device| device.user_id())),
                describe(&untrusted)
            );
        }
    }

    let result = room.send(content).await;
    let discarded = if encrypted && trust_unverified_devices {
        // The opt-in covers this event only: drop the session the
        // unverified devices may now hold, before anything else can reuse
        // it. Also after a failed send: the key may have been shared already.
        room.discard_room_key().await
    } else {
        Ok(())
    };
    let (sent, warning) = settle_send(result, discarded)?;
    let mut warnings: Vec<String> = warning.into_iter().collect();
    let event_id = sent.response.event_id;

    if encrypted && !trust_unverified_devices {
        // The SDK queries device lists inside send(), after the check above:
        // devices learnt there got the key withheld. Say so.
        let withheld = untrusted_devices(room).await.unwrap_or_default();
        if !withheld.is_empty() {
            warnings.push(format!(
                "sent, but the room key was withheld from unverified devices:{}",
                describe(&withheld)
            ));
        }
    }

    Ok(Sent {
        event_id,
        encrypted,
        warnings,
    })
}

/// Send `content` as it is, unencrypted also in an encrypted room
/// (`send --plaintext`).
///
/// matrix-sdk 0.20.0 has no way to opt out: `Room::send` and
/// `Room::send_raw` both go through `prepare_message_like_event`
/// (room/futures.rs), which encrypts every event but a reaction in an
/// encrypted room. So the ruma request is sent through `Client::send`, the
/// SDK's own HTTP layer, as `SendRawMessageLikeEvent` does after that step.
///
/// The room's encryption state must be known, as for [`send_guarded`]: it
/// decides the warning. In an encrypted room the warning goes to `warn_now`
/// before the send, or else into the returned warnings.
pub async fn send_plaintext(
    room: &Room,
    content: &RoomMessageEventContent,
    warn_now: Option<&(dyn Fn(&str) + Sync)>,
) -> Result<Sent> {
    let encrypted_room = match room
        .latest_encryption_state()
        .await
        .context("cannot read the room's encryption state")?
    {
        EncryptionState::Encrypted => true,
        EncryptionState::NotEncrypted => false,
        other => bail!(
            "the encryption state of {} is unknown ({other:?}); not sending",
            room.room_id()
        ),
    };
    let mut warnings = Vec::new();
    if encrypted_room {
        match warn_now {
            Some(warn) => warn(PLAINTEXT_WARNING),
            None => warnings.push(PLAINTEXT_WARNING.to_owned()),
        }
    }
    let request = send_message_event::v3::Request::new(
        room.room_id().to_owned(),
        TransactionId::new(),
        content,
    )
    .context("the message cannot be serialized")?;
    let response = room
        .client()
        .send(request)
        .await
        .context("sending failed")?;
    Ok(Sent {
        event_id: response.event_id,
        encrypted: false,
        warnings,
    })
}

/// Combine the send result with the result of discarding the room key: a
/// failed send is the error (a discard failure attached as context); after a
/// successful send a discard failure is only a warning.
fn settle_send<T, E, D>(sent: Result<T, E>, discarded: Result<(), D>) -> Result<(T, Option<String>)>
where
    E: std::error::Error + Send + Sync + 'static,
    D: std::fmt::Display,
{
    match (sent, discarded) {
        (Ok(sent), Ok(())) => Ok((sent, None)),
        (Ok(sent), Err(discard)) => Ok((
            sent,
            Some(format!(
                "sent, but discarding the room key shared with unverified devices failed ({discard}); the next message may reuse it"
            )),
        )),
        (Err(err), Ok(())) => Err(anyhow::Error::new(err).context("sending failed")),
        (Err(err), Err(discard)) => Err(err).with_context(|| {
            format!(
                "sending failed, and discarding the room key shared with unverified devices failed too ({discard})"
            )
        }),
    }
}

/// "139 at example.org, 2 at other.org", the most first. Whether every device
/// belongs to one's own server is the usual question before the opt-in, and a
/// list of all devices in a large room does not answer it at a glance. So the
/// count stands in front of the list. Errors are printed on one line.
fn per_server<'a>(users: impl Iterator<Item = &'a UserId>) -> String {
    let mut counts = BTreeMap::<&str, usize>::new();
    for user in users {
        *counts.entry(user.server_name().as_str()).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
    counts
        .iter()
        .map(|(server, count)| format!("{count} at {}", term(server)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn describe(devices: &[Device]) -> String {
    devices
        .iter()
        .map(|d| {
            let name = d
                .display_name()
                .map(|n| format!(" ({})", term(n)))
                .unwrap_or_default();
            format!(
                " {} {}{name};",
                term(d.user_id().as_str()),
                term(d.device_id().as_str())
            )
        })
        .collect()
}

/// Devices of the room's members this tool will not share a room key with by
/// default: neither verified nor blacklisted, other than this device. Only
/// devices this store already knows are listed; matrix-sdk's
/// `OnlyTrustedDevices` strategy withholds the key from the rest at send time.
async fn untrusted_devices(room: &Room) -> Result<Vec<Device>> {
    let client = room.client();
    let own_user = client.user_id().map(ToOwned::to_owned);
    let own_device = client.device_id().map(ToOwned::to_owned);
    let mut found = Vec::new();
    for member in room
        .members(RoomMemberships::ACTIVE)
        .await
        .context("cannot list room members")?
    {
        let devices = client
            .encryption()
            .get_user_devices(member.user_id())
            .await?;
        for device in devices.devices() {
            if own_user.as_deref() == Some(member.user_id())
                && own_device.as_deref() == Some(device.device_id())
            {
                continue;
            }
            if device.is_verified() || device.is_blacklisted() || device.is_deleted() {
                continue;
            }
            found.push(device);
        }
    }
    Ok(found)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn send_error() -> std::io::Error {
        std::io::Error::other("server said no")
    }

    #[test]
    fn failed_send_is_an_error_even_when_the_discard_fails() {
        let err = settle_send::<u8, _, _>(Err(send_error()), Err("disk full")).unwrap_err();
        let chain = format!("{err:#}");
        assert!(chain.contains("server said no"), "{chain}");
        assert!(
            chain.contains("sending failed") && chain.contains("disk full"),
            "{chain}"
        );
        assert!(!chain.starts_with("sent"), "{chain}");
    }

    #[test]
    fn message_content_follows_matrix_send_e2ee() {
        let plain = message_content(&json!({"body": "hi"})).unwrap();
        assert_eq!(
            serde_json::to_value(&plain).unwrap(),
            json!({"msgtype": "m.text", "body": "hi"})
        );
        let notice = message_content(&json!({"body": "n", "msgtype": "m.notice"})).unwrap();
        assert_eq!(
            serde_json::to_value(&notice).unwrap()["msgtype"],
            "m.notice"
        );
        let full = serde_json::to_value(
            message_content(&json!({
                "body": "hi @a", "msgtype": "m.emote",
                "mentions": ["@a:example.org", "@a:example.org", "@b:example.org"],
                "mention_room": true,
                "formatted_body": "hi <b>a</b>",
                "reply_to": "$parent:example.org",
                "thread_root": "$root:example.org",
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(full["msgtype"], "m.emote");
        assert_eq!(
            full["m.mentions"],
            json!({"user_ids": ["@a:example.org", "@b:example.org"], "room": true})
        );
        // "hi @a" pills @a:example.org, so the rendered HTML wins.
        assert_eq!(full["format"], "org.matrix.custom.html");
        assert_eq!(
            full["formatted_body"],
            "hi <a href=\"https://matrix.to/#/@a:example.org\">a</a>"
        );
        // A reply inside a thread is a genuine reply, not a fallback:
        // is_falling_back false, which ruma leaves out of the JSON.
        assert_eq!(
            full["m.relates_to"],
            json!({"rel_type": "m.thread", "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$parent:example.org"}})
        );
        let thread = serde_json::to_value(
            message_content(&json!({"body": "t", "thread_root": "$root:example.org"})).unwrap(),
        )
        .unwrap();
        assert_eq!(
            thread["m.relates_to"],
            json!({"rel_type": "m.thread", "event_id": "$root:example.org",
                "is_falling_back": true, "m.in_reply_to": {"event_id": "$root:example.org"}})
        );
        // Both cases on the typed relation: fallback only without --reply.
        let falling_back = |request: Value| {
            let content = message_content(&request).unwrap();
            let thread = content.thread().expect("a thread relation");
            (
                thread.is_falling_back,
                thread.in_reply_to.as_ref().unwrap().event_id.to_string(),
            )
        };
        assert_eq!(
            falling_back(json!({"body": "t", "thread_root": "$root:example.org",
                "reply_to": "$parent:example.org"})),
            (false, "$parent:example.org".to_owned())
        );
        assert_eq!(
            falling_back(json!({"body": "t", "thread_root": "$root:example.org"})),
            (true, "$root:example.org".to_owned())
        );
        let reply = serde_json::to_value(
            message_content(&json!({"body": "r", "reply_to": "$p:example.org"})).unwrap(),
        )
        .unwrap();
        assert_eq!(
            reply["m.relates_to"],
            json!({"m.in_reply_to": {"event_id": "$p:example.org"}})
        );
        // A body that renders to itself keeps a formatted_body of the request.
        let given = serde_json::to_value(
            message_content(&json!({"body": "x", "formatted_body": "<b>x</b>"})).unwrap(),
        )
        .unwrap();
        assert_eq!(given["formatted_body"], "<b>x</b>");
    }

    fn send_args(argv: &[&str]) -> SendArgs {
        use clap::Parser;
        let cli =
            crate::Cli::try_parse_from([&["matrix-e2ee-cli", "send"][..], argv].concat()).unwrap();
        let crate::Command::Send(args) = cli.command else {
            panic!("not send")
        };
        args
    }

    fn outcome() -> SendOutcome {
        SendOutcome {
            event_id: "$ev1:example.org".into(),
            room_id: "!r:example.org".into(),
            encrypted: true,
            warnings: vec![],
        }
    }

    #[test]
    fn the_ticket_flow_invocation_keeps_its_event_id_line() {
        // it-maintenance ticket-flow.py:
        //   r = _matrix("matrix-send-e2ee.py", room, text, *_trust_args())
        //   m = re.search(r"Event ID: (\$\S+)", r.stdout + r.stderr)
        let event_id_line = fancy_regex::Regex::new(r"Event ID: (\$\S+)").unwrap();
        for trust in [&[][..], &["--trust-unverified-devices"]] {
            let args = send_args(&[&["!r:example.org", "OPS-1 is done"][..], trust].concat());
            let request = send_request(&args, None).unwrap();
            assert_eq!(
                request,
                json!({"op": "send", "room": "!r:example.org", "body": "OPS-1 is done",
                    "msgtype": "m.text", "trust_unverified_devices": !trust.is_empty()})
            );
            let lines = outcome_lines(&outcome(), "!r:example.org", args.json, args.quiet).unwrap();
            assert_eq!(
                lines,
                [
                    "Message sent to !r:example.org",
                    "Event ID: $ev1:example.org"
                ]
            );
            let stdout = lines.join("\n") + "\n";
            let found = event_id_line.captures(stdout.as_str()).unwrap().unwrap();
            assert_eq!(found.get(1).unwrap().as_str(), "$ev1:example.org");
        }
    }

    #[test]
    fn quiet_prints_the_event_id_and_json_wins() {
        let quiet = send_args(&["r", "hi", "-q"]);
        assert_eq!(
            outcome_lines(&outcome(), "r", quiet.json, quiet.quiet).unwrap(),
            ["$ev1:example.org"]
        );
        let both = send_args(&["r", "hi", "-q", "--json"]);
        let lines = outcome_lines(&outcome(), "r", both.json, both.quiet).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(
            serde_json::from_str::<Value>(&lines[0]).unwrap(),
            json!({"event_id": "$ev1:example.org", "room_id": "!r:example.org", "encrypted": true})
        );
        // --to: the confirmation names the person.
        let to = send_args(&["--to", "@jane:example.org", "hi"]);
        assert_eq!(
            outcome_lines(&outcome(), to.to.as_deref().unwrap(), false, false).unwrap()[0],
            "Message sent to @jane:example.org"
        );
    }

    /// The content matrix-send-e2ee.py sends for rich_args() with bot_prefix
    /// "🤖" (computed with the matrix-skill at 9f5663b), except that the
    /// script also writes "is_falling_back": true beside --reply.
    pub fn rich_python_content() -> Value {
        json!({
            "msgtype": "m.text",
            "body": "## Deploy\n\n🤖\nalice: **done**, see https://github.com/o/r/pull/7",
            "m.mentions": {"user_ids": ["@alice:example.org"], "room": true},
            "format": "org.matrix.custom.html",
            "formatted_body": "<h2>Deploy</h2>🤖<br><a href=\"https://matrix.to/#/@alice:example.org\">alice</a>: <strong>done</strong>, see <a href=\"https://github.com/o/r/pull/7\">o/r#7</a>",
            "m.relates_to": {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$parent:example.org"},
            },
        })
    }

    pub fn rich_args() -> SendArgs {
        send_args(&[
            "!r:example.org",
            "## Deploy\nalice: **done**, see https://github.com/o/r/pull/7",
            "--mention",
            "@alice:example.org",
            "--mention-room",
            "--thread",
            "$root:example.org",
            "--reply",
            "$parent:example.org",
        ])
    }

    #[test]
    fn send_request_builds_the_content_of_matrix_send_e2ee() {
        let request = send_request(&rich_args(), Some("🤖")).unwrap();
        assert_eq!(
            request["formatted_body"],
            rich_python_content()["formatted_body"]
        );
        let content = serde_json::to_value(message_content(&request).unwrap()).unwrap();
        assert_eq!(content, rich_python_content());
    }

    #[test]
    fn the_prefix_is_left_out_for_emotes_and_with_no_prefix() {
        for argv in [
            &["r", "waves", "--emote"][..],
            &["r", "waves", "--no-prefix"],
        ] {
            let request = send_request(&send_args(argv), Some("🤖")).unwrap();
            assert_eq!(request["body"], "waves", "{argv:?}");
        }
        let request = send_request(&send_args(&["r", "waves"]), Some("🤖")).unwrap();
        assert_eq!(request["body"], "🤖 waves");
        assert!(request.get("formatted_body").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_daemon_path_sends_the_event_of_the_direct_path() {
        use crate::commands::via_daemon_at;
        use crate::daemon_test_support::FakeDaemon;
        let request = send_request(&rich_args(), Some("🤖")).unwrap();
        let fake = FakeDaemon::start(Some(
            json!({"ok": true, "event_id": "$x", "room_id": "!r:example.org", "encrypted": true}),
        ));
        via_daemon_at::<SendOutcome>(&fake.path, request.clone(), "message")
            .await
            .unwrap()
            .unwrap();
        // What the daemon builds from the request it received, and what the
        // direct path builds from the request it holds.
        let via_daemon = serde_json::to_value(message_content(&fake.received()).unwrap()).unwrap();
        let direct = serde_json::to_value(message_content(&request).unwrap()).unwrap();
        assert_eq!(via_daemon, direct);
        assert_eq!(direct, rich_python_content());
    }

    /// A homeserver with the joined room !r:example.org of which @me is the
    /// only member, encrypted or not, which answers sends with `$sent`.
    pub fn room_server(encrypted: bool) -> crate::mock_homeserver::MockHomeserver {
        let server = crate::mock_homeserver::MockHomeserver::start();
        let member = json!({"type": "m.room.member", "state_key": "@me:example.org",
            "content": {"membership": "join"}, "sender": "@me:example.org",
            "event_id": "$m:example.org", "origin_server_ts": 1});
        let mut state = vec![member.clone()];
        if encrypted {
            state.push(json!({"type": "m.room.encryption", "state_key": "",
                "content": {"algorithm": "m.megolm.v1.aes-sha2"}, "sender": "@me:example.org",
                "event_id": "$e:example.org", "origin_server_ts": 1}));
        }
        let sync = json!({"next_batch": "s1", "rooms": {"join": {"!r:example.org": {
            "state": {"events": state}}}}});
        server.route("GET", "/_matrix/client/v3/sync", 200, &sync.to_string());
        let room = "/_matrix/client/v3/rooms/!r:example.org";
        if encrypted {
            server.route(
                "GET",
                &format!("{room}/state/m.room.encryption"),
                200,
                r#"{"algorithm": "m.megolm.v1.aes-sha2"}"#,
            );
        } else {
            server.route(
                "GET",
                &format!("{room}/state/m.room.encryption"),
                404,
                r#"{"errcode": "M_NOT_FOUND", "error": "Event not found."}"#,
            );
        }
        server.route(
            "GET",
            &format!("{room}/members"),
            200,
            &json!({"chunk": [member]}).to_string(),
        );
        server.route(
            "PUT",
            &format!("{room}/send/"),
            200,
            r#"{"event_id": "$sent:example.org"}"#,
        );
        server
    }

    /// The sends the server received: (event type, body).
    pub fn sends(server: &crate::mock_homeserver::MockHomeserver) -> Vec<(String, Value)> {
        let prefix = "/_matrix/client/v3/rooms/!r:example.org/send/";
        server
            .received()
            .into_iter()
            .filter(|r| r.method == "PUT")
            .map(|r| {
                let rest = r
                    .path
                    .strip_prefix(prefix)
                    .unwrap_or_else(|| panic!("{}", r.path));
                let (event_type, txn) = rest.split_once('/').unwrap();
                assert!(!txn.is_empty(), "{}", r.path);
                (
                    event_type.to_owned(),
                    serde_json::from_str(&r.body).unwrap(),
                )
            })
            .collect()
    }

    pub fn plaintext_args() -> SendArgs {
        let mut args = rich_args();
        args.plaintext = true;
        args
    }

    #[test]
    fn plaintext_conflicts_with_trust_unverified_devices() {
        use clap::Parser;
        let err = crate::Cli::try_parse_from([
            "matrix-e2ee-cli",
            "send",
            "r",
            "hi",
            "--plaintext",
            "--trust-unverified-devices",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        assert_eq!(err.exit_code(), 2);
        assert!(send_args(&["r", "hi", "--plaintext"]).plaintext);
        assert!(!send_args(&["r", "hi"]).plaintext);
    }

    #[test]
    fn plaintext_help_says_what_it_does_and_what_it_is_for() {
        use clap::CommandFactory;
        let mut cli = crate::Cli::command();
        let send = cli.find_subcommand_mut("send").unwrap();
        let arg = send
            .get_arguments()
            .find(|a| a.get_id() == "plaintext")
            .unwrap();
        let help = arg.get_help().unwrap().to_string();
        for needle in [
            "unencrypted",
            "encrypted room",
            "cannot decrypt",
            "hookshot",
        ] {
            assert!(help.contains(needle), "{needle:?} missing in {help:?}");
        }
    }

    #[test]
    fn a_plaintext_request_has_its_own_op_and_the_same_message() {
        let encrypted = send_request(&rich_args(), Some("🤖")).unwrap();
        let plaintext = send_request(&plaintext_args(), Some("🤖")).unwrap();
        assert_eq!(plaintext["op"], PLAINTEXT_OP);
        assert!(request_is_plaintext(&plaintext));
        assert!(!request_is_plaintext(&encrypted));
        let mut same = plaintext.clone();
        same["op"] = json!("send");
        assert_eq!(same, encrypted);
    }

    #[tokio::test]
    async fn plaintext_goes_out_unencrypted_in_an_encrypted_room_after_the_warning() {
        let server = room_server(true);
        let client = server.client("@me:example.org").await;
        crate::commands::sync_once(&client).await.unwrap();
        let room = client
            .get_room(&RoomId::parse("!r:example.org").unwrap())
            .unwrap();
        assert!(matches!(
            room.latest_encryption_state().await.unwrap(),
            EncryptionState::Encrypted
        ));
        let request = send_request(&plaintext_args(), Some("🤖")).unwrap();
        let warned = std::sync::Mutex::new(Vec::new());
        let warn = |w: &str| {
            // Before the send: nothing was PUT yet.
            assert!(sends(&server).is_empty(), "warned after the send");
            warned.lock().unwrap().push(w.to_owned());
        };
        let outcome = execute_reporting(&client, &request, Some(&warn))
            .await
            .unwrap();
        assert_eq!(*warned.lock().unwrap(), [PLAINTEXT_WARNING]);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let content = serde_json::to_value(message_content(&request).unwrap()).unwrap();
        assert_eq!(content, rich_python_content());
        assert_eq!(sends(&server), [("m.room.message".to_owned(), content)]);
        assert!(
            !server
                .received()
                .iter()
                .any(|r| r.path.contains("m.room.encrypted")),
            "{:?}",
            server.received()
        );
        assert!(!outcome.encrypted);
        let lines = outcome_lines(&outcome, "!r:example.org", true, false).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&lines[0]).unwrap(),
            json!({"event_id": "$sent:example.org", "room_id": "!r:example.org", "encrypted": false})
        );
    }

    #[tokio::test]
    async fn without_plaintext_the_same_room_gets_an_encrypted_event() {
        let server = room_server(true);
        let client = server.client("@me:example.org").await;
        crate::commands::sync_once(&client).await.unwrap();
        let request = send_request(&rich_args(), Some("🤖")).unwrap();
        let outcome = execute(&client, &request).await.unwrap();
        assert!(outcome.encrypted);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let sent = sends(&server);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].0, "m.room.encrypted");
        assert_eq!(sent[0].1["algorithm"], "m.megolm.v1.aes-sha2");
        assert!(sent[0].1.get("body").is_none(), "{:?}", sent[0].1);
    }

    #[tokio::test]
    async fn plaintext_in_an_unencrypted_room_has_no_warning() {
        let server = room_server(false);
        let client = server.client("@me:example.org").await;
        crate::commands::sync_once(&client).await.unwrap();
        let request =
            send_request(&send_args(&["!r:example.org", "hi", "--plaintext"]), None).unwrap();
        let warn = |w: &str| panic!("warned: {w}");
        let outcome = execute_reporting(&client, &request, Some(&warn))
            .await
            .unwrap();
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.encrypted);
        assert_eq!(
            sends(&server),
            [(
                "m.room.message".to_owned(),
                json!({"msgtype": "m.text", "body": "hi"})
            )]
        );
    }

    #[tokio::test]
    async fn a_plaintext_request_that_trusts_unverified_devices_is_refused() {
        let server = room_server(true);
        let client = server.client("@me:example.org").await;
        crate::commands::sync_once(&client).await.unwrap();
        let mut request = send_request(&plaintext_args(), None).unwrap();
        request["trust_unverified_devices"] = json!(true);
        let err = execute(&client, &request).await.unwrap_err().to_string();
        assert!(err.contains("no room key"), "{err}");
        assert!(sends(&server).is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_that_does_not_know_plaintext_refuses_it() {
        use crate::commands::via_daemon_at;
        use crate::daemon_test_support::FakeDaemon;
        let request = send_request(&plaintext_args(), None).unwrap();
        // What the daemon of 0.2.0 and 0.3.0 answers for an op it does not
        // know; for a field it does not know it answers nothing different
        // and encrypts, hence the op.
        let fake = FakeDaemon::start(Some(
            json!({"ok": false, "error": "unknown op: \"send_plaintext\""}),
        ));
        let err = via_daemon_at::<SendOutcome>(&fake.path, request.clone(), "message")
            .await
            .map_err(|err| daemon_refusal(err, &request))
            .unwrap_err();
        let received = fake.received();
        assert_eq!(received["op"], PLAINTEXT_OP);
        let chain = format!("{err:#}");
        assert!(chain.contains("older than --plaintext"), "{chain}");
        assert!(chain.contains("unknown op"), "{chain}");
        // Another refusal of a plaintext send, and any refusal of an
        // encrypted one, stays as it is.
        let other = daemon_refusal(anyhow::anyhow!("the server said no"), &request);
        assert_eq!(format!("{other:#}"), "the server said no");
        let encrypted = send_request(&rich_args(), None).unwrap();
        let unknown = daemon_refusal(anyhow::anyhow!("unknown op: \"send\""), &encrypted);
        assert_eq!(format!("{unknown:#}"), "unknown op: \"send\"");
    }

    /// HTML the Markdown renderer would escape, with text it would rewrite
    /// (bold, a URL to shorten, an id to pill) and a final newline.
    pub const GIVEN_HTML: &str = "<details><summary>2 skills &amp; more</summary>\n<ul><li>**b** https://github.com/o/r/pull/7</li></ul>alice @alice:example.org</details>\n";

    /// A bot prefix that needs escaping in HTML.
    pub const MARKUP_PREFIX: &str = "🤖 <ci>";

    pub fn html_file(html: impl AsRef<[u8]>) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), html).unwrap();
        file
    }

    /// [`rich_args`] with --formatted-body-file FILE.
    pub fn formatted_args(file: &Path) -> SendArgs {
        let mut args = rich_args();
        args.formatted_body_file = Some(file.to_owned());
        args
    }

    /// The content for [`formatted_args`] with [`GIVEN_HTML`] and
    /// [`MARKUP_PREFIX`]: MESSAGE keeps its Markdown, the prefix is not
    /// moved behind its heading, and mention, thread and reply are those of
    /// [`rich_python_content`].
    pub fn formatted_content() -> Value {
        let mut content = rich_python_content();
        content["body"] =
            json!("🤖 <ci> ## Deploy\nalice: **done**, see https://github.com/o/r/pull/7");
        content["formatted_body"] = json!(format!("🤖 &lt;ci&gt; {GIVEN_HTML}"));
        content
    }

    /// The content of an m.room.encrypted event CLIENT sent to the room of
    /// [`room_server`], decrypted with the client's own room key.
    pub async fn decrypted_content(client: &Client, encrypted: &Value) -> Value {
        use matrix_sdk::ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent;
        use matrix_sdk::ruma::serde::Raw;
        let event = json!({"type": "m.room.encrypted", "event_id": "$sent:example.org",
            "sender": "@me:example.org", "origin_server_ts": 1, "content": encrypted});
        let raw = Raw::<OriginalSyncRoomEncryptedEvent>::from_json_string(event.to_string());
        let room = client
            .get_room(&RoomId::parse("!r:example.org").unwrap())
            .unwrap();
        let event = room.decrypt_event(&raw.unwrap(), None).await.unwrap();
        let event: Value = serde_json::from_str(event.raw().json().get()).unwrap();
        assert_eq!(event["type"], "m.room.message", "{event}");
        event["content"].clone()
    }

    #[test]
    fn formatted_body_file_conflicts_with_plaintext_and_emote() {
        use clap::Parser;
        let argv = ["matrix-e2ee-cli", "send", "r", "hi"];
        let file = ["--formatted-body-file", "f.html"];
        for other in ["--plaintext", "--emote"] {
            let err =
                crate::Cli::try_parse_from([&argv[..], &file, &[other]].concat()).expect_err(other);
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
            assert_eq!(err.exit_code(), 2);
        }
        let args = send_args(&[
            "r",
            "hi",
            "--formatted-body-file",
            "f.html",
            "--notice",
            "--trust-unverified-devices",
            "--json",
            "--quiet",
        ]);
        assert_eq!(
            args.formatted_body_file.as_deref(),
            Some(Path::new("f.html"))
        );
        assert!(send_args(&["r", "hi"]).formatted_body_file.is_none());
    }

    #[test]
    fn given_html_and_message_go_out_unchanged() {
        let file = html_file(GIVEN_HTML);
        let request = send_request(&formatted_args(file.path()), Some(MARKUP_PREFIX)).unwrap();
        assert_eq!(request["op"], FORMATTED_OP);
        let content = serde_json::to_value(message_content(&request).unwrap()).unwrap();
        assert_eq!(content, formatted_content());

        // Without a prefix both are the bytes given.
        let mut args = formatted_args(file.path());
        args.no_prefix = true;
        args.notice = true;
        args.trust_unverified_devices = true;
        let request = send_request(&args, Some(MARKUP_PREFIX)).unwrap();
        assert_eq!(request["trust_unverified_devices"], true);
        let content = serde_json::to_value(message_content(&request).unwrap()).unwrap();
        assert_eq!(content["msgtype"], "m.notice");
        assert_eq!(content["body"], args.message);
        assert_eq!(content["formatted_body"], GIVEN_HTML);

        // HTML equal to the message is sent as formatted_body too, and a
        // text that opens with the prefix does not get it twice.
        let file = html_file("🤖 done");
        let mut args = send_args(&["r", "🤖 done"]);
        args.formatted_body_file = Some(file.path().to_owned());
        let request = send_request(&args, Some("🤖")).unwrap();
        let content = serde_json::to_value(message_content(&request).unwrap()).unwrap();
        assert_eq!(
            content,
            json!({"msgtype": "m.text", "body": "🤖 done",
                "format": "org.matrix.custom.html", "formatted_body": "🤖 done"})
        );
    }

    #[test]
    fn an_empty_or_unreadable_html_file_gives_no_request() {
        for (html, reason) in [
            (&b""[..], "is empty"),
            (b" \n", "is empty"),
            (b"<b>\xff</b>", "cannot read"),
        ] {
            let file = html_file(html);
            let err = send_request(&formatted_args(file.path()), None).unwrap_err();
            let err = format!("{err:#}");
            assert!(err.contains(reason), "{html:?}: {err}");
            assert!(err.contains("nothing was sent"), "{html:?}: {err}");
        }
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("none.html");
        let err = send_request(&formatted_args(&missing), None).unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("cannot read") && err.contains("none.html"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn given_html_is_encrypted_in_an_encrypted_room() {
        let server = room_server(true);
        let client = server.client("@me:example.org").await;
        crate::commands::sync_once(&client).await.unwrap();
        let file = html_file(GIVEN_HTML);
        let request = send_request(&formatted_args(file.path()), Some(MARKUP_PREFIX)).unwrap();
        let outcome = execute(&client, &request).await.unwrap();
        assert!(outcome.encrypted);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let sent = sends(&server);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].0, "m.room.encrypted");
        for key in ["body", "formatted_body"] {
            assert!(sent[0].1.get(key).is_none(), "{:?}", sent[0].1);
        }
        assert_eq!(
            decrypted_content(&client, &sent[0].1).await,
            formatted_content()
        );
    }

    #[test]
    fn unverified_devices_are_counted_per_server() {
        let users = [
            "@a:z.example",
            "@b:a.example",
            "@a:z.example",
            "@c:z.example",
            "@d:b.example:8448",
        ]
        .map(|user| UserId::parse(user).unwrap());
        assert_eq!(
            per_server(users.iter().map(|user| &**user)),
            "3 at z.example, 1 at a.example, 1 at b.example:8448"
        );
    }

    #[tokio::test]
    async fn an_unverified_device_stops_given_html_as_any_message() {
        use matrix_sdk_base::crypto::OlmMachine;
        use matrix_sdk_base::crypto::types::requests::AnyOutgoingRequest;
        // A second device of the account, which nobody verified.
        let me = UserId::parse("@me:example.org").unwrap();
        let other = OlmMachine::new(&me, "OTHER".into()).await;
        let mut keys = Value::Null;
        for request in other.outgoing_requests().await.unwrap() {
            if let AnyOutgoingRequest::KeysUpload(upload) = request.request() {
                keys = serde_json::to_value(upload.device_keys.as_ref().unwrap()).unwrap();
            }
        }
        let server = room_server(true);
        server.route(
            "POST",
            "/_matrix/client/v3/keys/query",
            200,
            &json!({"device_keys": {me.as_str(): {"OTHER": keys}}, "failures": {}}).to_string(),
        );
        let client = server.client(me.as_str()).await;
        crate::commands::sync_once(&client).await.unwrap();
        client
            .encryption()
            .request_user_identity(&me)
            .await
            .unwrap();
        let file = html_file(GIVEN_HTML);
        let refusals = [
            send_request(&rich_args(), None).unwrap(),
            send_request(&formatted_args(file.path()), None).unwrap(),
        ]
        .map(|request| async {
            let request = request;
            execute(&client, &request).await.unwrap_err().to_string()
        });
        let [message, given_html] = refusals;
        let (message, given_html) = (message.await, given_html.await);
        assert!(
            message.contains("not verified") && message.contains("OTHER"),
            "{message}"
        );
        // The count answers "whose devices are these?" in front of the list,
        // also in the form in which main prints an error.
        let printed = crate::text::term(&message);
        let count = printed.find("not verified (1 at example.org)");
        assert!(
            count.is_some() && count < printed.find("OTHER"),
            "{printed}"
        );
        assert!(!printed.contains('\u{FFFD}'), "{printed}");
        assert_eq!(given_html, message);
        assert!(sends(&server).is_empty(), "{:?}", sends(&server));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_that_does_not_know_given_html_refuses_it() {
        use crate::commands::via_daemon_at;
        use crate::daemon_test_support::FakeDaemon;
        let file = html_file(GIVEN_HTML);
        let request = send_request(&formatted_args(file.path()), Some(MARKUP_PREFIX)).unwrap();
        // What a daemon without the op answers. As a "send" it would render
        // the body and drop the HTML, hence the op.
        let fake = FakeDaemon::start(Some(
            json!({"ok": false, "error": "unknown op: \"send_formatted\""}),
        ));
        let err = via_daemon_at::<SendOutcome>(&fake.path, request.clone(), "message")
            .await
            .map_err(|err| daemon_refusal(err, &request))
            .unwrap_err();
        assert_eq!(fake.received(), request);
        let chain = format!("{err:#}");
        assert!(
            chain.contains("older than --formatted-body-file"),
            "{chain}"
        );
        assert!(chain.contains("unknown op"), "{chain}");
        let mut as_send = request.clone();
        as_send["op"] = json!("send");
        let rendered = serde_json::to_value(message_content(&as_send).unwrap()).unwrap();
        assert_ne!(rendered["formatted_body"], request["formatted_body"]);
        // Another refusal stays as it is.
        let other = daemon_refusal(anyhow::anyhow!("the server said no"), &request);
        assert_eq!(format!("{other:#}"), "the server said no");
    }

    #[test]
    fn direct_room_choice_follows_find_direct_room() {
        let direct = json!({"@jane:e": ["!a:e", 5, "!b:e"], "@other:e": ["!c:e"]});
        let listed = listed_direct_rooms(Some(&direct), "@jane:e");
        assert_eq!(listed, ["!a:e", "!b:e"]);
        assert!(listed_direct_rooms(None, "@jane:e").is_empty());
        assert!(listed_direct_rooms(Some(&direct), "@Jane:e").is_empty());
        assert_eq!(
            choose_direct_room("@jane:e", &listed, &["!b:e".to_owned()]).unwrap(),
            "!b:e"
        );
        let err = |listed: &[String], usable: &[String]| {
            choose_direct_room("@jane:e", listed, usable)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(err(&[], &[]), "No direct chat with @jane:e in m.direct");
        assert_eq!(
            err(&listed, &[]),
            "No usable direct chat with @jane:e: m.direct lists !a:e, !b:e, but you or they have left each of them"
        );
        assert_eq!(
            err(&listed, &listed),
            "Several direct chats with @jane:e: !a:e, !b:e. Pass the room ID instead of --to"
        );
    }

    #[test]
    fn message_content_refuses_what_it_cannot_send() {
        assert!(message_content(&json!({})).is_err());
        assert!(message_content(&json!({"body": "x", "msgtype": "m.image"})).is_err());
        assert!(message_content(&json!({"body": "x", "mentions": "@a:e"})).is_err());
        assert!(message_content(&json!({"op": FORMATTED_OP, "body": "x"})).is_err());
    }

    #[test]
    fn successful_send_with_failed_discard_is_a_warning() {
        let (sent, warning) =
            settle_send::<u8, std::io::Error, _>(Ok(7), Err("disk full")).unwrap();
        assert_eq!(sent, 7);
        assert!(warning.is_some_and(|w| w.contains("disk full")));
        let (_, warning) = settle_send::<u8, std::io::Error, &str>(Ok(7), Ok(())).unwrap();
        assert!(warning.is_none());
    }
}
