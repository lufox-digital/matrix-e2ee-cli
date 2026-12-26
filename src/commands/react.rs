//! `react`: add, remove, swap or list the user's own reactions
//! (`m.reaction` annotations) on one event.
//!
//! matrix-sdk 0.20.0 sends `m.reaction` unencrypted also in an encrypted
//! room (`room/futures.rs`: "Reactions are currently famously not
//! encrypted"), so no room key is shared and the key-sharing rule of `send`
//! does not apply here.
//!
//! The user's own reactions are looked up on the server
//! (`/relations/{event}/m.annotation`), so the caller never needs a
//! reaction's event id. Only events known to be `m.reaction` are listed or
//! removed; an annotation this device cannot decrypt is skipped and counted.
//!
//! `--list --all-senders` lists the reactions of every member on the event
//! (sender, key, reaction event id), so a caller can see who else set a
//! status reaction.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use matrix_sdk::room::{IncludeRelations, RelationsOptions};
use matrix_sdk::ruma::events::reaction::ReactionEventContent;
use matrix_sdk::ruma::events::relation::{Annotation, RelationType};
use matrix_sdk::ruma::{EventId, OwnedEventId, UInt};
use matrix_sdk::{Client, Room};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ReactArgs;
use crate::commands::send::request_str;
use crate::commands::{fetch_event, parse_event_id, resolve_room, sync_once, via_daemon};
use crate::config::load_config;
use crate::session::{DataDirLock, KeySharing, Paths, Restored, restore};
use crate::text::{json_line, term};

/// Guard against a server that never stops paging (100 reactions a page).
pub const MAX_PAGES: usize = 50;

/// One live reaction of the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnReaction {
    pub key: String,
    pub event_id: String,
}

/// One live reaction of any member (`--list --all-senders`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reaction {
    pub sender: String,
    pub key: String,
    pub event_id: String,
}

/// What to do with KEY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Set KEY (not twice when it is already set).
    Add,
    /// Remove the user's own KEY reactions.
    Remove,
    /// Set KEY, then remove the user's own reactions with any of these keys.
    Replace(Vec<String>),
}

/// The steps for KEY in `mode`: whether to set it, and which of the user's
/// own reaction keys to remove afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub add: bool,
    pub drop: BTreeSet<String>,
}

impl Plan {
    pub fn new(key: &str, mode: &Mode) -> Self {
        match mode {
            Mode::Add => Plan {
                add: true,
                drop: BTreeSet::new(),
            },
            Mode::Remove => Plan {
                add: false,
                drop: BTreeSet::from([key.to_owned()]),
            },
            // A key that is both set and replaced is kept.
            Mode::Replace(old) => Plan {
                add: true,
                drop: old.iter().filter(|k| *k != key).cloned().collect(),
            },
        }
    }

    /// The keys whose reactions must be looked up first.
    pub fn lookup(&self, key: &str) -> BTreeSet<String> {
        let mut keys = self.drop.clone();
        if self.add {
            keys.insert(key.to_owned());
        }
        keys
    }
}

/// A reaction key must contain something visible and no control characters:
/// it is shown to every member as it is.
pub fn check_key(key: &str) -> Result<()> {
    if key.trim().is_empty() {
        bail!("the reaction key is empty");
    }
    if key.chars().any(char::is_control) {
        bail!("the reaction key contains control characters");
    }
    Ok(())
}

pub async fn run(args: ReactArgs) -> Result<()> {
    let paths = Paths::from_env()?;
    // Every KEY is checked before the first one is sent.
    let requests = requests_for(&args)?;
    let mut direct: Option<(Restored, DataDirLock)> = None;
    let mut outcomes = Vec::new();
    for request in &requests {
        match carry_out(&paths, request, &mut direct).await {
            Ok(outcome) => outcomes.push(outcome),
            Err(err) => {
                if let Some(note) = applied_note(&args.keys[..outcomes.len()]) {
                    eprintln!("{note}");
                }
                return Err(err);
            }
        }
    }
    let skipped: usize = outcomes.iter().map(|o| o.skipped_unconfirmed).sum();
    if skipped > 0 {
        eprintln!("{}", skipped_note(skipped, args.all_senders));
    }
    for line in render(&args, &outcomes)? {
        println!("{line}");
    }
    Ok(())
}

/// One request, through the watch daemon while it answers, else directly;
/// the direct client is opened once and kept for the following requests.
async fn carry_out(
    paths: &Paths,
    request: &Value,
    direct: &mut Option<(Restored, DataDirLock)>,
) -> Result<ReactOutcome> {
    if direct.is_none() {
        if let Some(outcome) =
            via_daemon::<ReactOutcome>(paths, request.clone(), "reaction").await?
        {
            return Ok(outcome);
        }
        let config = load_config()?;
        let lock = paths.lock().await?;
        // Reactions are sent unencrypted (see the module comment): no room key.
        let restored = restore(&config, paths, KeySharing::VerifiedOnly).await?;
        sync_once(&restored.client).await?;
        *direct = Some((restored, lock));
    }
    let (restored, _) = direct.as_ref().context("no client")?;
    execute(&restored.client, request).await
}

/// matrix-react.py's stderr line for the keys set before a failure.
pub fn applied_note(done: &[String]) -> Option<String> {
    if done.is_empty() {
        return None;
    }
    let keys: Vec<_> = done.iter().map(|k| term(k).into_owned()).collect();
    Some(format!("Applied before the error: {}", keys.join(" ")))
}

/// The stdout lines for the outcomes, one outcome per KEY in argument
/// order, as matrix-react.py prints them.
pub fn render(args: &ReactArgs, outcomes: &[ReactOutcome]) -> Result<Vec<String>> {
    if args.list && args.all_senders {
        // A watch daemon of 0.4.0 or earlier ignores all_senders and answers
        // with the user's own reactions: never pass that off as everyone's.
        let found = outcomes
            .first()
            .and_then(|o| o.all_reactions.clone())
            .context(
                "the answer lists no reactions of other senders: the watch daemon is older than this command; restart it",
            )?;
        if args.json {
            // Annotations this device cannot decrypt may be reactions: a
            // caller must not read an empty list as "nobody reacted" then.
            let undecryptable = outcomes.first().map_or(0, |o| o.skipped_unconfirmed);
            return Ok(vec![json_line(
                &json!({"reactions": found, "undecryptable": undecryptable}),
            )?]);
        }
        return Ok(found
            .iter()
            .map(|r| {
                format!(
                    "{}\t{}\t{}",
                    term(&r.sender),
                    term(&r.key),
                    term(&r.event_id)
                )
            })
            .collect());
    }
    if args.list {
        let found = outcomes
            .first()
            .and_then(|o| o.reactions.clone())
            .unwrap_or_default();
        if args.json {
            return Ok(vec![json_line(&json!({"reactions": found}))?]);
        }
        return Ok(found
            .iter()
            .map(|r| format!("{}\t{}", term(&r.key), term(&r.event_id)))
            .collect());
    }
    // Python reports "removed" only when it looked reactions up.
    let swap = args.remove || args.replace.is_some();
    let result = |o: &ReactOutcome| {
        if swap {
            json!({"event_id": o.event_id, "removed": removed_keys(o)})
        } else {
            json!({"event_id": o.event_id})
        }
    };
    if args.json {
        let value = match outcomes {
            [one] => result(one),
            many => json!({"results": many.iter().map(result).collect::<Vec<_>>()}),
        };
        return Ok(vec![json_line(&value)?]);
    }
    let target = term(&args.event_id);
    let mut lines = Vec::new();
    for (key, outcome) in args.keys.iter().zip(outcomes) {
        let id = outcome.event_id.as_deref().map(term).unwrap_or_default();
        if args.quiet {
            lines.push(id.into_owned());
        } else if args.remove {
            lines.push(format!(
                "Removed {} {} reaction(s) from {target}",
                outcome.removed.len(),
                term(key)
            ));
        } else {
            lines.push(format!("Reacted with {} to {target}", term(key)));
            lines.push(format!("Event ID: {id}"));
            if !outcome.removed.is_empty() {
                let removed: Vec<_> = removed_keys(outcome)
                    .iter()
                    .map(|k| term(k).into_owned())
                    .collect();
                lines.push(format!("Removed: {}", removed.join(" ")));
            }
        }
    }
    Ok(lines)
}

fn removed_keys(outcome: &ReactOutcome) -> Vec<String> {
    outcome.removed.iter().map(|r| r.key.clone()).collect()
}

/// The requests for the watch daemon (or the direct path), one per KEY in
/// argument order, as matrix-react.py's `apply_reactions` applies them.
/// Without `--list`, `--remove` and `--replace` each is matrix-watchd.py's
/// "react" (`room`, `event_id`, `key`); those three options travel as the
/// extra fields `list`, `remove` and `replace`, which only this tool's
/// daemon reads; so does `all_senders` with `list`. `replace` goes with the
/// last KEY only and leaves out the keys being set, so an earlier failure removes nothing and a key that is
/// both set and replaced is kept. Every key is checked as [`parse_mode`]
/// checks it before anything is sent.
pub fn requests_for(args: &ReactArgs) -> Result<Vec<Value>> {
    let base = json!({"op": "react", "room": args.room, "event_id": args.event_id});
    if args.list {
        let mut request = base;
        request["list"] = json!(true);
        if args.all_senders {
            request["all_senders"] = json!(true);
        }
        return Ok(vec![request]);
    }
    if args.keys.is_empty() {
        bail!("KEY is required unless --list is given");
    }
    let keep: Option<Vec<String>> = args.replace.as_ref().map(|old| {
        old.iter()
            .filter(|k| !args.keys.contains(k))
            .cloned()
            .collect()
    });
    let last = args.keys.len() - 1;
    args.keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let replace = keep.clone().filter(|old| index == last && !old.is_empty());
            let (key, _) = parse_mode(Some(key.clone()), args.remove, replace.clone())?;
            let mut request = base.clone();
            request["key"] = json!(key);
            if args.remove {
                request["remove"] = json!(true);
            } else if let Some(old) = replace {
                request["replace"] = json!(old);
            }
            Ok(request)
        })
        .collect()
}

/// KEY and the mode a "react" request asks for, checked by [`parse_mode`].
fn mode_of(request: &Value) -> Result<(String, Mode)> {
    let key = request_str(request, "key")?.to_owned();
    let remove = request.get("remove").and_then(Value::as_bool) == Some(true);
    let replace = match request.get("replace").filter(|v| !v.is_null()) {
        None => None,
        Some(old) => Some(
            old.as_array()
                .context("replace must be a list of reaction keys")?
                .iter()
                .map(|k| {
                    k.as_str()
                        .map(str::to_owned)
                        .context("replace must be a list of reaction keys")
                })
                .collect::<Result<Vec<_>>>()?,
        ),
    };
    parse_mode(Some(key), remove, replace)
}

/// What a reaction request is reported as, on the direct path and in the
/// daemon's answer: `reactions` for a list, `all_reactions` for a list of
/// all senders, the rest otherwise.
/// `skipped_unconfirmed` counts the annotations this device cannot decrypt:
/// the user's own (listed: all of them; otherwise those with a key to
/// drop), or everyone's for a list of all senders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactOutcome {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reactions: Option<Vec<OwnReaction>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_reactions: Option<Vec<Reaction>>,
    #[serde(default)]
    pub event_id: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub removed: Vec<OwnReaction>,
    #[serde(default)]
    pub skipped_unconfirmed: usize,
}

/// Carry out a "react" request with `client`.
pub async fn execute(client: &Client, request: &Value) -> Result<ReactOutcome> {
    let room = resolve_room(client, request_str(request, "room")?).await?;
    let event_id = parse_event_id(request_str(request, "event_id")?)?;
    let own = client
        .user_id()
        .context("the client has no user id")?
        .to_owned();

    if request.get("list").and_then(Value::as_bool) == Some(true) {
        if request.get("all_senders").and_then(Value::as_bool) == Some(true) {
            return list_all(&room, &event_id).await;
        }
        return list(&room, &event_id, own.as_str()).await;
    }

    let (key, mode) = mode_of(request)?;
    let plan = Plan::new(&key, &mode);
    if plan.add {
        let (_, target) = fetch_event(&room, &event_id).await?;
        check_reactable(&target)?;
    }
    let wanted = plan.lookup(&key);
    let lookup = own_reactions(
        &annotations(&room, &event_id).await?,
        own.as_str(),
        Some(&wanted),
    );

    let reaction_id = if plan.add {
        Some(set_key(&room, &event_id, &key, &lookup.found).await?)
    } else {
        None
    };
    let removed = remove_reactions(
        &room,
        &key,
        reaction_id.as_deref(),
        &lookup.found,
        &plan.drop,
    )
    .await?;
    Ok(ReactOutcome {
        reactions: None,
        all_reactions: None,
        event_id: reaction_id,
        key: Some(key),
        removed,
        skipped_unconfirmed: lookup.unconfirmed_among(&plan.drop),
    })
}

/// `--list`: the user's own confirmed reactions on the event.
async fn list(room: &Room, event_id: &EventId, own: &str) -> Result<ReactOutcome> {
    let lookup = own_reactions(&annotations(room, event_id).await?, own, None);
    Ok(ReactOutcome {
        reactions: Some(lookup.found),
        all_reactions: None,
        event_id: None,
        key: None,
        removed: Vec::new(),
        skipped_unconfirmed: lookup.unconfirmed.len(),
    })
}

/// `--list --all-senders`: every member's confirmed reactions on the event.
async fn list_all(room: &Room, event_id: &EventId) -> Result<ReactOutcome> {
    let (found, skipped) = all_reactions(&annotations(room, event_id).await?);
    Ok(ReactOutcome {
        reactions: None,
        all_reactions: Some(found),
        event_id: None,
        key: None,
        removed: Vec::new(),
        skipped_unconfirmed: skipped,
    })
}

/// KEY and the mode from the arguments. Only a key this command sends (a
/// new KEY, also the one `--replace` sets) must pass [`check_key`]; the key
/// of `--remove` and the OLD keys of `--replace` name existing reactions,
/// which another client may have set with any string, and are matched
/// exactly.
pub fn parse_mode(
    key: Option<String>,
    remove: bool,
    replace: Option<Vec<String>>,
) -> Result<(String, Mode)> {
    // clap requires KEY unless --list is given.
    let key = key.context("KEY is required unless --list is given")?;
    if remove {
        return Ok((key, Mode::Remove));
    }
    check_key(&key)?;
    Ok((key, replace.map_or(Mode::Add, Mode::Replace)))
}

/// Refuse a reaction target that is an edit (`m.replace`) or itself a
/// reaction (`m.reaction`, or any `m.annotation`): clients ignore
/// annotations on them. The relation is clear text also on an encrypted
/// event, so an undecryptable target is checked too.
pub fn check_reactable(event: &Value) -> Result<()> {
    let relation = event
        .get("content")
        .and_then(|c| c.get("m.relates_to"))
        .and_then(|r| r.get("rel_type"))
        .and_then(Value::as_str);
    if relation == Some("m.replace") {
        bail!("the event is an edit; pass the event id of the original message instead");
    }
    if relation == Some("m.annotation")
        || event.get("type").and_then(Value::as_str) == Some("m.reaction")
    {
        bail!("the event is itself a reaction; pass the event id of the original message instead");
    }
    Ok(())
}

/// Set KEY unless the user already reacted with it; the reaction's event id.
async fn set_key(
    room: &Room,
    event_id: &EventId,
    key: &str,
    found: &[OwnReaction],
) -> Result<String> {
    if let Some(existing) = found.iter().find(|r| r.key == key) {
        // A second identical annotation is rejected or duplicated; keep the first.
        return Ok(existing.event_id.clone());
    }
    let content = ReactionEventContent::new(Annotation::new(event_id.to_owned(), key.to_owned()));
    let sent = room
        .send(content)
        .await
        .context("sending the reaction failed")?;
    Ok(sent.response.event_id.to_string())
}

/// Redact the found reactions whose key is in `drop`. A failure says in
/// the error what already happened (`reaction_id`: KEY was set), since the
/// daemon's stderr is not the caller's.
async fn remove_reactions(
    room: &Room,
    key: &str,
    reaction_id: Option<&str>,
    found: &[OwnReaction],
    drop: &BTreeSet<String>,
) -> Result<Vec<OwnReaction>> {
    let mut removed: Vec<OwnReaction> = Vec::new();
    for reaction in found.iter().filter(|r| drop.contains(&r.key)) {
        let target = EventId::parse(&reaction.event_id)
            .with_context(|| format!("invalid reaction event id {:?}", reaction.event_id))?;
        if let Err(err) = room.redact(&target, None, None).await {
            // Say what already happened before the error.
            let mut done: Vec<String> = Vec::new();
            if let Some(id) = reaction_id {
                done.push(format!("set {key} ({id})"));
            }
            done.extend(
                removed
                    .iter()
                    .map(|r| format!("removed {} ({})", r.key, r.event_id)),
            );
            let done = if done.is_empty() {
                String::new()
            } else {
                format!(" (already done: {})", done.join(", "))
            };
            return Err(anyhow::Error::new(err)).with_context(|| {
                format!(
                    "could not remove {} ({}){done}",
                    reaction.key, reaction.event_id
                )
            });
        }
        removed.push(reaction.clone());
    }
    Ok(removed)
}

/// The stderr note for annotations left alone because their type is unknown.
fn skipped_note(count: usize, all_senders: bool) -> String {
    if all_senders {
        return format!(
            "skipped {count} encrypted annotation(s) that this device cannot decrypt: they may not be reactions, so they are not listed (run backup-restore to import the room key)"
        );
    }
    format!(
        "skipped {count} encrypted annotation(s) of yours that this device cannot decrypt: they may not be reactions, so they are neither listed nor removed (run backup-restore to import the room key)"
    )
}

/// Every annotation on `event_id` as JSON, following pagination. A failed
/// page is an error, never "no reactions".
async fn annotations(room: &Room, event_id: &EventId) -> Result<Vec<Value>> {
    let mut events = Vec::new();
    let mut from: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let options = RelationsOptions {
            from: from.take(),
            limit: Some(UInt::from(100u32)),
            include_relations: IncludeRelations::RelationsOfType(RelationType::Annotation),
            ..Default::default()
        };
        let page = room
            .relations(OwnedEventId::from(event_id), options)
            .await
            .with_context(|| format!("cannot read the reactions on {event_id}"))?;
        for event in &page.chunk {
            events.push(
                serde_json::from_str(event.raw().json().get())
                    .context("a reaction event is not valid JSON")?,
            );
        }
        match page.next_batch_token {
            Some(token) => from = Some(token),
            None => return Ok(events),
        }
    }
    bail!("more than {MAX_PAGES} pages of reactions on {event_id}")
}

/// The user's annotations on the event, split by what this device knows of
/// their type.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lookup {
    /// Live `m.reaction` events (sent in clear text, or decrypted).
    pub found: Vec<OwnReaction>,
    /// The keys of live annotations this device cannot decrypt
    /// (`m.room.encrypted`): their type is unknown, so they may be other
    /// events and are never redacted.
    pub unconfirmed: Vec<String>,
}

impl Lookup {
    /// How many unconfirmed annotations carry one of `keys`.
    pub fn unconfirmed_among(&self, keys: &BTreeSet<String>) -> usize {
        self.unconfirmed
            .iter()
            .filter(|k| keys.contains(*k))
            .count()
    }
}

/// The live annotations `user_id` set on the event, from the events the
/// server lists (decrypted where this device can); only the given keys when
/// `keys` is `Some`. Only an `m.reaction` is a reaction; an annotation this
/// device cannot decrypt is listed as unconfirmed. A redacted annotation
/// counts nowhere: redacting it again would only produce a useless event.
pub fn own_reactions(events: &[Value], user_id: &str, keys: Option<&BTreeSet<String>>) -> Lookup {
    let mut lookup = Lookup::default();
    for event in events {
        let Some(annotation) = live_annotation(event) else {
            continue;
        };
        if annotation.sender != user_id {
            continue;
        }
        if keys.is_some_and(|keys| !keys.contains(annotation.key)) {
            continue;
        }
        if annotation.confirmed {
            lookup.found.push(OwnReaction {
                key: annotation.key.to_owned(),
                event_id: annotation.event_id.to_owned(),
            });
        } else {
            lookup.unconfirmed.push(annotation.key.to_owned());
        }
    }
    lookup
}

/// Every member's live reactions on the event, in the order the server
/// lists them, and the number of live annotations this device cannot
/// decrypt (not listed: they may be other events).
pub fn all_reactions(events: &[Value]) -> (Vec<Reaction>, usize) {
    let mut found = Vec::new();
    let mut unconfirmed = 0;
    for annotation in events.iter().filter_map(live_annotation) {
        if annotation.confirmed {
            found.push(Reaction {
                sender: annotation.sender.to_owned(),
                key: annotation.key.to_owned(),
                event_id: annotation.event_id.to_owned(),
            });
        } else {
            unconfirmed += 1;
        }
    }
    (found, unconfirmed)
}

/// A live annotation as the server lists it.
struct LiveAnnotation<'a> {
    sender: &'a str,
    key: &'a str,
    event_id: &'a str,
    /// An `m.reaction`; false for an annotation this device cannot decrypt.
    confirmed: bool,
}

/// The annotation in `event`: an `m.reaction`, or an `m.room.encrypted`
/// event (type unknown) with an `m.annotation` relation; none for a
/// redacted event, any other type or a missing field.
fn live_annotation(event: &Value) -> Option<LiveAnnotation<'_>> {
    let confirmed = match event.get("type").and_then(Value::as_str)? {
        "m.reaction" => true,
        "m.room.encrypted" => false,
        _ => return None,
    };
    if super::is_redacted(event) {
        return None;
    }
    let relation = event.get("content")?.get("m.relates_to")?;
    if relation.get("rel_type").and_then(Value::as_str) != Some("m.annotation") {
        return None;
    }
    Some(LiveAnnotation {
        sender: event.get("sender").and_then(Value::as_str)?,
        key: relation.get("key").and_then(Value::as_str)?,
        event_id: event.get("event_id").and_then(Value::as_str)?,
        confirmed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "@me:example.org";

    fn reaction(id: &str, sender: &str, key: &str) -> Value {
        json!({
            "type": "m.reaction", "event_id": id, "sender": sender,
            "content": {"m.relates_to": {"rel_type": "m.annotation", "event_id": "$t", "key": key}}
        })
    }

    fn keys(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|k| (*k).to_owned()).collect()
    }

    #[test]
    fn only_own_live_annotations_count() {
        let mut redacted = reaction("$r3", ME, "✅");
        redacted["unsigned"] = json!({"redacted_because": {}});
        let mut reference = reaction("$r4", ME, "✅");
        reference["content"]["m.relates_to"]["rel_type"] = json!("m.reference");
        let encrypted = json!({
            "type": "m.room.encrypted", "event_id": "$r5", "sender": ME,
            "content": {"algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "x",
                        "m.relates_to": {"rel_type": "m.annotation", "event_id": "$t", "key": "▶️"}}
        });
        let message = json!({"type": "m.room.message", "event_id": "$r6", "sender": ME,
            "content": {"m.relates_to": {"rel_type": "m.annotation", "key": "✅"}}});
        let events = vec![
            reaction("$r1", ME, "✅"),
            reaction("$r2", "@other:example.org", "✅"),
            redacted,
            reference,
            encrypted,
            message,
        ];
        // The undecryptable annotation $r5 may be no reaction: never found,
        // only counted as unconfirmed.
        assert_eq!(
            own_reactions(&events, ME, None),
            Lookup {
                found: vec![OwnReaction {
                    key: "✅".into(),
                    event_id: "$r1".into()
                }],
                unconfirmed: vec!["▶️".into()],
            }
        );
        let only_play = own_reactions(&events, ME, Some(&keys(&["▶️"])));
        assert!(only_play.found.is_empty(), "{only_play:?}");
        assert_eq!(only_play.unconfirmed_among(&keys(&["▶️"])), 1);
        assert_eq!(only_play.unconfirmed_among(&keys(&["✅"])), 0);
        assert_eq!(
            own_reactions(&events, ME, Some(&keys(&["🩹"]))),
            Lookup::default()
        );
    }

    #[test]
    fn a_decrypted_reaction_counts() {
        // relations() decrypts what it can; a decrypted reaction reads m.reaction.
        let events = vec![reaction("$r1", ME, "▶️")];
        assert_eq!(own_reactions(&events, ME, None).found.len(), 1);
    }

    #[test]
    fn keys_are_compared_exactly() {
        // "✅" with and without a variation selector are different keys.
        let events = vec![reaction("$r1", ME, "✔\u{fe0f}")];
        assert_eq!(
            own_reactions(&events, ME, Some(&keys(&["✔"]))),
            Lookup::default()
        );
    }

    #[test]
    fn plans_for_each_mode() {
        assert_eq!(
            Plan::new("✅", &Mode::Add),
            Plan {
                add: true,
                drop: keys(&[])
            }
        );
        assert_eq!(
            Plan::new("✅", &Mode::Remove),
            Plan {
                add: false,
                drop: keys(&["✅"])
            }
        );
        let swap = Plan::new(
            "✅",
            &Mode::Replace(vec!["▶️".into(), "✅".into(), "🩹".into()]),
        );
        // The key being set is never removed by its own swap.
        assert_eq!(
            swap,
            Plan {
                add: true,
                drop: keys(&["▶️", "🩹"])
            }
        );
        assert_eq!(swap.lookup("✅"), keys(&["▶️", "✅", "🩹"]));
        assert_eq!(Plan::new("✅", &Mode::Remove).lookup("✅"), keys(&["✅"]));
    }

    #[test]
    fn the_daemon_request_checks_keys_as_parse_mode_does() {
        let args = |key: &str, remove: bool, replace: Option<Vec<String>>| ReactArgs {
            keys: vec![key.into()],
            remove,
            replace,
            ..react_args(&[])
        };
        let request_for = |a: &ReactArgs| requests_for(a).map(|mut r| r.remove(0));
        // --remove and the OLD keys of --replace name existing reactions.
        let request = request_for(&args("a\nb", true, None)).unwrap();
        assert_eq!(
            mode_of(&request).unwrap(),
            ("a\nb".to_owned(), Mode::Remove)
        );
        let request = request_for(&args("✅", false, Some(vec!["a\nb".into()]))).unwrap();
        assert_eq!(
            mode_of(&request).unwrap(),
            ("✅".to_owned(), Mode::Replace(vec!["a\nb".into()]))
        );
        // A KEY that is sent is checked on both sides of the socket.
        assert!(request_for(&args("a\nb", false, None)).is_err());
        assert!(mode_of(&json!({"key": "a\nb"})).is_err());
        assert!(mode_of(&json!({"key": "a\nb", "replace": ["✅"]})).is_err());
        assert_eq!(
            mode_of(&json!({"key": "✅"})).unwrap(),
            ("✅".to_owned(), Mode::Add)
        );
    }

    #[test]
    fn only_keys_that_are_sent_are_checked() {
        let odd = || Some("a\nb".to_owned());
        // --remove names an existing reaction: matched exactly, never checked.
        assert_eq!(
            parse_mode(odd(), true, None).unwrap(),
            ("a\nb".to_owned(), Mode::Remove)
        );
        // OLD keys of --replace are existing reactions too.
        assert_eq!(
            parse_mode(Some("✅".into()), false, Some(vec!["a\nb".into()])).unwrap(),
            ("✅".to_owned(), Mode::Replace(vec!["a\nb".into()]))
        );
        // A new KEY is sent, in both add and replace mode.
        assert!(parse_mode(odd(), false, None).is_err());
        assert!(parse_mode(odd(), false, Some(vec!["✅".into()])).is_err());
        assert!(parse_mode(None, false, None).is_err());
        assert_eq!(
            parse_mode(Some("✅".into()), false, None).unwrap(),
            ("✅".to_owned(), Mode::Add)
        );
    }

    #[test]
    fn edits_and_reactions_are_no_reaction_targets() {
        let message =
            json!({"type": "m.room.message", "content": {"msgtype": "m.text", "body": "hi"}});
        assert!(check_reactable(&message).is_ok());
        let thread_reply = json!({"type": "m.room.message", "content": {"msgtype": "m.text", "body": "hi",
            "m.relates_to": {"rel_type": "m.thread", "event_id": "$root"}}});
        assert!(check_reactable(&thread_reply).is_ok());
        let undecryptable = json!({"type": "m.room.encrypted", "content": {"ciphertext": "x"}});
        assert!(check_reactable(&undecryptable).is_ok());

        let edit = json!({"type": "m.room.message", "content": {"msgtype": "m.text", "body": "* hi",
            "m.relates_to": {"rel_type": "m.replace", "event_id": "$o"}}});
        let err = check_reactable(&edit).unwrap_err().to_string();
        assert!(err.contains("edit") && err.contains("original"), "{err}");
        let encrypted_edit = json!({"type": "m.room.encrypted", "content": {"ciphertext": "x",
            "m.relates_to": {"rel_type": "m.replace", "event_id": "$o"}}});
        assert!(check_reactable(&encrypted_edit).is_err());
        let err = check_reactable(&reaction("$r", ME, "✅"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("reaction") && err.contains("original"),
            "{err}"
        );
        let encrypted_annotation = json!({"type": "m.room.encrypted", "content": {"ciphertext": "x",
            "m.relates_to": {"rel_type": "m.annotation", "event_id": "$o", "key": "✅"}}});
        assert!(check_reactable(&encrypted_annotation).is_err());
    }

    fn react_args(keys: &[&str]) -> ReactArgs {
        ReactArgs {
            room: "#it:netresearch.de".into(),
            event_id: "$eventId".into(),
            keys: keys.iter().map(|k| (*k).to_owned()).collect(),
            remove: false,
            replace: None,
            list: false,
            all_senders: false,
            trust_unverified_devices: false,
            quiet: false,
            json: false,
        }
    }

    fn outcome(event_id: Option<&str>, removed: &[(&str, &str)]) -> ReactOutcome {
        ReactOutcome {
            reactions: None,
            all_reactions: None,
            event_id: event_id.map(str::to_owned),
            key: None,
            removed: removed
                .iter()
                .map(|(k, id)| OwnReaction {
                    key: (*k).into(),
                    event_id: (*id).into(),
                })
                .collect(),
            skipped_unconfirmed: 0,
        }
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn several_keys_are_one_request_each_with_the_swap_after_the_last() {
        // claiming-a-ticket.md: '🩹' --replace '▶️' '✅'
        let swap = ReactArgs {
            replace: Some(strs(&["▶️", "✅"])),
            ..react_args(&["🩹"])
        };
        assert_eq!(
            requests_for(&swap).unwrap(),
            vec![
                json!({"op": "react", "room": "#it:netresearch.de", "event_id": "$eventId",
                        "key": "🩹", "replace": ["▶️", "✅"]})
            ]
        );
        // matrix-react.py: "✅" "🤖" --replace "▶️" "🤖": the swap runs after
        // the last key, and a key that is set is never removed.
        let many = ReactArgs {
            replace: Some(strs(&["▶️", "🤖"])),
            ..react_args(&["✅", "🤖"])
        };
        let requests = requests_for(&many).unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["key"], json!("✅"));
        assert!(requests[0].get("replace").is_none(), "{}", requests[0]);
        assert_eq!(requests[1]["key"], json!("🤖"));
        assert_eq!(requests[1]["replace"], json!(["▶️"]));
        // All OLD keys are set again: nothing to remove.
        let kept = ReactArgs {
            replace: Some(strs(&["✅"])),
            ..react_args(&["✅", "🤖"])
        };
        assert!(
            requests_for(&kept)
                .unwrap()
                .iter()
                .all(|r| r.get("replace").is_none())
        );
        // --remove takes each key back.
        let remove = ReactArgs {
            remove: true,
            ..react_args(&["✅", "🤖"])
        };
        let requests = requests_for(&remove).unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| r["remove"] == json!(true)));
        assert_eq!(requests[1]["key"], json!("🤖"));
        let list = ReactArgs {
            list: true,
            ..react_args(&[])
        };
        assert_eq!(
            requests_for(&list).unwrap(),
            vec![
                json!({"op": "react", "room": "#it:netresearch.de", "event_id": "$eventId", "list": true})
            ]
        );
        assert!(requests_for(&react_args(&[])).is_err());
    }

    #[test]
    fn a_bad_key_anywhere_stops_the_call_before_anything_is_sent() {
        assert!(requests_for(&react_args(&["✅", "a\nb"])).is_err());
        assert!(requests_for(&react_args(&["✅", " "])).is_err());
    }

    #[test]
    fn default_output_is_matrix_react_py_s() {
        // ticket-flow.py parses r"Event ID: (\$\S+)" from stdout + stderr and
        // takes the first match: it must be the first key's.
        let lines = render(
            &react_args(&["▶️", "🤖"]),
            &[outcome(Some("$r1"), &[]), outcome(Some("$r2"), &[])],
        )
        .unwrap();
        assert_eq!(
            lines,
            strs(&[
                "Reacted with ▶️ to $eventId",
                "Event ID: $r1",
                "Reacted with 🤖 to $eventId",
                "Event ID: $r2",
            ])
        );
        let first = lines
            .iter()
            .find_map(|l| l.strip_prefix("Event ID: "))
            .unwrap();
        assert!(first.starts_with('$') && !first.contains(char::is_whitespace));
        assert_eq!(first, "$r1");

        let swap = ReactArgs {
            replace: Some(strs(&["▶️", "✅"])),
            ..react_args(&["🩹"])
        };
        assert_eq!(
            render(
                &swap,
                &[outcome(Some("$r3"), &[("▶️", "$o1"), ("✅", "$o2")])]
            )
            .unwrap(),
            strs(&[
                "Reacted with 🩹 to $eventId",
                "Event ID: $r3",
                "Removed: ▶️ ✅"
            ])
        );
        let remove = ReactArgs {
            remove: true,
            ..react_args(&["✅", "🤖"])
        };
        assert_eq!(
            render(
                &remove,
                &[outcome(None, &[("✅", "$o")]), outcome(None, &[])]
            )
            .unwrap(),
            strs(&[
                "Removed 1 ✅ reaction(s) from $eventId",
                "Removed 0 🤖 reaction(s) from $eventId",
            ])
        );
    }

    #[test]
    fn quiet_prints_the_event_ids_only() {
        let quiet = ReactArgs {
            quiet: true,
            ..react_args(&["▶️", "🤖"])
        };
        assert_eq!(
            render(
                &quiet,
                &[outcome(Some("$r1"), &[]), outcome(Some("$r2"), &[])]
            )
            .unwrap(),
            strs(&["$r1", "$r2"])
        );
        let quiet_remove = ReactArgs {
            quiet: true,
            remove: true,
            ..react_args(&["✅"])
        };
        assert_eq!(
            render(&quiet_remove, &[outcome(None, &[("✅", "$o")])]).unwrap(),
            strs(&[""])
        );
    }

    #[test]
    fn json_is_matrix_react_py_s() {
        let parse = |a: &ReactArgs, o: &[ReactOutcome]| -> Value {
            let lines = render(a, o).unwrap();
            assert_eq!(lines.len(), 1, "{lines:?}");
            serde_json::from_str(&lines[0]).unwrap()
        };
        let json_args = |keys: &[&str]| ReactArgs {
            json: true,
            ..react_args(keys)
        };
        // A plain reaction: what the server answered.
        assert_eq!(
            parse(&json_args(&["✅"]), &[outcome(Some("$r1"), &[])]),
            json!({"event_id": "$r1"})
        );
        // --json wins over -q.
        let both = ReactArgs {
            quiet: true,
            ..json_args(&["✅"])
        };
        assert_eq!(
            parse(&both, &[outcome(Some("$r1"), &[])]),
            json!({"event_id": "$r1"})
        );
        // A swap reports the removed keys, also when there were none.
        let swap = ReactArgs {
            replace: Some(strs(&["▶️"])),
            ..json_args(&["✅"])
        };
        assert_eq!(
            parse(&swap, &[outcome(Some("$r1"), &[("▶️", "$o")])]),
            json!({"event_id": "$r1", "removed": ["▶️"]})
        );
        assert_eq!(
            parse(&swap, &[outcome(Some("$r1"), &[])]),
            json!({"event_id": "$r1", "removed": []})
        );
        let remove = ReactArgs {
            remove: true,
            ..json_args(&["✅"])
        };
        assert_eq!(
            parse(&remove, &[outcome(None, &[("✅", "$o")])]),
            json!({"event_id": null, "removed": ["✅"]})
        );
        // Several keys: one result each.
        assert_eq!(
            parse(
                &json_args(&["▶️", "🤖"]),
                &[outcome(Some("$r1"), &[]), outcome(Some("$r2"), &[])]
            ),
            json!({"results": [{"event_id": "$r1"}, {"event_id": "$r2"}]})
        );
    }

    #[test]
    fn list_output_is_matrix_react_py_s() {
        let listed = ReactOutcome {
            reactions: Some(vec![OwnReaction {
                key: "✅".into(),
                event_id: "$r1".into(),
            }]),
            skipped_unconfirmed: 1,
            ..outcome(None, &[])
        };
        let list = ReactArgs {
            list: true,
            ..react_args(&[])
        };
        assert_eq!(
            render(&list, std::slice::from_ref(&listed)).unwrap(),
            strs(&["✅\t$r1"])
        );
        let json_list = ReactArgs { json: true, ..list };
        let line = render(&json_list, &[listed]).unwrap().remove(0);
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"reactions": [{"key": "✅", "event_id": "$r1"}]})
        );
    }

    #[test]
    fn all_senders_lists_every_member_s_live_reactions() {
        let mut redacted = reaction("$r3", "@b:example.org", "✅");
        redacted["unsigned"] = json!({"redacted_because": {}});
        let mut reference = reaction("$r4", "@b:example.org", "✅");
        reference["content"]["m.relates_to"]["rel_type"] = json!("m.reference");
        let encrypted = json!({
            "type": "m.room.encrypted", "event_id": "$r5", "sender": "@c:example.org",
            "content": {"algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "x",
                        "m.relates_to": {"rel_type": "m.annotation", "event_id": "$t", "key": "▶️"}}
        });
        let message = json!({"type": "m.room.message", "event_id": "$r6", "sender": ME,
            "content": {"m.relates_to": {"rel_type": "m.annotation", "key": "✅"}}});
        let events = vec![
            reaction("$r1", ME, "▶️"),
            reaction("$r2", "@b:example.org", "🩹"),
            redacted,
            reference,
            encrypted,
            message,
        ];
        let reacted = |id: &str, sender: &str, key: &str| Reaction {
            sender: sender.into(),
            key: key.into(),
            event_id: id.into(),
        };
        assert_eq!(
            all_reactions(&events),
            (
                vec![
                    reacted("$r1", ME, "▶️"),
                    reacted("$r2", "@b:example.org", "🩹")
                ],
                1
            )
        );
        // The own listing of the same events is unchanged.
        assert_eq!(
            own_reactions(&events, ME, None).found,
            vec![OwnReaction {
                key: "▶️".into(),
                event_id: "$r1".into()
            }]
        );
    }

    #[test]
    fn all_senders_travels_with_list_only() {
        let all = ReactArgs {
            list: true,
            all_senders: true,
            ..react_args(&[])
        };
        assert_eq!(
            requests_for(&all).unwrap(),
            vec![
                json!({"op": "react", "room": "#it:netresearch.de", "event_id": "$eventId",
                        "list": true, "all_senders": true})
            ]
        );
    }

    #[test]
    fn all_senders_output() {
        let listed = ReactOutcome {
            all_reactions: Some(vec![
                Reaction {
                    sender: "@b:example.org".into(),
                    key: "🩹".into(),
                    event_id: "$r2".into(),
                },
                Reaction {
                    sender: ME.into(),
                    key: "▶️".into(),
                    event_id: "$r1".into(),
                },
            ]),
            ..outcome(None, &[])
        };
        let all = ReactArgs {
            list: true,
            all_senders: true,
            ..react_args(&[])
        };
        assert_eq!(
            render(&all, std::slice::from_ref(&listed)).unwrap(),
            strs(&["@b:example.org\t🩹\t$r2", "@me:example.org\t▶️\t$r1"])
        );
        let json_all = ReactArgs {
            json: true,
            ..react_args(&[])
        };
        let json_all = ReactArgs {
            list: true,
            all_senders: true,
            ..json_all
        };
        let line = render(&json_all, std::slice::from_ref(&listed))
            .unwrap()
            .remove(0);
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"reactions": [
                {"sender": "@b:example.org", "key": "🩹", "event_id": "$r2"},
                {"sender": "@me:example.org", "key": "▶️", "event_id": "$r1"}
            ], "undecryptable": 0})
        );
        // Nobody reacted: an empty list, not an error.
        let none = ReactOutcome {
            all_reactions: Some(Vec::new()),
            ..outcome(None, &[])
        };
        // Undecryptable annotations are counted in the JSON.
        let hidden = ReactOutcome {
            skipped_unconfirmed: 2,
            ..none.clone()
        };
        let line = render(&json_all, std::slice::from_ref(&hidden))
            .unwrap()
            .remove(0);
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"reactions": [], "undecryptable": 2})
        );
        assert_eq!(
            render(&json_all, std::slice::from_ref(&none)).unwrap(),
            strs(&[r#"{"reactions":[],"undecryptable":0}"#])
        );
        // An older watch daemon answers with the own list only: an error.
        let old_daemon: ReactOutcome =
            serde_json::from_value(json!({"reactions": [{"key": "▶️", "event_id": "$r1"}]}))
                .unwrap();
        for args in [&all, &json_all] {
            let err = render(args, std::slice::from_ref(&old_daemon))
                .unwrap_err()
                .to_string();
            assert!(err.contains("restart"), "{err}");
        }
        // The answer of the own list does not carry all_reactions.
        let own = serde_json::to_value(outcome(None, &[])).unwrap();
        assert!(own.get("all_reactions").is_none(), "{own}");
    }

    #[test]
    fn the_skipped_note_names_whose_annotations() {
        assert!(skipped_note(2, false).contains("of yours"));
        assert!(!skipped_note(2, true).contains("of yours"));
        assert!(skipped_note(2, true).contains("skipped 2"));
    }

    #[test]
    fn the_applied_note_names_the_keys_set_before_the_error() {
        assert_eq!(applied_note(&[]), None);
        assert_eq!(
            applied_note(&strs(&["▶️", "🤖"])).as_deref(),
            Some("Applied before the error: ▶️ 🤖")
        );
    }

    #[test]
    fn empty_and_control_keys_are_refused() {
        assert!(check_key("✅").is_ok());
        assert!(check_key("👍🏽").is_ok());
        assert!(check_key("").is_err());
        assert!(check_key("  ").is_err());
        assert!(check_key("a\u{1b}[2J").is_err());
        assert!(check_key("a\nb").is_err());
    }
}
