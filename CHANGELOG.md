# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.4] - 2027-01-01

The refusal for devices that are not verified names their number per homeserver first.

### Changed

- When an encrypted `send` or `edit` is refused because of devices that are not verified, the message first counts them per homeserver, for example `139 at example.org`. The list of the devices follows at the end ([#31](https://github.com/lufox-digital/matrix-e2ee-cli/pull/31)).

## [0.4.3] - 2026-12-26

A read of several pages keeps what it has when a later request fails.

### Fixed

- `read` and `fetch-keys` return the events they have, with a warning, when a request after the first one fails. In 0.4.2 the command ended with an error and showed nothing. A failed first request stays an error ([#28](https://github.com/lufox-digital/matrix-e2ee-cli/pull/28)).
- After a scan that ended early, `fetch-keys` no longer says that all messages are decryptable. It names the messages it read only ([#28](https://github.com/lufox-digital/matrix-e2ee-cli/pull/28)).

## [0.4.2] - 2026-12-26

Reads that go past the event limit of a homeserver, and a send option for the caller's own HTML. `send --formatted-body-file` has not run against a homeserver yet.

### Added

- `send --formatted-body-file FILE` sends the HTML in FILE unchanged as `formatted_body`, encrypted like every message. MESSAGE is then the plain text and is not read as Markdown. A watch daemon started from 0.4.1 or earlier refuses the message, and the error asks for a daemon restart ([#26](https://github.com/lufox-digital/matrix-e2ee-cli/pull/26)).

### Fixed

- `read --limit N` and `fetch-keys --limit N` go on with the server's page tokens until they have N events or the start of the history. Synapse returns at most 1000 events for one request, and the rest was missing without a notice. The read stops after 30 seconds, 50 empty pages in a row or a repeated token, returns what it has and prints one warning ([#26](https://github.com/lufox-digital/matrix-e2ee-cli/pull/26)).
- With `read --request-keys`, a second read that fails or is cut short keeps the messages of the first one ([#26](https://github.com/lufox-digital/matrix-e2ee-cli/pull/26)).

## [0.4.1] - 2026-12-09

A listing of every member's reactions on an event, so a caller such as the matrix-skill can see who else set a status reaction, and two fixes: `backup-restore` restores the room keys of left rooms, and the data-directory lock is released explicitly. The listing through a running watch daemon has not run against a homeserver yet.

### Added

- `react --list --all-senders` lists the live reactions of every member on an event: sender, key and reaction event id per line, or `{"reactions": [{"sender", "key", "event_id"}], "undecryptable": N}` with `--json`, where N counts the annotations this device cannot decrypt, which may be reactions too. A watch daemon started from 0.4.0 or earlier ignores the flag; the command then stops and asks for a daemon restart instead of listing only the caller's own reactions ([#24](https://github.com/lufox-digital/matrix-e2ee-cli/pull/24)).

### Fixed

- `backup-restore` imports the room keys of every room the server-side key backup holds, left rooms included, instead of only the joined encrypted rooms. It reports the new keys and the backup's totals, reports a failed backup listing apart from room failures, and exits non-zero when the backup version changes during the run ([#19](https://github.com/lufox-digital/matrix-e2ee-cli/pull/19)).
- The `migrate-nio` store lock and the data-directory lock are released with an explicit unlock when their guard is dropped, so a child process forked at that moment can no longer keep the lock held ([#20](https://github.com/lufox-digital/matrix-e2ee-cli/pull/20)).

## [0.4.0] - 2026-11-28

Commands that let the matrix-skill run every script through this tool's one session, a plaintext send for bots that cannot decrypt, and reads while the watch daemon runs. The new room commands that write (`create-room`, `invite`, `power-level --set`) have not run against a homeserver yet.

### Added

- `rooms [--json] [--search TERM] [--lookup NAME]`, `resolve ALIAS`, `create-room NAME`, `invite ROOM USER_ID` and `power-level ROOM (--show | --get USER | --set USER LEVEL)`, with the output of the matrix-skill's scripts of the same names; while the watch daemon runs they go through it ([#16](https://github.com/netresearch/matrix-e2ee-cli/pull/16)).
- `send --plaintext` sends an unencrypted `m.room.message` even in an encrypted room, after a warning, for bots without encryption such as a matrix-hookshot bridge ([#17](https://github.com/netresearch/matrix-e2ee-cli/pull/17)).
- `read` goes through the watch daemon while it runs; `read --request-keys` there waits for two of the daemon's syncs instead of syncing itself ([#17](https://github.com/netresearch/matrix-e2ee-cli/pull/17)).

### Changed

- **Breaking:** a watch daemon started from 0.3.0 or earlier answers `rooms`, `resolve`, `create-room`, `invite`, `power-level`, `read` and `send --plaintext` with `unknown op`, and these commands then stop instead of taking the direct path. Restart the daemon after the upgrade ([#16](https://github.com/netresearch/matrix-e2ee-cli/pull/16), [#17](https://github.com/netresearch/matrix-e2ee-cli/pull/17)).

## [0.3.0] - 2026-11-27

The behaviour of the matrix-skill's E2EE scripts, so the skill can call this CLI in their place, and device verification that an agent can drive. Key requests and agent verification have not run against a second, live device yet.

### Added

- `send` renders Markdown to HTML as the matrix-skill's `formatting.py` does, and takes `--mention`, `--mention-room`, `--thread`, `--reply`, `--to @user` (direct chat) and `--no-prefix`; `send` and `edit` prepend the `bot_prefix` of the config file ([#10](https://github.com/netresearch/matrix-e2ee-cli/pull/10)).
- `react` sets several keys in one call; `redact` takes `--reason` ([#9](https://github.com/netresearch/matrix-e2ee-cli/pull/9)).
- `read -l`, `read -k`/`--request-keys` and a `fetch-keys ROOM` command that waits for room keys from the user's other devices ([#11](https://github.com/netresearch/matrix-e2ee-cli/pull/11)).
- `verify --list`, and verification without a terminal: `verify --request` or `--listen` with `--hand-over` print the emojis as JSON and confirm only after `verify --confirm TOKEN` from a second process; `verify --cancel TOKEN` cancels ([#13](https://github.com/netresearch/matrix-e2ee-cli/pull/13)).
- `-q`/`--quiet` for `send`, `edit`, `react` and `redact` prints the event id only ([#10](https://github.com/netresearch/matrix-e2ee-cli/pull/10)).

### Changed

- **Breaking:** the default output of `send`, `edit`, `react` and `redact` is the text of the matrix-skill's scripts (`Event ID: $id` and similar) instead of the bare event id, and their `--json` output changed ([#9](https://github.com/netresearch/matrix-e2ee-cli/pull/9), [#10](https://github.com/netresearch/matrix-e2ee-cli/pull/10)).
- **Breaking:** `read --json` prints one JSON array in the format of `matrix-read-e2ee.py` instead of one object per line, newest event first ([#11](https://github.com/netresearch/matrix-e2ee-cli/pull/11)).

### Fixed

- `watch-daemon` writes the gap record of a failed append also when it restarts before the room's next record ([#8](https://github.com/netresearch/matrix-e2ee-cli/pull/8)).

## [0.2.0] - 2026-11-26

The commands the matrix-skill's E2EE scripts still needed, and a watch daemon that follows rooms in the background. None of the new commands has run against a homeserver yet.

### Added

- `edit`, `react` (add, `list`, `remove`, `replace`), `redact` and `download` (decrypts media; no decrypted copy stays in the store). `edit` shares room keys like `send`; matrix-sdk 0.20.0 sends reactions and redactions unencrypted ([#5](https://github.com/netresearch/matrix-e2ee-cli/pull/5)).
- `watch-daemon` (Linux and macOS): follows the rooms in `watch_rooms`, writes one JSONL log and one page per room, and back-fills limited sync timelines. While it runs, `send`, `edit`, `react` and `redact` go through its socket ([#6](https://github.com/netresearch/matrix-e2ee-cli/pull/6)).
- `watch ROOM`: reads one room's log from a named cursor, once or following ([#6](https://github.com/netresearch/matrix-e2ee-cli/pull/6)).

### Changed

- **Breaking for the matrix-skill's `roomlog.py` readers:** log, cursor and page files are named `<slug>-<12 hex of SHA-256 of the room id>`, logs hold `gap` records, aliases resolve through `rooms/index.json`, and page frontmatter strings are quoted. Logs and cursors written by `roomlog.py` are not read ([#6](https://github.com/netresearch/matrix-e2ee-cli/pull/6)).

## [0.1.0] - 2026-11-26

First release: an end-to-end encrypted Matrix command-line client on matrix-sdk 0.20.0, meant to replace the matrix-nio scripts of the matrix-skill.

### Added

- `login`, `status`, `logout` (with `--local-only` for a soft-logged-out device): a device of its own, "Matrix Skill E2EE (Rust)", with a passphrase-encrypted SQLite store; secrets come from the environment or a prompt, never from the command line ([#2](https://github.com/netresearch/matrix-e2ee-cli/pull/2)).
- `verify`: SAS emoji verification with one of the user's own devices, in either direction; the answer must come from a terminal ([#2](https://github.com/netresearch/matrix-e2ee-cli/pull/2)).
- `send` and `read`: room keys go to verified devices only unless `--trust-unverified-devices` is given; `read` marks unencrypted events and messages from unverified devices ([#2](https://github.com/netresearch/matrix-e2ee-cli/pull/2)).
- `backup-restore`: imports secrets and room keys from server-side key backup with a recovery key or passphrase ([#2](https://github.com/netresearch/matrix-e2ee-cli/pull/2)).
- `migrate-nio` (Linux and macOS): takes over the matrix-skill's matrix-nio 0.25.2 device with its keys, sessions and local trust ([#3](https://github.com/netresearch/matrix-e2ee-cli/pull/3)).
- Release binaries for x86_64 and aarch64 Linux (static musl), aarch64 and x86_64 macOS and x86_64 Windows, with `SHA256SUMS` and build provenance ([#1](https://github.com/netresearch/matrix-e2ee-cli/pull/1)).

[0.4.4]: https://github.com/lufox-digital/matrix-e2ee-cli/releases/tag/v0.4.4
[0.4.3]: https://github.com/lufox-digital/matrix-e2ee-cli/releases/tag/v0.4.3
[0.4.2]: https://github.com/lufox-digital/matrix-e2ee-cli/releases/tag/v0.4.2
[0.4.1]: https://github.com/lufox-digital/matrix-e2ee-cli/releases/tag/v0.4.1
[0.4.0]: https://github.com/lufox-digital/matrix-e2ee-cli/releases/tag/v0.4.0
[0.3.0]: https://github.com/netresearch/matrix-e2ee-cli/releases/tag/v0.3.0
[0.2.0]: https://github.com/netresearch/matrix-e2ee-cli/releases/tag/v0.2.0
[0.1.0]: https://github.com/netresearch/matrix-e2ee-cli/releases/tag/v0.1.0
