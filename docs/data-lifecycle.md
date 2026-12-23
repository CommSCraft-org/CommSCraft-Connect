# Data kept by CommSCraft: where, how long, and how it goes away

> **Last reviewed:** 2026-12-13 · **Last updated:** 2026-12-22 · **Change:** minor (the identity provider sign-in in the keyring)

CommSCraft Connect keeps its files in the XDG base directories, each time in a folder `CommSCraft-Connect`
(earlier versions used `CommSCraft`, before that `commscraft`; such a folder is renamed once, as are the
subfolders in the download, videos and documents folders)
(`$XDG_CONFIG_HOME` = `~/.config`, `$XDG_CACHE_HOME` = `~/.cache`, `$XDG_DATA_HOME` =
`~/.local/share`; in the Flatpak these lie below `~/.var/app/io.github.CommSCraft_org.Connect/`).
Private folders are created with mode 0700 and private files with 0600, never through a
symbolic link. `ACCOUNT` is the sign-in address, encoded one-to-one (letters, digits, `@` and
`-` stay, every other octet becomes `%XX`), so two accounts of the same Unix user never share a
file. Security rules per item: [`security.md`](security.md).

There is no account list to remove an account from: an account's local data are the
per-account entries below and its keyring item. Signing out deletes nothing on disk (the next
sign-in uses the caches); everything held in memory for the session – the password, keys,
conversations not yet saved – is wiped or dropped when the session ends.

## On this computer

| Data | Where | Kept until | Removed by the user |
|---|---|---|---|
| Password (only on request) | System keyring (Secret Service or the keyring portal), one item per account (`application=commscraft`, `account=ACCOUNT`) | Removed in the options | *Options › Personal › Remove the stored sign-in data*, or the keyring's own tool |
| Identity provider sign-in (only on request, SR-84) | System keyring, one item per account (`application=commscraft`, `oidc=ACCOUNT`): refresh token and device key as one secret | Replaced by each refresh while "remember" holds; removed in the options, and from then on no refresh or reconnection of the running session stores it again | *Options › Personal › Remove the stored sign-in data*, or the keyring's own tool; at the provider the sign-in ends at sign-out or expiry (no revocation yet) |
| Password, session keys, NTLM/Kerberos material | Memory only, wiped when dropped | End of the session | – |
| User certificate for TLS-DSK (private key and certificate) | `$XDG_DATA_HOME/CommSCraft-Connect/tlsdsk/ACCOUNT/` (0700/0600) | Replaced by a new certificate | Delete the folder |
| Preferences: favourites, options, last sign-in address, conversations to reopen | `$XDG_CONFIG_HOME/CommSCraft-Connect/desktop.conf` (0600) – no chat content, presence or password | Changed in the options | Delete the file |
| Endpoint ID (random, identifies this installation to the server) | `$XDG_CONFIG_HOME/CommSCraft-Connect/epid` (0600) | Permanent | Delete the file (a new one is made) |
| Trusted domains per account (explicit yes in a dialog) | `$XDG_CONFIG_HOME/CommSCraft-Connect/trusted-domains.d/ACCOUNT` (0600) | Permanent | Delete the file |
| Autostart entry (only when turned on) | `$XDG_CONFIG_HOME/autostart/` | Turned off in the options | *Options › General* |
| Offline address book (company directory) | `$XDG_CACHE_HOME/CommSCraft-Connect/abs/ACCOUNT/` (0700/0600); not written with `--no-address-book-cache` | Replaced by the next full file or delta | Delete the folder |
| Contact photos | `$XDG_CACHE_HOME/CommSCraft-Connect/photos/ACCOUNT/` (0700/0600) | Replaced when the photo changes | Delete the folder |
| Distribution group members (last expansion, at most 200 groups) | `$XDG_CACHE_HOME/CommSCraft-Connect/distribution-lists/ACCOUNT/` (0700/0600) | Replaced at the next expansion | Delete the folder |
| Conversations (IM) | Memory only; never written to a local file | Saved to Exchange when the conversation ends (if enabled), then dropped; *Delete conversation* removes it from the list | – |
| Messages waiting for a missed-conversation mail (offline IM) | Memory only, bounded | Sent, or shown as not delivered when the session ends without a new connection | – |
| Meeting recordings (only on request) | `$XDG_VIDEOS_DIR/CommSCraft-Connect/` (new file 0600) | Permanent | Delete the file |
| Caption transcripts (only with everyone's consent) | `$XDG_DOCUMENTS_DIR/CommSCraft-Connect/` (new file 0600, folder 0700) | Permanent; "stop" from any participant discards it | Delete the file |
| Received files | Download folder (`.part` until complete, then the plain name) | Permanent | Delete the file |
| Local models (only after confirming the setup) | `$XDG_DATA_HOME/CommSCraft-Connect/models/` (public files, checked by SHA-256) | Updated with a new release's manifest | Remove in the options, or delete the folder |
| Spell checking dictionaries | The system's Hunspell folders and `$XDG_DATA_HOME` (read only) | – | – |
| Tray icon | `$XDG_DATA_HOME/CommSCraft-Connect/tray/` (public) | Rewritten at start | Delete the folder |
| Logs and diagnostics | No log file: messages go to standard error; `COMMSCRAFT_VERBOSE` traces only method or status and CSeq, never credentials or content | End of the process | – |
| Video helper's channels | Sealed memory files and sockets of the session, in memory | End of the call | – |

## On the servers (the organisation's, under its policies)

| Data | Where | Controlled by |
|---|---|---|
| Contact list, privacy relationships, presence | Skype for Business Server (or Exchange, unified contact store) | The organisation; editing in the client |
| Conversation history | The user's Exchange mailbox, folder *Conversation History* (when saving is on or the server's archiving policy asks for it) | The user in Exchange; the organisation's retention |
| Missed-conversation mails (offline IM) | Sent from the user's mailbox without a copy; kept in the recipient's mailbox | The recipient; the organisation's retention |
| Server-side archiving of IM, call detail and quality records | Skype for Business Server archiving and monitoring (if configured) | The organisation |
| Meetings created by the user | Skype for Business Server | Cancelled in the client |

## Uninstalling

A native package (deb, rpm, Arch) removes the program but, like every package, not the files
in the home directory: delete `~/.config/CommSCraft-Connect`, `~/.cache/CommSCraft-Connect` and
`~/.local/share/CommSCraft-Connect`, and remove the keyring item. The Flatpak keeps its data below
`~/.var/app/io.github.CommSCraft_org.Connect/` until `flatpak uninstall --delete-data
io.github.CommSCraft_org.Connect`; its keyring item (through the portal) is removed separately.
Recordings, transcripts and received files stay where the user's folders are.
