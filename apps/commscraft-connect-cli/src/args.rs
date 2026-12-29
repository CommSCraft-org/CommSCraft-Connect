//! Command-line arguments: the usage text and their parser.

use super::*;

pub(crate) const USAGE: &str =
    "usage: commscraft-connect-cli sign-in|presence|im|interactive --aor sip:USER@DOMAIN --user NTLM_USER --domain NTLM_DOMAIN \
[--server HOST[:PORT]] [--ca-file PEM] [--epid HEX] [--verbose] [--discover-only] [--trust-domain DOMAIN] [--kerberos] [--signed-in-user] [--tls-dsk] [--ntlm-legacy] [--compression] [--tcp-only] \
[--set-status online|busy|dnd|away] [--max-contacts N] [--to sip:URI --text TEXT [--wait S]] --authorized
       commscraft-connect-cli audio-check [--device ALSA_DEVICE] [--codec g722|pcma]   (local, no network)
       commscraft-connect-cli openh264 [status|install|remove]   (AppImage, Windows: Cisco's H.264 codec)
       commscraft-connect-cli video-check   (Windows: the confined video helper decodes a picture; local)

sign-in   signs in once, fetches provisioning, prints a summary and signs out.
presence  signs in, reads the contact list, queries the presence of up to N contacts (default 50)
          once, optionally sets the own state for the time of the session (--set-status), signs out.
models [list|install [NAME …]|remove NAME]  the local models (live captions …): downloaded
             from their official source at the revision this release names, every file checked
             (SHA-256), kept in ~/.local/share/CommSCraft-Connect/models/ – no sign-in needed.
interactive  signs in and stays signed in: contacts with live presence, own state, several
          conversations. Commands: /contacts  /status online|busy|dnd|away  /chat sip:URI
          /call sip:URI  /callback N  /transfer N sip:URI  /transfer N M (consult)
          /follow N | /decline N (a transfer to another domain)
          /videocall sip:URI (audio and video, camera COMMSCRAFT_CAMERA or /dev/video0)  /background off|blur|avatar [S,H,ST,SH,BG]|PICTURE (camera background, or an avatar without camera)  /improve framing|light|off (camera framing, light correction)  /translate off|en|de (captions translated)  /captions on|off [de|en|auto] (live captions, Whisper model in ~/.local/share/CommSCraft-Connect/models/whisper)  /answervideo [N]
          /seen sip:URI (you saw that this person added you)
          /privacy [sip:URI external|colleagues|workgroup|family|blocked|auto] (privacy relationships)
          /contact add sip:URI [NAME] | remove sip:URI | move sip:URI GROUP …   /contactgroup add NAME | rename ID NAME | remove ID
          /delegate add|remove sip:URI (delegates)  /callfor sip:BOSS sip:URI (call as delegate)
          /team sip:A [sip:B …] [SECONDS] | off   /delegates sip:A [SECONDS] [skip] | off (team and delegate ringing)
          /rate N 1-5 [text] (call rating)  /forward off|sip:TARGET|noanswer sip:TARGET [SECONDS]|workhours on|off  /simring sip:TARGET|off  /view [N] (view a shared screen)  /viewconf [N] (view the screen or window shared in a meeting)  /control N [off] (ask for control of a window shared over RDP)  /sharerdp sip:URI|N (share the screen over RDP 1:1 or in meeting N, viewers may get control)  /grant [no] (answer a request for control)  /givecontrol on|off (give or take back control of our share)  /rdpclick N X% Y%  /rdptype N TEXT (input once you have control)  /content [N|stop] (whiteboard, slides and polls of a meeting)  /vote CONTENT CHOICE (in a poll)  /draw CONTENT pen|line X,Y X,Y … | text X,Y TEXT | erase ID | clear (whiteboard)  /newboard [TITLE]  /newpoll QUESTION | CHOICE | … (new content)  /newnotes [TITLE]  /note NOTES LINE [TEXT] (shared notes in end-to-end meetings)  /present FILE.odp  /slide PRESENTATION N (presentations in end-to-end meetings)  /rooms [leave] (persistent chat rooms)  /room join N | history N | N TEXT  /sendfile sip:URI PATH  /acceptfile [N]  /declinefile [N] (send and receive files)  /answer [N]  /hangup [N]  /dtmf 123#  /mute  /unmute  /hold  /resume  /quality  /voice [echo on|off] [noise off|low|moderate|high] [gain on|off] (audio calls)
          /group sip:A sip:B … (group conversation)  /invite sip:URI (into the current group)
          /join N | sip:…focus… | https://meeting-link (join a meeting; lobby is shown)
          /schedule MINUTES [OPTIONS] SUBJECT  /schedule static  /meetings [static]  /meetingdefaults  /picture show|hide  /meeting ID  /cancelmeeting ID [static]
          /changemeeting ID MINUTES [OPTIONS] SUBJECT – OPTIONS: open|closed|anonymous, promote none|company|everyone,
            locked, presenter sip:URI, attendee sip:URI
          /confvideo [LANGUAGE] (the meeting's audio and video)  /confaudio [LANGUAGE] (join the meeting's audio; announcements in LANGUAGE, default from $LANG)  /e2eeaccept SIP (take a member's changed key in an end-to-end meeting)
          /announcements on|off  /confmute  /confunmute (mute in the meeting)  /volume sip:URI PERCENT (one participant, for yourself)
          presenters: /admit [sip:URI]  /deny sip:URI  /promote sip:URI  /demote sip:URI  /lock  /unlock
          /remove sip:URI  /muteuser sip:URI  /unmuteuser sip:URI  /muteall  /unmuteall
          /options [open|closed|anonymous] [promote none|company|everyone]
          /search TEXT (address book)  /addressbook (update the offline address book now)  /lookup TEXT (search it)  /expand LIST@DOMAIN (members of a distribution list)  /photo sip:USER (save a contact's photo)  /to N (switch conversation)  /end [N]  /quit  – any other line is sent as text.
im        signs in, opens a 1:1 conversation with --to, sends --text, shows answers and typing for
          --wait seconds (default 20), ends the conversation and signs out. Plain text only.

--authorized  confirms that you are allowed to test against this server (required).
--server      SIP server; without it the server is discovered: Lync Autodiscover over HTTPS
              (lyncdiscoverinternal, lyncdiscover), then DNS SRV (_sipinternaltls._tcp, _sip._tls),
              then sipinternal/sip/sipexternal.<domain>:443 (MS-OCDISCWS, MS-CONMGMT).
--discover-only  run only the discovery and print the result; no password, no sign-in.
--trust-domain   trust SIP servers in DOMAIN although it differs from your SIP domain (like
              TrustModelData of the Windows client); only for servers named by Autodiscover.
              A yes on the interactive question covers that one server and is remembered for
              this account only, in
              ~/.config/CommSCraft-Connect/trusted-domains.d/ACCOUNT.
--address-book-delay MINUTES  interactive: the offline address book is fetched after sign-in at a
              random time within MINUTES (default 60, 0 = at once; like GalDownloadInitialDelay of
              the Windows client), then once a day, unless the server's policy allows the web
              search only. It is kept in ~/.cache/CommSCraft-Connect/abs (mode 0600) and used at once on
              the next sign-in; later fetches load only the day's changes (delta file).
--no-address-book-cache  hold the offline address book in memory only.
--allow-unencrypted-media  take unencrypted RTP when the server provisions encryption as not
              supported (DoNotSupport). Without it calls stay encrypted (SRTP) and may fail.
--no-calendar  interactive: do not show your calendar state. Otherwise free/busy times, the
              meeting you are in and your automatic replies are read from Exchange every
              15 minutes and published (like the Windows client's calendar presence).
--no-history  interactive: do not save IM conversations in the Conversation History folder in
              Exchange (saved when a conversation ends, unless the server's policy decides).
--kerberos    sign in with Kerberos when the server offers it: the ticket of USER@REALM from the
              ticket cache (kinit), else the password; the realm is the SIP domain in capitals, the
              KDC comes from the system's Kerberos configuration (KRB5_CONFIG). Falls back to NTLM.
--signed-in-user  Kerberos with the ticket you already have, no password asked: on Windows
              the signed-in Windows user's (single sign-on), on Linux the ticket cache (kinit).
              Implies --kerberos-only, as NTLM needs the password; --user and --domain are
              not needed then. Not on macOS.
--kerberos-only  Kerberos and nothing else, for the registration and the web services: when
              Kerberos cannot complete the sign-in fails instead of falling back to NTLM (implies
              --kerberos). It narrows the administrator's policy in
              /etc/xdg/CommSCraft-Connect/auth-policy.conf (or /etc/xdg/CommSCraft/ of earlier versions), never widens it.
--tls-dsk     sign in with TLS-DSK when the server offers it: a user certificate from the server's
              certificate provisioning service (asked for once with NTLM, kept in
              ~/.local/share/CommSCraft-Connect/tlsdsk/ACCOUNT, key 0600), then a TLS handshake inside the
              SIP sign-in. Falls back to Kerberos (with --kerberos) or NTLM.
--ntlm-legacy    diagnostic: NTLMv2 without the optional MIC/channel-binding additions, with LMv2.
--tcp-only    calls over TCP only (MS-ICE2 TCP-only mode: TCP host and relay candidates, no UDP),
              for networks that block UDP.
--websocket PATH  SIP over secure WebSocket (RFC 7118) with this handshake path, e.g. /sip
              (CommSCraft Core; with --server HOST:PORT).
              A CommSCraft Core that names an identity provider (OpenID Connect) is signed in
              to with the device grant: open the address shown, enter the code, sign in there.
              No password, --user and --domain are not needed then; the tokens stay in memory.
--browser-sign-in  sign in at that identity provider in a browser instead: the address to open
              is printed, the answer comes back to 127.0.0.1 on this computer (RFC 8252).
--compression ask the server for SIP compression (MS-SIPCOMP) right after the TLS handshake; the
              connection stays uncompressed when the server declines. /sipcomp shows the counts.
--verbose     also prints the non-secret NTLM facts (offered/chosen flags, domain names).
The password is read from the terminal without echo, or as the first line of standard input.";

pub(crate) struct Args {
    pub(crate) aor: String,
    pub(crate) user: String,
    pub(crate) domain: String,
    pub(crate) server: Option<(String, u16)>,
    pub(crate) ca_file: Option<PathBuf>,
    pub(crate) epid: Option<String>,
    pub(crate) verbose: bool,
    pub(crate) authorized: bool,
    pub(crate) address_book: AddressBookOptions,
    pub(crate) discover_only: bool,
    pub(crate) trust_domains: Vec<String>,
    pub(crate) ntlm_legacy: bool,
    /// Function 3: negotiate SIP compression after connecting.
    pub(crate) compression: bool,
    pub(crate) browser_sign_in: bool,
    /// SIP over secure WebSocket (RFC 7118) to the CommSCraft Core: the handshake path.
    pub(crate) websocket: Option<String>,
    /// Function 5: sign in with Kerberos when the server offers it (else NTLM).
    pub(crate) kerberos: bool,
    /// SR-90: Kerberos only (narrows the administrator's policy).
    pub(crate) kerberos_only: bool,
    /// Function 5: Kerberos with the ticket at hand (Windows: the signed-in user; Linux: the
    /// ticket cache), no password asked; implies Kerberos only.
    pub(crate) signed_in_user: bool,
    /// Function 6: sign in with TLS-DSK and a user certificate when the server offers it.
    pub(crate) tls_dsk: bool,
    /// Function 16: publish calendar and out-of-office state from Exchange (interactive).
    pub(crate) calendar: bool,
    /// Function 49: save IM conversations in Exchange (interactive; the user's choice unless the
    /// server's EnableIMAutoArchiving decides).
    pub(crate) history: bool,
    pub(crate) command: Command,
    pub(crate) set_status: Option<commscraft_presence::UserStatus>,
    pub(crate) max_contacts: usize,
    pub(crate) to: Option<String>,
    pub(crate) text: Option<String>,
    pub(crate) wait: u64,
}

/// How the offline address book is kept up to date (function 13), as the Windows client does:
/// kept on disk, fetched after sign-in at a random time within the initial delay
/// (`GalDownloadInitialDelay`, default 60 minutes, Microsoft Learn "Configure client
/// bootstrapping policies") and then daily ([MS-ABS] 20250520 §1.3, p. 10).
#[derive(Debug, Clone, Copy)]
pub(crate) struct AddressBookOptions {
    pub(crate) cache: bool,
    pub(crate) delay_minutes: u64,
}

impl Default for AddressBookOptions {
    fn default() -> Self {
        AddressBookOptions {
            cache: true,
            delay_minutes: 60,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    SignIn,
    Presence,
    Im,
    Interactive,
}

pub(crate) fn parse_args() -> Result<Args, String> {
    parse_from(std::env::args().skip(1))
}

impl Args {
    /// Whether the NTLM account (`--user`, `--domain`) is missing although the sign-in needs
    /// it: a ticket at hand (`--signed-in-user`, Kerberos only) names the account itself.
    pub(crate) fn lacks_account(&self) -> bool {
        !self.signed_in_user && (self.user.is_empty() || self.domain.is_empty())
    }
}

/// The arguments after the program name.
fn parse_from(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut it = args.into_iter();
    let command = match it.next().as_deref() {
        Some("sign-in") => Command::SignIn,
        Some("presence") => Command::Presence,
        Some("im") => Command::Im,
        Some("interactive") => Command::Interactive,
        _ => return Err(USAGE.into()),
    };
    let mut a = Args {
        aor: String::new(),
        user: String::new(),
        domain: String::new(),
        server: None,
        ca_file: None,
        epid: None,
        verbose: false,
        discover_only: false,
        trust_domains: Vec::new(),
        ntlm_legacy: false,
        compression: false,
        browser_sign_in: false,
        websocket: None,
        kerberos: false,
        kerberos_only: false,
        signed_in_user: false,
        tls_dsk: false,
        calendar: true,
        history: true,
        command,
        set_status: None,
        max_contacts: 50,
        to: None,
        text: None,
        wait: 20,
        authorized: false,
        address_book: AddressBookOptions::default(),
    };
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--aor" => a.aor = value()?,
            "--user" => a.user = value()?,
            "--domain" => a.domain = value()?,
            "--server" => {
                let v = value()?;
                let (h, p) = match v.rsplit_once(':') {
                    Some((h, p)) => (
                        h.to_string(),
                        p.parse().map_err(|_| "bad port".to_string())?,
                    ),
                    None => (v, 5061),
                };
                a.server = Some((h, p));
            }
            "--ca-file" => a.ca_file = Some(PathBuf::from(value()?)),
            "--epid" => a.epid = Some(value()?),
            "--verbose" => a.verbose = true,
            "--discover-only" => a.discover_only = true,
            "--ntlm-legacy" => a.ntlm_legacy = true,
            "--compression" => a.compression = true,
            "--browser-sign-in" => a.browser_sign_in = true,
            "--websocket" => a.websocket = Some(value()?),
            "--tcp-only" => calls::TCP_ONLY.store(true, std::sync::atomic::Ordering::Relaxed),
            "--kerberos" => a.kerberos = true,
            "--kerberos-only" => {
                a.kerberos = true;
                a.kerberos_only = true;
            }
            "--signed-in-user" => {
                a.kerberos = true;
                a.kerberos_only = true;
                a.signed_in_user = true;
            }
            "--tls-dsk" => a.tls_dsk = true,
            "--set-status" => {
                let v = value()?;
                a.set_status = Some(
                    commscraft_presence::UserStatus::parse(&v)
                        .ok_or("--set-status: online, busy, dnd or away")?,
                );
            }
            "--to" => a.to = Some(value()?),
            "--text" => a.text = Some(value()?),
            "--wait" => a.wait = value()?.parse().map_err(|_| "--wait needs seconds")?,
            "--max-contacts" => {
                a.max_contacts = value()?
                    .parse()
                    .map_err(|_| "--max-contacts needs a number")?
            }
            "--trust-domain" => a.trust_domains.push(value()?),
            "--authorized" => a.authorized = true,
            "--no-address-book-cache" => a.address_book.cache = false,
            "--allow-unencrypted-media" => calls::allow_unencrypted_media(true),
            "--no-calendar" => a.calendar = false,
            "--no-history" => a.history = false,
            "--address-book-delay" => {
                a.address_book.delay_minutes = value()?
                    .parse()
                    .ok()
                    .filter(|m| *m <= 24 * 60)
                    .ok_or("--address-book-delay needs minutes (0 to 1440)")?
            }
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    if a.aor.is_empty() {
        return Err(USAGE.into());
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn parse(line: &str) -> Args {
        parse_from(line.split_whitespace().map(String::from)).unwrap()
    }

    /// Single sign-on names the account itself; NTLM still needs it.
    #[test]
    fn the_signed_in_user_needs_no_account() {
        let sso = parse("sign-in --aor sip:a@example.test --signed-in-user");
        assert!(sso.signed_in_user && sso.kerberos_only && !sso.lacks_account());
        assert!(parse("sign-in --aor sip:a@example.test").lacks_account());
        assert!(parse("sign-in --aor sip:a@example.test --user a").lacks_account());
        assert!(
            !parse("sign-in --aor sip:a@example.test --user a --domain EXAMPLE").lacks_account()
        );
    }
}
