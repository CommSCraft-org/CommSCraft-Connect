//! Messages to a signed-out contact ("offline IM"): the messages go as one missed-conversation
//! mail through Exchange.
//!
//! Documented (Microsoft Learn, "Enable or Disable Offline Instant Messaging (IM) in Skype for
//! Business Server", official, secondary): a client feature that uses EWS to send the messages to
//! the recipient's mailbox; a two-minute timer from the first message to the mail; only when the
//! client policy does not turn automatic archiving off (`EnableIMAutoArchiving`); person to
//! person only (support article "Use offline messaging in Skype for Business").
//!
//! Observed (interop, the Windows client in the owner's lab): the mail is sent from the sender's
//! own mailbox (CreateItem with `MessageDisposition="SendOnly"`, no copy kept) with the item
//! class `IPM.Note.Microsoft.Missed` and the named properties of the public strings property set
//! that mark it as a missed conversation (`IsOfflineIm`, `RemoteParty`, `Direction`,
//! `ConversationXml`, …). The texts and the HTML body are this client's own.
//!
//! The operations: ResolveNames ([MS-OXWSRSLNM] 20250520 §3.1.4.1, p. 13; example §4, pp. 20–21)
//! finds the recipient's mailbox; CreateItem ([MS-OXWSCORE] 20250819 §3.1.4.2, p. 57) with the
//! item class (`ItemClass`, p. 27), the disposition ([MS-OXWSMSG] 20250520 §2.2.5.1, p. 17) and
//! extended properties named in `PublicStrings` ([MS-OXWSXPROP] 20250520 §2.1.6, pp. 10–11;
//! [MS-OXWSCDATA] 20250520 §2.2.5.11, pp. 79–80) sends the mail.
//!
//! Security by design: the recipient's address is never guessed from the SIP address – only a
//! single directory entry of the type `Mailbox` ([MS-OXWSCDATA] §2.2.5.18, p. 85) with an SMTP
//! address is taken; every text is stripped of control characters, bounded and XML-escaped; at
//! most [`MAX_MESSAGES`] messages of at most [`MAX_TEXT`] characters go into one mail.

use super::{mailbox, printable, Error, NS_SOAP};
use commscraft_xml::{escape, xs_datetime};

const NS_TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
const NS_MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
/// `soapAction` of ResolveNames.
pub const RESOLVE_NAMES_ACTION: &str =
    "\"http://schemas.microsoft.com/exchange/services/2006/messages/ResolveNames\"";
/// `soapAction` of CreateItem.
pub const CREATE_ITEM_ACTION: &str = super::history::CREATE_ITEM_ACTION;
/// The item class of the mail (observed).
pub const ITEM_CLASS: &str = "IPM.Note.Microsoft.Missed";
/// Limits (design).
pub const MAX_MESSAGES: usize = 50;
/// See [`MAX_MESSAGES`].
pub const MAX_TEXT: usize = 4096;
const MAX_NAME: usize = 256;
const MAX_URI: usize = 256;
const MAX_PREVIEW: usize = 255;
/// The time from the first message to the mail (documented: two minutes).
pub const DELAY_SECS: u64 = 120;

/// One message for the signed-out contact: Unix time and text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Unix time.
    pub time: u64,
    /// The text.
    pub text: String,
}

/// The mail to send: who writes, to whom (the mailbox found by [`parse_resolve`]) and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missed {
    /// The sender's SIP URI.
    pub from_uri: String,
    /// The sender's display name.
    pub from_name: String,
    /// The recipient's SIP URI.
    pub to_uri: String,
    /// The recipient's display name.
    pub to_name: String,
    /// The recipient's mail address.
    pub to_address: String,
    /// The messages.
    pub messages: Vec<Message>,
}

/// Control characters and the invisible formatting characters that turn text around or hide it
/// (bidi embeddings, overrides and isolates, zero-width characters).
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| if hidden(c) { ' ' } else { c })
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// A SIP URI as this module takes it: `sip:` and a plain address (the checks of a mailbox).
pub fn sip_uri(uri: &str) -> Result<String, Error> {
    let uri = uri.trim();
    let rest = uri
        .get(..4)
        .filter(|p| p.eq_ignore_ascii_case("sip:"))
        .and_then(|_| uri.get(4..))
        .ok_or(Error::BadMailbox)?;
    if uri.len() > MAX_URI {
        return Err(Error::BadMailbox);
    }
    Ok(format!("sip:{}", mailbox(rest)?))
}

fn envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"{NS_SOAP}\" xmlns:t=\"{NS_TYPES}\" xmlns:m=\"{NS_MESSAGES}\">\
<soap:Header><t:RequestServerVersion Version=\"Exchange2013\"/></soap:Header><soap:Body>{body}</soap:Body></soap:Envelope>"
    )
}

/// The ResolveNames request for a SIP address, in the directory only (`ActiveDirectory`, p. 19),
/// without the contact data.
pub fn resolve_request(uri: &str) -> Result<String, Error> {
    let uri = sip_uri(uri)?;
    Ok(envelope(&format!(
        "<m:ResolveNames ReturnFullContactData=\"false\" SearchScope=\"ActiveDirectory\"><m:UnresolvedEntry>{}</m:UnresolvedEntry></m:ResolveNames>",
        escape(&uri)
    )))
}

/// Reads the ResolveNames answer: the name and SMTP address of the one mailbox found. More than
/// one candidate, a contact, a one-off address, a distribution list or another routing type is
/// refused (the mail must reach exactly the person, inside the directory).
pub fn parse_resolve(xml: &str) -> Result<(String, String), Error> {
    let root = commscraft_xml::parse(
        xml,
        &commscraft_xml::Limits {
            max_input: 256 * 1024,
            ..commscraft_xml::Limits::default()
        },
    )
    .map_err(Error::Xml)?;
    if root.name != "Envelope" || root.namespace.as_deref() != Some(NS_SOAP) {
        return Err(Error::WrongDocument("soap:Envelope"));
    }
    let body = root
        .child("Body")
        .ok_or(Error::WrongDocument("soap:Body"))?;
    if let Some(f) = body.child("Fault") {
        let text = f.child("faultstring").map(|s| s.text()).unwrap_or_default();
        return Err(Error::Fault(printable(&text)));
    }
    let m = body
        .child("ResolveNamesResponse")
        .filter(|r| r.namespace.as_deref() == Some(NS_MESSAGES))
        .and_then(|r| r.child("ResponseMessages"))
        .and_then(|r| r.child("ResolveNamesResponseMessage"))
        .ok_or(Error::WrongDocument("ResolveNamesResponseMessage"))?;
    let code = m
        .child("ResponseCode")
        .map(|c| printable(&c.text()))
        .unwrap_or_default();
    if m.attr("ResponseClass") != Some("Success") || (code != "NoError" && !code.is_empty()) {
        return Err(Error::Server(if code.is_empty() {
            "Error".into()
        } else {
            code
        }));
    }
    let set = m
        .child("ResolutionSet")
        .ok_or(Error::WrongDocument("ResolutionSet"))?;
    let mut found = set.children_named("Resolution");
    let (Some(one), None) = (found.next(), found.next()) else {
        return Err(Error::Server("not exactly one mailbox".into()));
    };
    let mb = one
        .child("Mailbox")
        .ok_or(Error::WrongDocument("Mailbox"))?;
    let text = |n: &str| mb.child(n).map(|e| e.text()).unwrap_or_default();
    if text("MailboxType").trim() != "Mailbox"
        || !text("RoutingType").trim().eq_ignore_ascii_case("SMTP")
    {
        return Err(Error::Server("not a mailbox".into()));
    }
    let address = mailbox(&text("EmailAddress"))?.to_string();
    Ok((clean(&text("Name"), MAX_NAME), address))
}

/// The subject as the Windows client words it (observed): who wrote while the recipient was
/// signed out.
pub fn subject(from_name: &str) -> String {
    format!(
        "{} sent you a message in Skype for Business while you were offline",
        clean(from_name, MAX_NAME)
    )
}

/// Rich text for one message (the convItems entries carry `text/rtf`, observed): the RTF
/// specials escaped, every character beyond ASCII as `\uN?` (RTF 1.9.1, `\uN`), lines as `\par`.
pub fn rtf(text: &str) -> String {
    let mut out = String::from("{\\rtf1\\ansi\\uc1 ");
    for c in clean_lines(text).chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '\n' => out.push_str("\\par "),
            c if c.is_ascii() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{}?", *u as i16));
                }
            }
        }
    }
    out.push('}');
    out
}

/// A message's text with its line breaks kept and every other control character dropped.
fn clean_lines(s: &str) -> String {
    s.chars()
        .filter(|c| *c == '\n' || !hidden(*c))
        .take(MAX_TEXT)
        .collect::<String>()
        .trim()
        .to_string()
}

/// A GUID-shaped message ID from the message's own content (an identifier, not a secret).
fn message_id(from: &str, time: u64, n: usize, text: &str) -> String {
    let (mut even, mut odd) = (0xcbf2_9ce4_8422_2325_u64, 0x8422_2325_cbf2_9ce4_u64);
    for (i, b) in from
        .bytes()
        .chain(time.to_le_bytes())
        .chain((n as u64).to_le_bytes())
        .chain(text.bytes())
        .enumerate()
    {
        let h = if i % 2 == 0 { &mut even } else { &mut odd };
        *h = (*h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    let x = (u128::from(even) << 64) | u128::from(odd);
    let s = format!("{x:032X}");
    let part = |a: usize, b: usize| s.get(a..b).unwrap_or_default();
    format!(
        "{{{}-{}-{}-{}-{}}}",
        part(0, 8),
        part(8, 12),
        part(12, 16),
        part(16, 20),
        part(20, 32)
    )
}

/// The conversation as the history entries carry it (`ConversationXml`, observed): one
/// `imReceived` per message.
pub fn conversation_xml(m: &Missed) -> String {
    let mut items = String::new();
    for (n, msg) in m.messages.iter().take(MAX_MESSAGES).enumerate() {
        let ts = xs_datetime(msg.time).unwrap_or_default();
        items.push_str(&format!(
            "<imReceived xmlns=\"http://schemas.microsoft.com/2008/10/sip/convItems\" ts=\"{}\" from=\"{}\" displayName=\"{}\"{} type=\"text/rtf\"><messageInfo type=\"text/rtf\" msgid=\"{}\" sequenceid=\"{n}\">{}</messageInfo></imReceived>",
            escape(&ts),
            escape(&m.from_uri),
            escape(&clean(&m.from_name, MAX_NAME)),
            if n == 0 { " firstMessage=\"true\"" } else { "" },
            message_id(&m.from_uri, msg.time, n, &msg.text),
            escape(&rtf(&msg.text)),
        ));
    }
    format!(
        "<conversations xmlns=\"http://schemas.microsoft.com/2008/10/sip/convItems\" minSupportedClientVersion=\"3.0.0.0\"><conversationXml>{items}</conversationXml></conversations>"
    )
}

/// The HTML body (this client's own): who wrote, then each message with its time (UTC).
pub fn body_html(m: &Missed) -> String {
    let mut out = format!(
        "<html><body><p>{} sent you these messages in Skype for Business while you were offline:</p>",
        escape(&clean(&m.from_name, MAX_NAME))
    );
    for msg in m.messages.iter().take(MAX_MESSAGES) {
        let time = xs_datetime(msg.time)
            .map(|t| format!("{} UTC", t.get(11..16).unwrap_or_default()))
            .unwrap_or_default();
        let text = escape(&clean_lines(&msg.text)).replace('\n', "<br>");
        out.push_str(&format!("<p><b>{time}</b><br>{text}</p>"));
    }
    out.push_str("</body></html>");
    out
}

fn named(name: &str, kind: &str, value: &str) -> String {
    format!(
        "<t:ExtendedProperty><t:ExtendedFieldURI DistinguishedPropertySetId=\"PublicStrings\" PropertyName=\"{name}\" PropertyType=\"{kind}\"/><t:Value>{}</t:Value></t:ExtendedProperty>",
        escape(value)
    )
}

/// The CreateItem request that sends the mail (not kept in the sender's mailbox).
pub fn send_request(m: &Missed) -> Result<String, Error> {
    if m.messages.is_empty() {
        return Err(Error::WrongDocument("no message"));
    }
    let from = sip_uri(&m.from_uri)?;
    let to = sip_uri(&m.to_uri)?;
    let address = mailbox(&m.to_address)?;
    let count = m.messages.len().min(MAX_MESSAGES);
    let preview = m
        .messages
        .first()
        .map(|x| clean(&x.text, MAX_PREVIEW))
        .unwrap_or_default();
    let props = [
        named(
            "IsCustomSubject.{703DC3CB-8F24-4e3f-932F-206233656759}",
            "Integer",
            "0",
        ),
        named(
            "Modalities.{0885EA21-B7A5-4050-BFDB-AD46DE1D6A87}",
            "Integer",
            "1",
        ),
        named(
            "DisplayDirection.{4255C773-497E-4b5e-9205-F360CAF3316A}",
            "String",
            "Outgoing",
        ),
        named(
            "Direction.{2DA4DF04-920D-4b0b-A1D7-5FC9D21857FE}",
            "Integer",
            "2",
        ),
        named(
            "RemoteParty.{664AD731-19D0-4344-93FD-682FE0440D95}",
            "String",
            &to,
        ),
        named(
            "ConversationXml.{CA2F170A-A22B-4f0a-B899-93439DEC3FBC}",
            "String",
            &conversation_xml(m),
        ),
        named(
            "HistoryInfo.{553F3F08-FC28-41db-859E-63457407F806}",
            "String",
            &from,
        ),
        named(
            "PreviewMessage.{55324EE5-74F0-4727-876D-20ED1469CA65}",
            "String",
            &preview,
        ),
        named(
            "ImCount.{34081874-6021-4A91-AE84-7CD74D4B681B}",
            "Integer",
            &count.to_string(),
        ),
        named(
            "IsOfflineIm.{035D50E3-E0C8-4302-BC64-11B4917118C8}",
            "Boolean",
            "true",
        ),
    ]
    .concat();
    Ok(envelope(&format!(
        "<m:CreateItem MessageDisposition=\"SendOnly\"><m:Items><t:Message><t:ItemClass>{ITEM_CLASS}</t:ItemClass>\
<t:Subject>{}</t:Subject><t:Body BodyType=\"HTML\">{}</t:Body>{props}\
<t:ToRecipients><t:Mailbox><t:Name>{}</t:Name><t:EmailAddress>{}</t:EmailAddress></t:Mailbox></t:ToRecipients>\
</t:Message></m:Items></m:CreateItem>",
        escape(&subject(&m.from_name)),
        escape(&body_html(m)),
        escape(&clean(&m.to_name, MAX_NAME)),
        escape(address),
    )))
}

/// Reads the CreateItem answer (the same answer as saving a history entry).
pub fn parse_send_answer(xml: &str) -> Result<(), Error> {
    super::history::parse_save_answer(xml)
}
