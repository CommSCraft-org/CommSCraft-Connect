//! Contact photos over UCWA (function 15, second path; evidence UW-01 … UW-12): the Skype for
//! Business server fetches the photo from Exchange itself and hands it out, so the client needs no
//! access of its own to the mailbox. Used when the directory and Exchange paths give nothing.
//!
//! Flow: Autodiscover's `OAuth` link → its `MsRtcOAuth` challenge → an OAuth token with the
//! Windows grant (the token request authenticated with NTLM over HTTP), or – where that does not
//! get through, as behind a reverse proxy outside the company network – with the password grant
//! as the mobile clients sign in (UW-12) → the User resource's UCWA link → an application → `contactPhoto` links from the contact list,
//! from an expanded distribution group or from a search → the photo.
//!
//! Security by design: Autodiscover, token service and UCWA host must be in the user's SIP
//! domain or a domain the user trusts (they see credentials or the token); every link from a
//! UCWA answer must stay on the UCWA host (`commscraft_ucwa::resolve`); the token is never
//! logged; answers and photos are bounded; only JPEG and PNG are taken. The password grant is
//! used only when the token service offers it, only over the checked TLS connection to that
//! allowed host, built by the caller in a wiped buffer (the password stays with the sign-in) and
//! never logged; the caller asks the user before the password goes to a token service for the
//! first time (issue #350: never a silent fallback from the Windows grant).

use crate::directory::HttpNtlm;
use crate::setup::Trust;
use commscraft_net::TlsClient;
use commscraft_ucwa as u;
use commscraft_url::HttpsUrl;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long one request may take to start answering.
const TIMEOUT: Duration = Duration::from_secs(45);
/// The photo size asked for (UW-07; the interface shows 96-pixel thumbnails).
pub const PHOTO_SIDE: u32 = 96;
/// The documented default size of a UCWA photo (UW-07: `HR48X48`), asked for after an HTTP 500.
pub const DEFAULT_PHOTO_SIDE: u32 = 48;
/// Most photo links remembered (design).
const MAX_LINKS: usize = 20_000;

/// Builds the body of a password grant for the token service on the given host
/// (`commscraft_ucwa::password_token_request` with the sign-in's credentials) once the user
/// agreed to send the password there; an error without a password (a Kerberos sign-in) or
/// without the user's consent.
pub type PasswordGrant<'a> = dyn FnMut(&str) -> Result<zeroize::Zeroizing<String>, String> + 'a;

/// The body of a password grant from the sign-in's credentials (UW-12); see
/// [`commscraft_ucwa::password_token_request`].
pub fn password_grant_body(user: &str, password: &str) -> Option<zeroize::Zeroizing<String>> {
    u::password_token_request(user, password)
}

/// A UCWA application of the signed-in user.
pub struct Session {
    service: HttpsUrl,
    token: u::Token,
    renew_at: Instant,
    me_photo: Option<String>,
    my_contacts: Option<String>,
    search: Option<String>,
    contacts_loaded: bool,
    /// Lower-case SIP URI → photo link.
    photos: HashMap<String, String>,
    aor: String,
    /// The server refused the token (401): the session is opened again with a new one.
    refused: bool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UCWA session at {}", self.service.host)
    }
}

fn allowed(host: &str, user_domain: &str, trust: &Trust) -> bool {
    commscraft_url::in_domain(host, user_domain) || trust.trusts(host)
}

/// The UCWA services the token may be shown to (issue #351): the host whose User resource
/// issued it first, then other hosts of the user's own SIP domain; a server outside the domain
/// that the user trusted gets the token only when it is that issuing host.
fn token_services(services: Vec<HttpsUrl>, issuer: &str, user_domain: &str) -> Vec<HttpsUrl> {
    let same = |h: &str| h.eq_ignore_ascii_case(issuer);
    let (mut first, rest): (Vec<_>, Vec<_>) = services.into_iter().partition(|s| same(&s.host));
    first.extend(
        rest.into_iter()
            .filter(|s| commscraft_url::in_domain(&s.host, user_domain)),
    );
    first
}

fn text(e: u::Error) -> String {
    format!("{e:?}")
}

/// Most redirects to another pool followed (design; [MS-OCDISCWS] allows a chain).
const MAX_REDIRECTS: usize = 3;

impl Session {
    /// UW-01, UW-02, UW-04: the token from the token service the OAuth resource names (the
    /// request authenticated with NTLM), and the User resource read with it.
    #[allow(clippy::too_many_arguments)]
    fn user_resource(
        tls: &TlsClient,
        trust: &Trust,
        oauth: &HttpsUrl,
        user_domain: &str,
        user_agent: &str,
        ntlm: &mut HttpNtlm<'_>,
        grant: &mut PasswordGrant<'_>,
        log: &mut dyn FnMut(&str),
    ) -> Result<(u::Token, Vec<u8>), String> {
        // UW-01: without a token the OAuth resource answers 401 with the token service.
        log(&format!("  UCWA: GET {}{}", oauth.host, oauth.path));
        let first = commscraft_net::http::get(tls, oauth, u::AUTODISCOVER_XML, user_agent, TIMEOUT)
            .map_err(|e| e.to_string())?;
        if first.status != 401 {
            return Err(format!(
                "OAuth resource: HTTP {} instead of a challenge",
                first.status
            ));
        }
        let challenge = u::oauth_challenge(
            first
                .headers
                .iter()
                .filter(|(n, _)| n == "www-authenticate")
                .map(|(_, v)| v.as_str()),
        )
        .ok_or("no MsRtcOAuth challenge")?;
        if !challenge.offers_windows() && !challenge.offers_password() {
            return Err("the token service offers neither Windows nor password sign-in".into());
        }
        if !allowed(&challenge.token_url.host, user_domain, trust) {
            return Err(format!(
                "{} is outside your SIP domain and not trusted",
                challenge.token_url.host
            ));
        }
        const FORM: &str = "application/x-www-form-urlencoded;charset=UTF-8";
        let url = &challenge.token_url;
        // UW-02: the token, the request authenticated with NTLM.
        // Diagnosis: `COMMSCRAFT_UCWA_GRANT=password` skips the Windows grant.
        let skip_windows = std::env::var("COMMSCRAFT_UCWA_GRANT").is_ok_and(|v| v == "password");
        let windows = if skip_windows {
            Err("Windows grant skipped (COMMSCRAFT_UCWA_GRANT)".to_string())
        } else if challenge.offers_windows() {
            log(&format!(
                "  UCWA: POST {}{} (Windows grant)",
                url.host, url.path
            ));
            crate::directory::ntlm_post(
                tls,
                url,
                &[("Content-Type", FORM)],
                &u::windows_token_request(),
                user_agent,
                ntlm,
            )
            .and_then(|r| match r.status {
                200 => u::token(&r.body).map_err(text),
                s => Err(format!("token service: HTTP {s}")),
            })
        } else {
            Err("Windows grant not offered".into())
        };
        let token = match windows {
            Ok(t) => t,
            // UW-12: the password grant where Windows authentication does not get through.
            Err(e) if challenge.offers_password() => {
                log(&format!(
                    "  UCWA: Windows grant failed ({e}); password grant if the user agrees"
                ));
                let body = grant(&url.host)?;
                let r = commscraft_net::http::post(
                    tls,
                    url,
                    &[("Content-Type", FORM), ("Accept", "application/json")],
                    body.as_bytes(),
                    user_agent,
                    TIMEOUT,
                )
                .map_err(|e| e.to_string())?;
                drop(body);
                match r.status {
                    200 => u::token(&r.body).map_err(text)?,
                    400 | 401 => {
                        return Err(format!(
                            "token service refused the password sign-in (HTTP {})",
                            r.status
                        ))
                    }
                    s => return Err(format!("token service: HTTP {s}")),
                }
            }
            Err(e) => return Err(e),
        };
        // UW-04: the User resource with the token.
        let mut user = bearer_get(
            tls,
            oauth,
            &token,
            u::AUTODISCOVER_XML,
            64 * 1024,
            user_agent,
        )?;
        if user.status != 200 {
            return Err(format!("User resource: HTTP {}", user.status));
        }
        Ok((token, user.take_body()))
    }

    /// Opens a UCWA application for `aor`.
    pub fn open(
        tls: &TlsClient,
        trust: &Trust,
        aor: &str,
        user_agent: &str,
        ntlm: &mut HttpNtlm<'_>,
        grant: &mut PasswordGrant<'_>,
        log: &mut dyn FnMut(&str),
    ) -> Result<Session, String> {
        let user_domain = aor
            .trim_start_matches("sip:")
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .ok_or("the SIP address has no domain")?;
        // UW-04: the OAuth link of the Autodiscover answer.
        let outcome = crate::setup::autodiscover(tls, aor, log, false)
            .ok_or("no Autodiscover answer (UCWA unknown)")?;
        let oauth = outcome
            .links
            .iter()
            .find(|l| l.token.eq_ignore_ascii_case("OAuth"))
            .ok_or("Autodiscover names no OAuth resource (no UCWA)")?
            .url
            .clone();
        // UW-11: outside the company network the external UCWA service comes first.
        let external = matches!(
            outcome.access_location,
            Some(commscraft_discovery::AccessLocation::External)
        );
        let mut oauth = oauth;
        let mut hops = 0usize;
        let (token, renew_at, services) = loop {
            if !allowed(&oauth.host, &user_domain, trust) {
                return Err(format!(
                    "{} is outside your SIP domain and not trusted",
                    oauth.host
                ));
            }
            let (token, user) = Self::user_resource(
                tls,
                trust,
                &oauth,
                &user_domain,
                user_agent,
                ntlm,
                grant,
                log,
            )?;
            let renew_at =
                Instant::now() + Duration::from_secs(token.expires_in.saturating_sub(300));
            match u::user_resource(&user, external).map_err(text)? {
                u::UserAnswer::Ucwa(links) => {
                    let usable: Vec<HttpsUrl> = links
                        .into_iter()
                        .filter(|l| allowed(&l.host, &user_domain, trust))
                        .collect();
                    let usable = token_services(usable, &oauth.host, &user_domain);
                    if usable.is_empty() {
                        return Err("the User resource names no usable UCWA service".into());
                    }
                    break (token, renew_at, usable);
                }
                // UW-11: the user's home pool; its Root names the OAuth resource there, and the
                // token is asked for again (the old one stays with the first pool).
                u::UserAnswer::Redirect(root) => {
                    hops += 1;
                    if hops > MAX_REDIRECTS {
                        return Err("too many UCWA redirects".into());
                    }
                    if !allowed(&root.host, &user_domain, trust) {
                        return Err(format!(
                            "redirect to {} outside your SIP domain, not followed",
                            root.host
                        ));
                    }
                    log(&format!("  UCWA: redirected to {}{}", root.host, root.path));
                    let r = commscraft_net::http::get(
                        tls,
                        &root,
                        u::AUTODISCOVER_XML,
                        user_agent,
                        TIMEOUT,
                    )
                    .map_err(|e| e.to_string())?;
                    if r.status != 200 {
                        return Err(format!("redirected Root: HTTP {}", r.status));
                    }
                    oauth = u::root_oauth(&r.body).map_err(text)?;
                }
            }
        };
        // UW-05: the application.
        let mut id = [0u8; 16];
        {
            use commscraft_register::Random;
            commscraft_net::OsRandom::new()
                .map_err(|e| e.to_string())?
                .fill(&mut id);
        }
        let endpoint: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let body = u::application_request("en-US", &endpoint, user_agent)
            .ok_or("unusable application values")?;
        // The services in order (the access location's first); one that cannot be reached is
        // skipped.
        let mut last = String::from("no UCWA service");
        let mut created_on = None;
        // Diagnosis: `COMMSCRAFT_UCWA_MIN_VERSION=N` asks for at least resource version N
        // (header `X-MS-RequiresMinResourceVersion`, Microsoft Learn "UCWA versioning").
        let min_version = std::env::var("COMMSCRAFT_UCWA_MIN_VERSION")
            .ok()
            .filter(|v| v.len() <= 4 && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
        let mut headers = vec![("Content-Type", u::XML), ("Accept", u::XML)];
        if let Some(v) = min_version.as_deref() {
            headers.push(("X-MS-RequiresMinResourceVersion", v));
        }
        for service in services {
            log(&format!(
                "  UCWA: POST {}{}{}",
                service.host,
                service.path,
                min_version
                    .as_deref()
                    .map(|v| format!(" (min. resource version {v})"))
                    .unwrap_or_default()
            ));
            match commscraft_net::http::post_with_auth(
                tls,
                &service,
                &headers,
                body.as_bytes(),
                user_agent,
                TIMEOUT,
                // Moved out of the wiped buffer, not copied (issue #354).
                &mut |_, _| Ok(std::mem::take(&mut *token.authorization())),
            ) {
                Ok(r) if r.status == 201 || r.status == 200 => {
                    created_on = Some((service, r));
                    break;
                }
                Ok(r) => last = format!("application: HTTP {}", r.status),
                Err(e) => {
                    last = e.to_string();
                    log(&format!("  UCWA: {} not reached ({last})", service.host));
                }
            }
        }
        let (service, created) = created_on.ok_or(last)?;
        let app = u::resource(&created.body).map_err(text)?;
        let me_photo = app
            .find("me")
            .and_then(|m| m.link("photo"))
            .map(str::to_string);
        let people = app.find("people");
        Ok(Session {
            my_contacts: people
                .and_then(|p| p.link("myContacts"))
                .map(str::to_string),
            search: people.and_then(|p| p.link("search")).map(str::to_string),
            me_photo,
            service,
            token,
            renew_at,
            contacts_loaded: false,
            photos: HashMap::new(),
            aor: aor.trim().to_ascii_lowercase(),
            refused: false,
        })
    }

    /// The token is near its end or was refused: open a new session.
    pub fn expired(&self) -> bool {
        self.refused || Instant::now() >= self.renew_at
    }

    fn get(
        &mut self,
        tls: &TlsClient,
        href: &str,
        accept: &str,
        limit: usize,
        user_agent: &str,
    ) -> Result<commscraft_net::http::HttpResponse, String> {
        let url = u::resolve(&self.service, href).ok_or("a link outside the UCWA service")?;
        let r = bearer_get(tls, &url, &self.token, accept, limit, user_agent);
        // A token the server no longer takes (401, or the authentication loop giving up): the
        // next request opens a new session with a new token.
        let refused = match &r {
            Ok(r) => r.status == 401,
            Err(e) => e.contains("authentication did not complete"),
        };
        if refused {
            self.refused = true;
            return Err("the server no longer takes the UCWA token".into());
        }
        r
    }

    /// The token was refused (a new session is needed).
    pub fn refused(&self) -> bool {
        self.refused
    }

    fn remember(&mut self, links: Vec<u::PhotoLink>) -> usize {
        let n = links.len();
        for l in links {
            if self.photos.len() >= MAX_LINKS {
                break;
            }
            self.photos.insert(l.uri, l.href);
        }
        n
    }

    /// UW-07: the photo links of the whole contact list, once per session.
    fn load_contacts(&mut self, tls: &TlsClient, user_agent: &str, log: &mut dyn FnMut(&str)) {
        if self.contacts_loaded {
            return;
        }
        self.contacts_loaded = true;
        let Some(href) = self.my_contacts.clone() else {
            return;
        };
        match self.get(tls, &href, u::XML, u::MAX_DOCUMENT, user_agent) {
            Ok(r) if r.status == 200 => match u::resource(&r.body) {
                Ok(doc) => {
                    let n = self.remember(u::photo_links(&doc));
                    log(&format!("  UCWA: {n} contact(s) with a photo link"));
                }
                Err(e) => log(&format!("  UCWA contact list: {e:?}")),
            },
            Ok(r) => log(&format!("  UCWA contact list: HTTP {}", r.status)),
            Err(e) => log(&format!("  UCWA contact list: {e}")),
        }
    }

    /// UW-08: a search for an address; its contacts' photo links are remembered.
    fn search(
        &mut self,
        tls: &TlsClient,
        query: &str,
        user_agent: &str,
    ) -> Result<u::Resource, String> {
        let search = self.search.clone().ok_or("no UCWA search")?;
        let href = u::search_query(&search, query, 10).ok_or("unusable search query")?;
        let r = self.get(tls, &href, u::XML, u::MAX_DOCUMENT, user_agent)?;
        if r.status != 200 {
            return Err(format!("search: HTTP {}", r.status));
        }
        let doc = u::resource(&r.body).map_err(text)?;
        self.remember(u::photo_links(&doc));
        Ok(doc)
    }

    /// UW-09: a distribution group's members with their photo links, through the group found
    /// by its address and its `expandDistributionGroup` link. Returns how many members have one.
    pub fn expand_group(
        &mut self,
        tls: &TlsClient,
        address: &str,
        user_agent: &str,
        log: &mut dyn FnMut(&str),
    ) -> Result<usize, String> {
        let found = self.search(tls, address, user_agent)?;
        let href = u::group_expand_link(&found, address)
            .ok_or("the search does not find this distribution group")?;
        let r = self.get(tls, &href, u::XML, u::MAX_DOCUMENT, user_agent)?;
        match r.status {
            200 => {}
            403 => return Err("the server does not show this group's members (403)".into()),
            s => return Err(format!("expand: HTTP {s}")),
        }
        let doc = u::resource(&r.body).map_err(text)?;
        let n = self.remember(u::photo_links(&doc));
        log(&format!(
            "  UCWA: {n} member(s) of {address} with a photo link"
        ));
        Ok(n)
    }

    /// The photo of `uri` (JPEG or PNG, at most `limit` bytes): `Ok(None)` when the server has
    /// none for it.
    pub fn photo(
        &mut self,
        tls: &TlsClient,
        uri: &str,
        limit: usize,
        user_agent: &str,
        log: &mut dyn FnMut(&str),
    ) -> Result<Option<Vec<u8>>, String> {
        let key = uri.trim().to_ascii_lowercase();
        let link = if key == self.aor && self.me_photo.is_some() {
            self.me_photo.clone()
        } else {
            if !self.photos.contains_key(&key) {
                self.load_contacts(tls, user_agent, log);
            }
            if !self.photos.contains_key(&key) {
                if let Err(e) = self.search(tls, key.trim_start_matches("sip:"), user_agent) {
                    log(&format!("  UCWA search: {e}"));
                }
            }
            self.photos.get(&key).cloned()
        };
        let Some(link) = link else {
            return Ok(None);
        };
        // UW-07: our size first; after an HTTP 500 (a server whose Exchange cannot give that
        // size) once more with the documented default size HR48X48, then once without `size`
        // (the parameter is optional, UW-07; what the server picks then is up to it).
        let mut r = None;
        for side in [Some(PHOTO_SIDE), Some(DEFAULT_PHOTO_SIDE), None] {
            let href = match side {
                Some(n) => u::photo_query(&link, n),
                None => link.clone(),
            };
            match side {
                Some(n) => log(&format!("  UCWA: GET photo of {key} (HR{n}X{n})")),
                None => log(&format!("  UCWA: GET photo of {key} (no size)")),
            }
            let got = self.get(
                tls,
                &href,
                "image/jpeg,image/pjpeg,image/png,application/octet-stream",
                limit,
                user_agent,
            )?;
            log(&format!(
                "    HTTP {}, {} bytes",
                got.status,
                got.body.len()
            ));
            if got.status != 200 && std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                log(&String::from_utf8_lossy(
                    got.body.get(..got.body.len().min(400)).unwrap_or_default(),
                )
                .replace(char::is_control, " "));
            }
            let retry = got.status == 500 && side.is_some();
            r = Some(got);
            if !retry {
                break;
            }
        }
        let mut r = r.ok_or("no photo request")?;
        match r.status {
            200 => {}
            404 => return Ok(None),
            403 => return Err("the server shows no photo of this person (403)".into()),
            s => return Err(format!("photo: HTTP {s}")),
        }
        crate::photos::photo_kind(&r.body).ok_or("the photo is not a JPEG or PNG image")?;
        Ok(Some(r.take_body()))
    }
}

/// A GET with the OAuth token (UW-03).
fn bearer_get(
    tls: &TlsClient,
    url: &HttpsUrl,
    token: &u::Token,
    accept: &str,
    limit: usize,
    user_agent: &str,
) -> Result<commscraft_net::http::HttpResponse, String> {
    commscraft_net::http::get_with_auth(
        tls,
        url,
        &[("Accept", accept)],
        user_agent,
        TIMEOUT,
        limit,
        // Moved out of the wiped buffer, not copied (issue #354).
        &mut |_, _| Ok(std::mem::take(&mut *token.authorization())),
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #351: the token goes to the issuing host first, to other hosts of the own domain
    /// after it, never to another trusted host outside the domain.
    #[test]
    fn the_token_stays_with_its_issuer_and_the_own_domain() {
        let url = |h: &str| {
            commscraft_url::parse_https(&format!("https://{h}/ucwa/oauth/v1/applications")).unwrap()
        };
        let got = token_services(
            vec![
                url("pool2.contoso.com"),
                url("other.hoster.example"),
                url("webext.hoster.example"),
            ],
            "webext.hoster.example",
            "contoso.com",
        );
        let hosts: Vec<&str> = got.iter().map(|u| u.host.as_str()).collect();
        assert_eq!(hosts, ["webext.hoster.example", "pool2.contoso.com"]);
    }
}
