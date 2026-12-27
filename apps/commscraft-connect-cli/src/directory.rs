//! The directory: searching and expanding groups, the offline address book, photos and the
//! Exchange settings, each authenticated like the sign-in.

use super::*;

/// The sign-in's NTLM and Kerberos for one web service call: both take the engine in turn.
pub(crate) fn with_http_auth<T>(
    engine: &mut commscraft_session::Engine<OsRandom>,
    f: impl FnOnce(
        &mut commscraft_client::directory::HttpNtlm<'_>,
        Option<&mut commscraft_client::directory::HttpKerberos<'_>>,
    ) -> T,
) -> T {
    // Kerberos only for a sign-in that uses it (no extra connection otherwise).
    let uses_kerberos = engine.uses_http_kerberos();
    let cell = std::cell::RefCell::new(engine);
    let mut ntlm = |n: &[u8], c: &[u8], cert: Option<&[u8]>| {
        cell.try_borrow_mut()
            .map_err(|_| "credentials busy".to_string())?
            .http_ntlm(n, c, now(), cert)
    };
    let mut kerberos =
        |host: &str, cert: Option<&[u8]>| cell.try_borrow_mut().ok()?.http_kerberos(host, cert);
    f(&mut ntlm, uses_kerberos.then_some(&mut kerberos as _))
}

/// Address book search (MS-DLX SearchAbEntry, OB-44).
pub(crate) fn search(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    services: Option<&commscraft_provisioning::ServerConfiguration>,
    query: &str,
    verbose: bool,
) -> Result<Vec<commscraft_dlx::Entry>, String> {
    let mut log = |l: &str| {
        if verbose {
            println!("{l}");
        }
    };
    with_http_auth(engine, |ntlm, kerberos| {
        commscraft_client::directory::search(
            tls,
            trust,
            services,
            query,
            &user_agent(),
            ntlm,
            kerberos,
            &mut log,
        )
    })
}

/// Distribution list expansion (MS-DLX ExpandDistributionList, DL-04).
pub(crate) fn expand(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    services: Option<&commscraft_provisioning::ServerConfiguration>,
    group: &str,
    verbose: bool,
) -> Result<commscraft_dlx::Expansion, String> {
    let mut log = |l: &str| {
        if verbose {
            println!("{l}");
        }
    };
    with_http_auth(engine, |ntlm, kerberos| {
        commscraft_client::directory::expand(
            tls,
            trust,
            services,
            group,
            &user_agent(),
            ntlm,
            kerberos,
            &mut log,
        )
    })
}

/// The offline address book through the shared `client::address_book`, authenticated with the
/// signed-in registrar (Kerberos with HTTP Negotiate when the sign-in uses it, else NTLM per MS-NTHT).
pub(crate) fn fetch_address_book(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    services: Option<&commscraft_provisioning::ServerConfiguration>,
    use_cache: bool,
    verbose: bool,
) -> Result<(commscraft_abs::book::AddressBook, String), String> {
    let today = abs_today().ok_or("clock out of range")?;
    let account = engine.aor().to_string();
    let mut get = |url: &commscraft_url::HttpsUrl| {
        auth_get(engine, tls, url, Duration::from_secs(60), ADDRESS_BOOK_MAX)
    };
    let mut log = |l: &str| {
        if verbose {
            println!("{l}");
        } else if !l.starts_with("  GET") {
            eprintln!("* {l}");
        }
    };
    commscraft_client::address_book::fetch(
        &mut get, &account, trust, services, use_cache, today, &mut log,
    )
}

/// Today as an address book day number.
pub(crate) fn abs_today() -> Option<u16> {
    commscraft_client::address_book::abs_today(now())
}

/// The address book kept from an earlier session, without network access.
pub(crate) fn cached_address_book(
    account: &str,
    trust: &Trust,
    c: &commscraft_provisioning::ServerConfiguration,
) -> Option<commscraft_abs::book::AddressBook> {
    commscraft_client::address_book::cached(account, trust, c, abs_today()?)
}

/// When the address book is fetched next after sign-in: a random time within the initial delay
/// (spreads the load of all clients signing in at the same time).
pub(crate) fn first_address_book_fetch(at: u64, delay_minutes: u64) -> u64 {
    use commscraft_register::Random;
    let span = delay_minutes * 60;
    if span == 0 {
        return at;
    }
    let mut b = [0u8; 8];
    OsRandom.fill(&mut b);
    at + u64::from_le_bytes(b) % (span + 1)
}

/// Prints the entries of the offline address book that match.
pub(crate) fn print_address_book_matches(b: &commscraft_abs::book::AddressBook, text: &str) {
    let found = b.search(text, 25);
    if found.is_empty() {
        println!("* nothing found");
    }
    for f in found {
        println!(
            "  {:<40} {}  {}",
            f.sip.as_deref().unwrap_or("(no SIP address)"),
            f.display_name.as_deref().unwrap_or(""),
            [f.title, f.company, f.office, f.mail]
                .into_iter()
                .flatten()
                .chain(f.phones)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

/// A GET of an address book file with the sign-in's Kerberos (HTTP Negotiate) or else NTLM
/// (MS-NTHT).
pub(crate) fn auth_get(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    url: &commscraft_url::HttpsUrl,
    timeout: Duration,
    limit: usize,
) -> Result<commscraft_net::http::HttpResponse, String> {
    with_http_auth(engine, |ntlm, kerberos| {
        commscraft_client::photos::auth_get(
            tls,
            url,
            &[("Accept", "application/octet-stream")],
            &user_agent(),
            timeout,
            limit,
            ntlm,
            kerberos,
        )
    })
}

/// The user's Exchange web services (EX-08), through the shared `client::photos`.
pub(crate) fn ews_settings(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    verbose: bool,
) -> Result<commscraft_ews::UserSettings, String> {
    let aor = engine.aor().to_string();
    let mut ntlm = |n: &[u8], c: &[u8], cert: Option<&[u8]>| engine.http_ntlm(n, c, now(), cert);
    let mut log = |l: &str| {
        if verbose {
            println!("{l}");
        }
    };
    commscraft_client::photos::ews_settings(tls, trust, &aor, &user_agent(), &mut ntlm, &mut log)
}
/// A contact's photo (function 15), through the shared `client::photos`.
pub(crate) fn fetch_photo(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    services: Option<&commscraft_provisioning::ServerConfiguration>,
    uri: &str,
    verbose: bool,
) -> Result<PathBuf, String> {
    let aor = engine.aor().to_string();
    let mut log = |l: &str| {
        if verbose {
            println!("{l}");
        }
    };
    let mut settings = None;
    with_http_auth(engine, |ntlm, kerberos| {
        commscraft_client::photos::fetch(
            tls,
            trust,
            &aor,
            services,
            uri,
            &user_agent(),
            &mut settings,
            ntlm,
            kerberos,
            &mut log,
        )
    })
}
