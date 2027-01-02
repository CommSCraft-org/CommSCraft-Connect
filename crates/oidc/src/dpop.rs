//! DPoP ([RFC 9449]): the device key that binds our tokens, and the proofs that show we hold it.
//!
//! - Key: ECDSA P-384 with SHA-384 (`ES384`, [RFC 7518] §3.4) – in the BSI profile
//!   (TR-02102-1 2026-01 Table 5.5, p. 58). Not P-256 (`ES256`): NIST deprecates curves under
//!   384 bits for signatures and disallows them after 2027-12-31 (Crypto Transitions timelines,
//!   SP 800-131A Rev. 3), and a CommSCraft Core accepts only ES384 and RSA-PSS. A key kept from
//!   before (P-256) no longer loads, so that sign-in is made anew once.
//! - Proof (§4.2): a JWS with header `typ` `dpop+jwt`, `alg` `ES384` and the public key as `jwk`
//!   (no private member), claims `jti` (128 random bits), `htm`, `htu` (without query and
//!   fragment), `iat`, and `ath` (§4.2: SHA-256 of the access token) when presented with one, and
//!   `nonce` when the server asked for one (§8, §9).
//! - The key thumbprint ([RFC 7638]) is what tokens carry in `cnf.jkt` (§6.1) and what the
//!   authorization request names in `dpop_jkt` (§10).
//!
//! The private key never leaves this type except as PKCS#8 for the keyring, and is never printed.
//!
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
//! [RFC 7518]: https://www.rfc-editor.org/rfc/rfc7518
//! [RFC 7638]: https://www.rfc-editor.org/rfc/rfc7638

use crate::{b64, Error};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
use zeroize::Zeroizing;

/// The DPoP device key (see the module header).
pub struct DeviceKey {
    pair: EcdsaKeyPair,
    pkcs8: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKey")
            .field("jkt", &self.thumbprint())
            .finish_non_exhaustive()
    }
}

/// What a proof is for.
#[derive(Debug, Clone, Copy)]
pub struct ProofFor<'a> {
    /// HTTP method (`GET` for the WebSocket handshake, `POST` at the token endpoint).
    pub method: &'a str,
    /// The target URI; query and fragment are left out (§4.2).
    pub uri: &'a str,
    /// Unix seconds.
    pub now: u64,
    /// The access token the proof goes with (for `ath`).
    pub access_token: Option<&'a str>,
    /// A nonce the server sent (`DPoP-Nonce`).
    pub nonce: Option<&'a str>,
}

impl DeviceKey {
    /// A new key pair from the system's random source.
    pub fn generate() -> Result<Self, Error> {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| Error::Crypto)?;
        Self::from_pkcs8(doc.as_ref())
    }

    /// A key kept in the keyring.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, Error> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8)
            .map_err(|_| Error::Crypto)?;
        Ok(Self {
            pair,
            pkcs8: Zeroizing::new(pkcs8.to_vec()),
        })
    }

    /// PKCS#8 for the keyring (secret).
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The public coordinates (uncompressed point 0x04 ‖ x ‖ y).
    fn xy(&self) -> (String, String) {
        let p = self.pair.public_key().as_ref();
        (
            b64::encode(p.get(1..49).unwrap_or_default()),
            b64::encode(p.get(49..97).unwrap_or_default()),
        )
    }

    /// The public JWK ([RFC 7517] §4, [RFC 7518] §6.2.1).
    pub fn jwk(&self) -> serde_json::Value {
        let (x, y) = self.xy();
        serde_json::json!({"kty": "EC", "crv": "P-384", "x": x, "y": y})
    }

    /// The JWK thumbprint (RFC 7638 §3.1: the required members in lexical order, no spaces).
    pub fn thumbprint(&self) -> String {
        let (x, y) = self.xy();
        thumbprint_ec(&x, &y)
    }

    /// A proof for one request.
    pub fn proof(&self, f: &ProofFor<'_>) -> Result<String, Error> {
        let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES384", "jwk": self.jwk()});
        let jti = b64::encode(&crate::random::<16>()?);
        let mut claims = serde_json::json!({
            "jti": jti, "htm": f.method, "htu": htu(f.uri), "iat": f.now,
        });
        if let Some(obj) = claims.as_object_mut() {
            if let Some(at) = f.access_token {
                obj.insert("ath".into(), serde_json::Value::String(ath(at)));
            }
            if let Some(n) = f.nonce {
                obj.insert("nonce".into(), serde_json::Value::String(n.into()));
            }
        }
        let input = format!(
            "{}.{}",
            b64::encode(header.to_string().as_bytes()),
            b64::encode(claims.to_string().as_bytes())
        );
        let sig = self
            .pair
            .sign(&SystemRandom::new(), input.as_bytes())
            .map_err(|_| Error::Crypto)?;
        Ok(format!("{input}.{}", b64::encode(sig.as_ref())))
    }
}

/// RFC 7638 thumbprint of a P-384 key (the device key's curve).
pub fn thumbprint_ec(x: &str, y: &str) -> String {
    thumbprint_of("P-384", x, y)
}

/// RFC 7638 §3.1 thumbprint of an EC key on curve `crv`.
fn thumbprint_of(crv: &str, x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, canonical.as_bytes());
    b64::encode(d.as_ref())
}

/// `ath`: base64url of the SHA-256 of the access token's ASCII (§4.2).
pub fn ath(access_token: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, access_token.as_bytes());
    b64::encode(d.as_ref())
}

/// The `htu` of a URI: without query and fragment (§4.2); a `wss` URL in its `https` form
/// ([RFC 6455] §3; the server checks proofs of the handshake for that form).
///
/// [RFC 6455]: https://www.rfc-editor.org/rfc/rfc6455
pub fn htu(uri: &str) -> String {
    let base = uri.split(['?', '#']).next().unwrap_or_default();
    match base.strip_prefix("wss://") {
        Some(rest) => format!("https://{rest}"),
        None => base.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};

    // RFC 9449 Figure 5 (key in the proof header) with its thumbprint (§6.1, Figure 9) and
    // Figure 13 (token) with its `ath`.
    const X: &str = "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs";
    const Y: &str = "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA";
    const JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
    const FIG13_TOKEN: &str = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
    const FIG13_ATH: &str = "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo";

    #[test]
    fn rfc9449_thumbprint_and_ath() {
        // The published example key is P-256; the canonical form is the same for every curve.
        assert_eq!(thumbprint_of("P-256", X, Y), JKT);
        assert_eq!(ath(FIG13_TOKEN), FIG13_ATH);
    }

    fn part(jws: &str, i: usize) -> serde_json::Value {
        serde_json::from_slice(&b64::decode(jws.split('.').nth(i).unwrap()).unwrap()).unwrap()
    }

    #[test]
    fn proofs_carry_what_section_4_2_asks_and_verify_with_their_key() {
        let k = DeviceKey::generate().unwrap();
        let f = ProofFor {
            method: "GET",
            uri: "wss://pool.contoso.test:8445/sip?x=1#y",
            now: 1_800_000_000,
            access_token: Some(FIG13_TOKEN),
            nonce: Some("n-1"),
        };
        let p = k.proof(&f).unwrap();
        let (h, c) = (part(&p, 0), part(&p, 1));
        assert_eq!(h["typ"], "dpop+jwt");
        assert_eq!(h["alg"], "ES384");
        assert_eq!(h["jwk"]["crv"], "P-384");
        assert!(h["jwk"].get("d").is_none(), "no private member");
        assert_eq!(c["htm"], "GET");
        assert_eq!(c["htu"], "https://pool.contoso.test:8445/sip");
        assert_eq!(c["iat"], 1_800_000_000u64);
        assert_eq!(c["ath"], FIG13_ATH);
        assert_eq!(c["nonce"], "n-1");
        assert_eq!(b64::decode(c["jti"].as_str().unwrap()).unwrap().len(), 16);
        // The signature verifies with the key in the header.
        let jwk = &h["jwk"];
        let mut point = vec![4u8];
        point.extend(b64::decode(jwk["x"].as_str().unwrap()).unwrap());
        point.extend(b64::decode(jwk["y"].as_str().unwrap()).unwrap());
        let (input, sig) = p.rsplit_once('.').unwrap();
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &point)
            .verify(input.as_bytes(), &b64::decode(sig).unwrap())
            .unwrap();
        assert_eq!(
            thumbprint_ec(jwk["x"].as_str().unwrap(), jwk["y"].as_str().unwrap()),
            k.thumbprint()
        );
        // Two proofs never share a jti.
        assert_ne!(part(&k.proof(&f).unwrap(), 1)["jti"], c["jti"]);
        // Without token and nonce, neither claim.
        let bare = k
            .proof(&ProofFor {
                access_token: None,
                nonce: None,
                method: "POST",
                ..f
            })
            .unwrap();
        assert!(part(&bare, 1).get("ath").is_none() && part(&bare, 1).get("nonce").is_none());
    }

    #[test]
    fn the_key_survives_the_keyring_and_is_never_printed() {
        let k = DeviceKey::generate().unwrap();
        let again = DeviceKey::from_pkcs8(k.pkcs8()).unwrap();
        assert_eq!(again.thumbprint(), k.thumbprint());
        assert!(!format!("{k:?}").contains(&b64::encode(k.pkcs8())));
        assert!(DeviceKey::from_pkcs8(b"not a key").is_err());
        // A P-256 key kept by an earlier version is refused (the sign-in is made anew).
        let old = EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &SystemRandom::new(),
        )
        .unwrap();
        assert!(DeviceKey::from_pkcs8(old.as_ref()).is_err());
    }
}
