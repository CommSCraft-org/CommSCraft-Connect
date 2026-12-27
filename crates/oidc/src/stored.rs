//! What the keyring keeps when the user chose "remember" (SR-84): the issuer, the refresh token
//! and the device key the tokens are bound to – one secret, so a refresh token never outlives
//! its key or moves to another provider. Nothing of it goes to a file of our own.

use crate::{b64, dpop::DeviceKey, Error};
use zeroize::Zeroizing;

/// The longest stored secret we read back.
pub const MAX_STORED: usize = 64 * 1024;

/// What is kept of a sign-in in the keyring: the issuer, the refresh token and the device key.
pub struct Stored {
    /// The issuer.
    pub issuer: String,
    /// The refresh token, wiped when dropped.
    pub refresh: Zeroizing<String>,
    /// The DPoP device key the tokens are bound to.
    pub key: DeviceKey,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stored")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl Stored {
    /// The secret for the keyring (JSON, version 1).
    pub fn to_secret(&self) -> Zeroizing<String> {
        let key = Zeroizing::new(b64::encode(self.key.pkcs8()));
        // Written straight into zeroized memory (no `serde_json::Value` with plain copies).
        crate::secret_json::object(
            &[("v", 1)],
            &[
                ("issuer", self.issuer.as_str()),
                ("refresh", self.refresh.as_str()),
                ("key", key.as_str()),
            ],
        )
    }

    /// Reads a secret back; anything unexpected is no stored sign-in.
    pub fn from_secret(secret: &str) -> Result<Self, Error> {
        if secret.len() > MAX_STORED {
            return Err(Error::TooLarge);
        }
        // Read straight from the keyring's text; only these fields, texts zeroized.
        let v = crate::secret_json::fields(secret.as_bytes(), &["v", "issuer", "refresh", "key"])?;
        if v.uint("v") != Some(1) {
            return Err(Error::Malformed);
        }
        let s = |k: &str| v.text(k).ok_or(Error::Malformed);
        let issuer = s("issuer")?;
        if !crate::metadata::issuer_url(issuer) {
            return Err(Error::NotHttps);
        }
        let refresh = s("refresh")?;
        if refresh.is_empty() || !refresh.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Malformed);
        }
        let pkcs8 = Zeroizing::new(b64::decode(s("key")?).ok_or(Error::Malformed)?);
        Ok(Self {
            issuer: issuer.to_string(),
            refresh: Zeroizing::new(refresh.to_string()),
            key: DeviceKey::from_pkcs8(&pkcs8)?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn round_trip_and_refusals() {
        let key = DeviceKey::generate().unwrap();
        let jkt = key.thumbprint();
        let st = Stored {
            issuer: "https://idp.contoso.test/realms/cs".into(),
            refresh: Zeroizing::new("rt.1".into()),
            key,
        };
        let secret = st.to_secret();
        assert!(!format!("{st:?}").contains("rt.1"));
        let back = Stored::from_secret(&secret).unwrap();
        assert_eq!(
            (back.issuer.as_str(), back.refresh.as_str()),
            (st.issuer.as_str(), "rt.1")
        );
        assert_eq!(back.key.thumbprint(), jkt, "the same key comes back");
        for bad in [
            "",
            "{}",
            r#"{"v":2,"issuer":"https://i.test","refresh":"r","key":"AA"}"#,
            r#"{"v":1,"issuer":"http://i.test","refresh":"r","key":"AA"}"#,
            r#"{"v":1,"issuer":"https://i.test","refresh":"r r","key":"AA"}"#,
            r#"{"v":1,"issuer":"https://i.test","refresh":"r","key":"AA"}"#,
            "an old password",
        ] {
            assert!(Stored::from_secret(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Stored::from_secret(&" ".repeat(MAX_STORED + 1)).unwrap_err(),
            Error::TooLarge
        );
    }

    /// Issue #486: the keyring text is written and read without a `serde_json::Value`; a
    /// refresh token with characters JSON must escape survives the round trip.
    #[test]
    fn escaped_refresh_tokens_round_trip() {
        let st = Stored {
            issuer: "https://idp.contoso.test/realms/cs".into(),
            refresh: Zeroizing::new(r#"r"t\x/1"#.into()),
            key: DeviceKey::generate().unwrap(),
        };
        let back = Stored::from_secret(&st.to_secret()).unwrap();
        assert_eq!(back.refresh.as_str(), r#"r"t\x/1"#);
        assert_eq!(back.key.thumbprint(), st.key.thumbprint());
    }
}
