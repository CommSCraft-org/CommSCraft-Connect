//! Proof Key for Code Exchange ([RFC 7636]): a fresh verifier per sign-in and its `S256`
//! challenge – the only method we send (§4.2; `plain` is never used).
//!
//! [RFC 7636]: https://www.rfc-editor.org/rfc/rfc7636

use crate::b64;
use zeroize::Zeroizing;

/// A code verifier (secret until the token request) and its challenge.
pub struct Pkce {
    verifier: Zeroizing<String>,
    /// The code challenge (S256).
    pub challenge: String,
}

impl std::fmt::Debug for Pkce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkce")
            .field("challenge", &self.challenge)
            .finish_non_exhaustive()
    }
}

impl Pkce {
    /// From 32 random octets: 43 characters of base64url, the minimum length of §4.1 with
    /// 256 bits of entropy (§7.1).
    pub fn from_random(random: [u8; 32]) -> Self {
        Self::from_verifier(&b64::encode(&random))
    }

    /// From a verifier (§4.1: 43 … 128 characters); the challenge is
    /// `BASE64URL(SHA256(ASCII(verifier)))` (§4.2).
    pub fn from_verifier(verifier: &str) -> Self {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
        Self {
            verifier: Zeroizing::new(verifier.to_string()),
            challenge: b64::encode(d.as_ref()),
        }
    }

    /// Fresh, from the system's random source.
    pub fn generate() -> Result<Self, crate::Error> {
        Ok(Self::from_random(crate::random()?))
    }

    /// The code verifier, for the token request.
    pub fn verifier(&self) -> &str {
        &self.verifier
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7636 Appendix B (recomputed).
    #[test]
    fn rfc7636_appendix_b() {
        let random = [
            116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212,
            37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
        ];
        let p = Pkce::from_random(random);
        assert_eq!(p.verifier(), "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        assert_eq!(p.challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert!(
            !format!("{p:?}").contains("dBjft"),
            "the verifier is never printed"
        );
    }

    #[test]
    fn generated_verifiers_differ_and_have_the_minimum_length() {
        let (a, b) = (Pkce::generate().ok(), Pkce::generate().ok());
        let (a, b) = (
            a.map(|p| p.verifier().to_string()),
            b.map(|p| p.verifier().to_string()),
        );
        assert_ne!(a, b);
        assert_eq!(a.map(|v| v.len()), Some(43));
    }
}
