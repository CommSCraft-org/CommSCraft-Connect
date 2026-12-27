//! Questions to the user: trusting a server named by discovery or provisioning, and the
//! password sign-in for photos.

use super::*;

impl Session {
    /// Shows the next trust question for an Exchange address from a colleague's contact card,
    /// else the next question about a UCWA password grant, unless one is on screen (one at a
    /// time; issues #313, #350).
    pub(super) fn ask_trust(&mut self, out: &Out) {
        if self.trust_asking.is_some() || self.grant_asking.is_some() {
            return;
        }
        let user_domain = self
            .engine
            .aor()
            .rsplit('@')
            .next()
            .unwrap_or_default()
            .to_string();
        if !self.trust_queue.is_empty() {
            let (domain, host, provisioned) = self.trust_queue.remove(0);
            self.trust_asking = Some(domain.clone());
            out.event(AppEvent::TrustQuestion(
                commscraft_ui::model::TrustQuestion {
                    host,
                    domain,
                    user_domain,
                    named_by: String::new(),
                    from_presence: !provisioned,
                    from_provisioning: provisioned,
                    password_grant: false,
                },
            ));
        } else if let Some((host, _)) = self.grant_waiting.first() {
            let host = host.clone();
            self.grant_asking = Some(host.clone());
            out.event(AppEvent::TrustQuestion(
                commscraft_ui::model::TrustQuestion {
                    domain: host.clone(),
                    host,
                    user_domain,
                    named_by: String::new(),
                    from_presence: false,
                    from_provisioning: false,
                    password_grant: true,
                },
            ));
        }
    }

    /// The web services the own sign-in server named in its provisioning (address book files,
    /// its search and the distribution lists: [MS-SIPREGE] §2.2.2.5) on a host outside the SIP
    /// domain that the user did not agree to yet: the user is asked once per run and host, with
    /// exactly that host; until then the service stays off (the trust rule of issue #349).
    pub(super) fn ask_provisioned_hosts(
        &mut self,
        c: &commscraft_provisioning::ServerConfiguration,
        out: &Out,
    ) {
        let urls = [
            &c.abs_internal,
            &c.abs_external,
            &c.dlx_internal,
            &c.dlx_external,
            &c.abwq_internal,
            &c.abwq_external,
        ];
        for s in urls.into_iter().flatten() {
            if s.in_user_domain || self.trust.trusts(&s.host) {
                continue;
            }
            let Some(host) = commscraft_url::dns_host(&s.host) else {
                continue;
            };
            if self.trust_provisioned.contains(&host) || self.trust_provisioned.len() >= 4 {
                continue;
            }
            self.trust_provisioned.push(host.clone());
            self.trust_queue.push((host.clone(), host, true));
        }
        self.ask_trust(out);
    }

    /// The password grant's body from the sign-in's credentials.
    pub(super) fn grant_body(&self) -> Result<zeroize::Zeroizing<String>, String> {
        self.engine
            .with_credentials(commscraft_client::ucwa::password_grant_body)
            .flatten()
            .ok_or_else(|| "no password for a password sign-in".to_string())
    }

    /// The user's answer about the password grant for `host`: the waiting grants get the body
    /// or a refusal; a yes is remembered for the account, a no holds for this run.
    pub(super) fn answer_grant(&mut self, host: &str, yes: bool) {
        if yes {
            self.grant_consent.remember(host);
        } else if !self.grant_declined.iter().any(|h| h == host) {
            self.grant_declined.push(host.to_string());
        }
        let (now_answered, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.grant_waiting)
            .into_iter()
            .partition(|(h, _)| h == host);
        self.grant_waiting = rest;
        for (_, reply) in now_answered {
            let _ = reply.send(if yes {
                self.grant_body()
            } else {
                Err(DECLINED_GRANT.into())
            });
        }
    }
}
