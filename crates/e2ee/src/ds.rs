//! The delivery service of one conference at the CommSCraft Core (RFC 9420 §16.3; our own design,
//! inference): sans I/O, the focus feeds it the authenticated SIP URI of each request.
//!
//! - It never sees keys: KeyPackages, commits and welcomes pass through unread.
//! - Ordering: a commit is accepted only on the group's current epoch, the first one wins; the
//!   others get [`DsMessage::Stale`] and wait for it (RFC 9420 §14: one commit per epoch).
//! - One member is the committer (the earliest still in the group): it gets the joins and leaves
//!   as [`DsMessage::Add`] and [`DsMessage::Remove`]; when it leaves, the next one takes over.
//! - Only members of the group may commit; welcomes go only to members the committer added and
//!   that asked to join; at most [`MAX_MEMBERS`] members.
//!
//! **Inference:** the service relies on the committer's own list of added and removed members to
//! track the group; a member that lies there only breaks the group for itself and the others,
//! who check every commit and every credential themselves (RFC 9420 §5.3.1).

use crate::wire::DsMessage;
use crate::MAX_MEMBERS;

/// A message for one participant (by authenticated SIP URI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Out {
    /// The participant's SIP URI.
    pub to: String,
    /// The message.
    pub message: DsMessage,
}

/// The delivery service of one conference's group (the Core's side).
#[derive(Debug, Default)]
pub struct Ds {
    /// The group's epoch, once the creator's first commit or creation is known.
    epoch: Option<u64>,
    /// Members of the group, the earliest first; the first is the committer.
    members: Vec<String>,
    /// Participants waiting to be added, with their KeyPackages.
    joining: Vec<(String, Vec<u8>)>,
    /// Participants whose join was sent to the committer and not yet committed.
    offered: Vec<(String, Vec<u8>)>,
    /// Members that left and are not yet removed by a commit.
    leaving: Vec<String>,
    /// The participant asked to create the group, until its creation is confirmed.
    creator: Option<String>,
}

impl Ds {
    /// A service with no group yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current committer.
    pub fn committer(&self) -> Option<&str> {
        self.members.first().map(String::as_str)
    }

    /// Members in the group (as the service knows them).
    pub fn members(&self) -> &[String] {
        &self.members
    }

    /// The group's epoch.
    pub fn epoch(&self) -> Option<u64> {
        self.epoch
    }

    fn total(&self) -> usize {
        self.members.len() + self.joining.len() + self.offered.len()
    }

    /// A participant asks to join with its KeyPackage. Returns the reply and messages to others.
    pub fn join(&mut self, uri: &str, key_package: Vec<u8>) -> (DsMessage, Vec<Out>) {
        if self.members.iter().any(|m| m == uri) {
            // A member joining again (a second device or a restart) must leave first.
            return (DsMessage::Full, vec![]);
        }
        self.joining.retain(|(u, _)| u != uri);
        self.offered.retain(|(u, _)| u != uri);
        if self.epoch.is_none() && self.creator.is_none() && self.members.is_empty() {
            self.creator = Some(uri.to_owned());
            return (DsMessage::Create, vec![]);
        }
        if self.total() >= MAX_MEMBERS {
            return (DsMessage::Full, vec![]);
        }
        self.joining.push((uri.to_owned(), key_package));
        let outs = self.offer();
        (DsMessage::Wait, outs)
    }

    /// The creator reports its new group (epoch 0) by an empty commit list: [`Self::created`].
    pub fn created(&mut self, uri: &str, epoch: u64) -> Vec<Out> {
        if self.creator.as_deref() != Some(uri) || self.epoch.is_some() {
            return vec![];
        }
        self.creator = None;
        self.epoch = Some(epoch);
        self.members.push(uri.to_owned());
        self.offer()
    }

    /// Hands waiting joins and leaves to the committer.
    fn offer(&mut self) -> Vec<Out> {
        let Some(c) = self.committer().map(str::to_owned) else {
            return vec![];
        };
        let mut outs = Vec::new();
        if !self.joining.is_empty() {
            let joining = std::mem::take(&mut self.joining);
            self.offered.extend(joining.iter().cloned());
            let (members, key_packages): (Vec<_>, Vec<_>) = joining.into_iter().unzip();
            outs.push(Out {
                to: c.clone(),
                message: DsMessage::Add {
                    members,
                    key_packages,
                },
            });
        }
        if !self.leaving.is_empty() {
            outs.push(Out {
                to: c,
                message: DsMessage::Remove {
                    members: self.leaving.clone(),
                },
            });
        }
        outs
    }

    /// A participant left the conference (BYE, ejection, sign-out).
    pub fn leave(&mut self, uri: &str) -> Vec<Out> {
        self.joining.retain(|(u, _)| u != uri);
        self.offered.retain(|(u, _)| u != uri);
        if self.creator.as_deref() == Some(uri) {
            self.creator = None;
        }
        let Some(pos) = self.members.iter().position(|m| m == uri) else {
            return vec![];
        };
        self.members.remove(pos);
        if self.members.is_empty() {
            *self = Self::default();
            return vec![];
        }
        if !self.leaving.iter().any(|l| l == uri) {
            self.leaving.push(uri.to_owned());
        }
        let Some(c) = self.committer().map(str::to_owned) else {
            return vec![];
        };
        if pos > 0 {
            return vec![Out {
                to: c,
                message: DsMessage::Remove {
                    members: self.leaving.clone(),
                },
            }];
        }
        // A new committer: it gets the joins offered to the old one again, and the leaves.
        let offered = std::mem::take(&mut self.offered);
        self.joining.splice(0..0, offered);
        let mut outs = vec![Out {
            to: c,
            message: DsMessage::Committer,
        }];
        outs.extend(self.offer());
        outs
    }

    /// A message of the participant the Core authenticated as `uri`, as it came over SIP: the
    /// messages to send, the reply to `uri` first. `None` for a message that is not for the
    /// service (the focus refuses it).
    pub fn receive(&mut self, uri: &str, message: DsMessage) -> Option<Vec<Out>> {
        if let DsMessage::Application { epoch, to, message } = message {
            return Some(self.application(uri, epoch, &to, message));
        }
        let (reply, outs) = match message {
            DsMessage::Join { key_package } => self.join(uri, key_package),
            DsMessage::Created { epoch } => return Some(self.created(uri, epoch)),
            DsMessage::Commit {
                epoch,
                commit,
                added,
                removed,
                welcome,
            } => self.commit(uri, epoch, commit, added, removed, welcome),
            _ => return None,
        };
        let mut all = vec![Out {
            to: uri.to_string(),
            message: reply,
        }];
        all.extend(outs);
        Some(all)
    }

    /// A member's application message (the meeting's content): to the other members it names
    /// (all when it names none), on the group's current epoch only – a member behind or ahead
    /// gets [`DsMessage::Later`] and sends again once it is there. Nothing back on success; for a
    /// participant that is no member nothing goes on and nothing comes back.
    pub fn application(
        &mut self,
        uri: &str,
        epoch: u64,
        to: &[String],
        message: Vec<u8>,
    ) -> Vec<Out> {
        // Not (or no longer) a member: nothing goes on and nothing comes back – a Later would
        // only be sent again on the same epoch.
        if !self.members.iter().any(|m| m == uri) {
            return Vec::new();
        }
        let current = self.epoch.unwrap_or(0);
        if self.epoch != Some(epoch) {
            return vec![Out {
                to: uri.to_string(),
                message: DsMessage::Later {
                    epoch: current,
                    message,
                },
            }];
        }
        self.members
            .iter()
            .filter(|m| *m != uri && (to.is_empty() || to.contains(m)))
            .map(|m| Out {
                to: m.clone(),
                message: DsMessage::Application {
                    epoch,
                    to: Vec::new(),
                    message: message.clone(),
                },
            })
            .collect()
    }

    /// A member sends a commit. Returns the reply and the messages for the others.
    pub fn commit(
        &mut self,
        uri: &str,
        epoch: u64,
        commit: Vec<u8>,
        added: Vec<String>,
        removed: Vec<String>,
        welcome: Vec<u8>,
    ) -> (DsMessage, Vec<Out>) {
        let Some(current) = self.epoch else {
            return (DsMessage::Stale { epoch: 0 }, vec![]);
        };
        if !self.members.iter().any(|m| m == uri) {
            return (DsMessage::Stale { epoch: current }, vec![]);
        }
        if epoch != current {
            return (DsMessage::Stale { epoch: current }, vec![]);
        }
        // Welcomes only for participants that asked to join and were offered.
        if added
            .iter()
            .any(|a| !self.offered.iter().any(|(o, _)| o == a))
            || removed.iter().any(|r| r == uri)
            || (added.is_empty() != welcome.is_empty())
            || self.members.len() - removed.iter().filter(|r| self.members.contains(r)).count()
                + added.len()
                > MAX_MEMBERS
        {
            return (DsMessage::Stale { epoch: current }, vec![]);
        }
        let next = current + 1;
        self.epoch = Some(next);
        let mut outs: Vec<Out> = self
            .members
            .iter()
            .filter(|m| *m != uri && !removed.contains(m))
            .map(|m| Out {
                to: m.clone(),
                message: DsMessage::Commit {
                    epoch,
                    commit: commit.clone(),
                    added: added.clone(),
                    removed: removed.clone(),
                    welcome: Vec::new(),
                },
            })
            .collect();
        self.members.retain(|m| !removed.contains(m));
        self.leaving.retain(|l| !removed.contains(l));
        for a in &added {
            self.offered.retain(|(o, _)| o != a);
            self.members.push(a.clone());
            outs.push(Out {
                to: a.clone(),
                message: DsMessage::Welcome {
                    welcome: welcome.clone(),
                },
            });
        }
        (DsMessage::Accepted { epoch: next }, outs)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn s(x: &str) -> String {
        format!("sip:{x}@example.com")
    }

    /// Only the members' messages reach the service; the reply comes first.
    #[test]
    fn only_members_messages_are_received() {
        let mut ds = Ds::new();
        assert!(ds
            .receive(&s("a"), DsMessage::Welcome { welcome: vec![1] })
            .is_none());
        assert!(ds.receive(&s("a"), DsMessage::Committer).is_none());
        assert!(ds.receive(&s("a"), DsMessage::Full).is_none());
        let outs = ds
            .receive(
                &s("a"),
                DsMessage::Join {
                    key_package: vec![1],
                },
            )
            .unwrap();
        assert_eq!(outs[0].to, s("a"));
        assert_eq!(outs[0].message, DsMessage::Create);
        let outs = ds
            .receive(&s("a"), DsMessage::Created { epoch: 0 })
            .unwrap();
        assert!(outs.is_empty());
        assert_eq!(ds.committer(), Some(s("a").as_str()));
    }

    #[test]
    fn the_first_creates_and_commits_the_others() {
        let mut ds = Ds::new();
        assert_eq!(ds.join(&s("a"), vec![1]).0, DsMessage::Create);
        // A second participant before the group exists waits; it is offered once it does.
        let (r, outs) = ds.join(&s("b"), vec![2]);
        assert_eq!(r, DsMessage::Wait);
        assert!(outs.is_empty());
        let outs = ds.created(&s("a"), 0);
        assert_eq!(
            outs,
            vec![Out {
                to: s("a"),
                message: DsMessage::Add {
                    members: vec![s("b")],
                    key_packages: vec![vec![2]]
                }
            }]
        );
        let (r, outs) = ds.commit(&s("a"), 0, vec![9], vec![s("b")], vec![], vec![7]);
        assert_eq!(r, DsMessage::Accepted { epoch: 1 });
        assert_eq!(
            outs,
            vec![Out {
                to: s("b"),
                message: DsMessage::Welcome { welcome: vec![7] }
            }]
        );
        assert_eq!(ds.members(), [s("a"), s("b")]);
        // A stale commit on epoch 0 is refused.
        assert_eq!(
            ds.commit(&s("b"), 0, vec![1], vec![], vec![], vec![]).0,
            DsMessage::Stale { epoch: 1 }
        );
        // An update commit by b goes to a.
        let (r, outs) = ds.commit(&s("b"), 1, vec![5], vec![], vec![], vec![]);
        assert_eq!(r, DsMessage::Accepted { epoch: 2 });
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].to, s("a"));
    }

    #[test]
    fn leaving_moves_the_committer_and_asks_for_removal() {
        let mut ds = Ds::new();
        ds.join(&s("a"), vec![1]);
        ds.created(&s("a"), 0);
        ds.join(&s("b"), vec![2]);
        ds.join(&s("c"), vec![3]);
        ds.commit(&s("a"), 0, vec![], vec![s("b")], vec![], vec![1]);
        ds.commit(&s("a"), 1, vec![], vec![s("c")], vec![], vec![1]);
        let outs = ds.leave(&s("a"));
        assert_eq!(ds.committer(), Some(s("b").as_str()));
        assert!(outs.contains(&Out {
            to: s("b"),
            message: DsMessage::Committer
        }));
        assert!(outs.contains(&Out {
            to: s("b"),
            message: DsMessage::Remove {
                members: vec![s("a")]
            }
        }));
        let (r, outs) = ds.commit(&s("b"), 2, vec![4], vec![], vec![s("a")], vec![]);
        assert_eq!(r, DsMessage::Accepted { epoch: 3 });
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].to, s("c"));
        // A member that is not the committer leaving asks the committer for its removal.
        let outs = ds.leave(&s("c"));
        assert_eq!(
            outs,
            vec![Out {
                to: s("b"),
                message: DsMessage::Remove {
                    members: vec![s("c")]
                }
            }]
        );
        // The last member leaving ends the group.
        ds.leave(&s("b"));
        assert_eq!(ds.epoch(), None);
        assert_eq!(ds.join(&s("d"), vec![1]).0, DsMessage::Create);
    }

    #[test]
    fn hostile_commits_are_refused() {
        let mut ds = Ds::new();
        ds.join(&s("a"), vec![1]);
        ds.created(&s("a"), 0);
        // Not a member; no group yet for others' creation claims.
        assert!(matches!(
            ds.commit(&s("x"), 0, vec![], vec![], vec![], vec![]).0,
            DsMessage::Stale { .. }
        ));
        assert!(ds.created(&s("x"), 0).is_empty());
        // A welcome for someone who did not ask to join.
        assert!(matches!(
            ds.commit(&s("a"), 0, vec![], vec![s("x")], vec![], vec![1])
                .0,
            DsMessage::Stale { .. }
        ));
        // Removing oneself; added without a welcome.
        assert!(matches!(
            ds.commit(&s("a"), 0, vec![], vec![], vec![s("a")], vec![])
                .0,
            DsMessage::Stale { .. }
        ));
        ds.join(&s("b"), vec![2]);
        assert!(matches!(
            ds.commit(&s("a"), 0, vec![], vec![s("b")], vec![], vec![])
                .0,
            DsMessage::Stale { .. }
        ));
        assert_eq!(ds.epoch(), Some(0));
        // A member joining again is refused.
        assert_eq!(ds.join(&s("a"), vec![1]).0, DsMessage::Full);
    }

    #[test]
    fn the_group_is_bounded() {
        let mut ds = Ds::new();
        ds.join(&s("m0"), vec![1]);
        ds.created(&s("m0"), 0);
        for i in 1..MAX_MEMBERS {
            assert_eq!(ds.join(&s(&format!("m{i}")), vec![1]).0, DsMessage::Wait);
        }
        assert_eq!(ds.join(&s("late"), vec![1]).0, DsMessage::Full);
        // A participant that leaves before being added frees its place.
        ds.leave(&s("m5"));
        assert_eq!(ds.join(&s("late"), vec![1]).0, DsMessage::Wait);
    }
}
