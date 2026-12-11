// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Standing policy over arriving mail.
//!
//! A rule decides what to do with a message it matches. Policy decides whether any rule may act on
//! it at all, and what happens when two of them disagree:
//!
//! 1. A **protected** address is never moved by a rule, whatever the rules say.
//! 2. A **blocked** sender's mail is held for a fixed number of days before anything else touches
//!    it.
//! 3. Otherwise the rules run in their order; the first that matches files the message, and a
//!    later one is reached only when the earlier one does not stop the rules.
//! 4. When two matching rules would move one message to different folders, nothing moves: the
//!    message is [`Outcome::Conflicting`] and the owner is asked.
//!
//! Nothing here does any I/O and nothing here reads a clock: [`Policy::decide`] is a function of
//! the message and the policy, so the same message always gets the same answer, and what "seven
//! days later" means is decided by the caller ([`Policy::due`]).
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

use mailcraft_model::{Action, Id, Message, Rule};
use mailcraft_time::Timestamp;
use serde::{Deserialize, Serialize};

/// Most entries one list may hold: a configuration read from a file is outside input, and a
/// hundred thousand entries is a mistake, not a mailbox's policy.
pub const MAX_ENTRIES: usize = 100_000;

/// Most days mail is held before it is due: a year is the most a mailbox has ever wanted.
pub const MAX_HOLD_DAYS: i64 = 365;

/// The held-mail period this mailbox uses unless it says otherwise.
pub const DEFAULT_HOLD_DAYS: i64 = 7;

const SECONDS_PER_DAY: i64 = 86_400;

/// One line of a block or protect list.
///
/// In configuration it is written as an address (`someone@example.com`) or, with a leading `@`,
/// as a domain and everything under it (`@example.com`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Entry {
    /// Lower-cased: an address, or a domain when [`Entry::domain`] is set.
    pub value: String,
    /// It covers a whole domain and its subdomains, not one address.
    pub domain: bool,
}

impl Entry {
    /// From its configured form: `someone@example.com` for one address, `@example.com` for a
    /// domain and everything under it. `None` for anything else, so a typo is refused rather than
    /// read as something wider.
    pub fn parse(text: &str) -> Option<Entry> {
        match text.trim().strip_prefix('@') {
            Some(domain) => Entry::domain(domain),
            None => Entry::address(text),
        }
    }

    /// One address, exactly. `None` for a string that is not one.
    pub fn address(value: &str) -> Option<Entry> {
        let value = normalize(value);
        if value.is_empty() || !value.contains('@') || value.len() > mailcraft_model::MAX_ADDRESS {
            return None;
        }
        Some(Entry { value, domain: false })
    }

    /// A domain and everything under it. `None` for a string that looks like an address.
    pub fn domain(value: &str) -> Option<Entry> {
        let value = normalize(value).trim_start_matches('.').to_string();
        if value.is_empty() || value.contains('@') || value.len() > mailcraft_model::MAX_ADDRESS {
            return None;
        }
        Some(Entry { value, domain: true })
    }

    /// Whether `address` is this entry. A domain matches its own name and anything under it, and
    /// never a look-alike (`example.com` does not match `notexample.com`).
    pub fn matches(&self, address: &str) -> bool {
        let address = normalize(address);
        if !self.domain {
            return address == self.value;
        }
        // A domain entry is asked about an address's domain, never about its whole text.
        let domain = match address.rsplit_once('@') {
            Some((_, domain)) => domain,
            None => address.as_str(),
        };
        if domain == self.value {
            return true;
        }
        match domain.strip_suffix(&self.value) {
            Some(rest) => rest.ends_with('.'),
            None => false,
        }
    }
}

impl TryFrom<String> for Entry {
    type Error = PolicyError;

    fn try_from(text: String) -> Result<Entry, PolicyError> {
        Entry::parse(&text).ok_or(PolicyError::BadEntry(text))
    }
}

impl From<Entry> for String {
    fn from(entry: Entry) -> String {
        if entry.domain { format!("@{}", entry.value) } else { entry.value }
    }
}

/// Why a policy could not be read. A policy that will not parse is not a policy: nothing is
/// half-applied, so a typo cannot quietly drop a protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// A block or protect line that is neither an address nor `@domain`.
    BadEntry(String),
    /// A list is longer than [`MAX_ENTRIES`], which is a mistake rather than a mailbox's policy.
    TooManyEntries { list: &'static str, count: usize },
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::BadEntry(text) => write!(f, "{text:?} is neither an address nor @domain"),
            PolicyError::TooManyEntries { list, count } => {
                write!(f, "the {list} list holds {count} entries, more than the {MAX_ENTRIES} allowed")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// A policy as it is written in configuration. An unknown field is refused rather than ignored:
/// a misspelt `protected` would otherwise read as an empty list.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct PolicyConfig {
    pub protected: Vec<Entry>,
    pub blocked: Vec<Entry>,
    pub rules: Vec<Rule>,
    /// How long blocked mail is held. `None` is [`DEFAULT_HOLD_DAYS`].
    pub hold_days: Option<i64>,
}

/// Why a message is not being let through to the rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// One address is blocked.
    Address(String),
    /// A domain, and everything under it, is blocked.
    Domain(String),
}

/// Why a message is not being touched by any rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtectReason {
    /// One address is protected.
    Address(String),
}

/// What the policy decided about one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A protected address: no rule may move it.
    Protected { reason: ProtectReason },
    /// A blocked sender: held, and due to move after `due`.
    Blocked { reason: BlockReason, since: Timestamp, due: Timestamp },
    /// The winning rule and what it would do.
    Filed { rule: Id, actions: Vec<Action> },
    /// Two rules want to move it to different folders. Nothing moves; the owner is asked.
    Conflicting { rules: Vec<Id> },
    /// Nothing in the policy applies.
    Untouched,
}

/// A mailbox's standing policy: two lists and the rules that run under it.
#[derive(Clone, Debug)]
pub struct Policy {
    protected: Vec<Entry>,
    blocked: Vec<Entry>,
    rules: Vec<Rule>,
    hold_days: i64,
}

/// No lists, no rules, and the usual hold: a policy that holds nothing must not hold it for
/// nothing, which is what a derived `Default` would give and would make every held message due
/// at once.
impl Default for Policy {
    fn default() -> Policy {
        Policy { protected: Vec::new(), blocked: Vec::new(), rules: Vec::new(), hold_days: DEFAULT_HOLD_DAYS }
    }
}

impl Policy {
    /// A policy over `protected`, `blocked` and `rules`, holding blocked mail for `hold_days`.
    /// Each list is capped at [`MAX_ENTRIES`] and `hold_days` at [`MAX_HOLD_DAYS`]: a policy read
    /// from a file is outside input.
    pub fn new(protected: Vec<Entry>, blocked: Vec<Entry>, rules: Vec<Rule>, hold_days: i64) -> Policy {
        let mut protected = protected;
        let mut blocked = blocked;
        let mut rules = rules;
        protected.truncate(MAX_ENTRIES);
        blocked.truncate(MAX_ENTRIES);
        rules.truncate(MAX_ENTRIES);
        Policy { protected, blocked, rules, hold_days: hold_days.clamp(1, MAX_HOLD_DAYS) }
    }

    /// A policy from its configured form. A list longer than [`MAX_ENTRIES`] is refused rather
    /// than cut short: a policy read from outside is input, and quietly dropping the entries past
    /// a limit would drop protections without saying so.
    pub fn from_config(config: PolicyConfig) -> Result<Policy, PolicyError> {
        for (list, count) in [("protected", config.protected.len()), ("blocked", config.blocked.len()), ("rules", config.rules.len())] {
            if count > MAX_ENTRIES {
                return Err(PolicyError::TooManyEntries { list, count });
            }
        }
        let hold_days = config.hold_days.unwrap_or(DEFAULT_HOLD_DAYS);
        Ok(Policy::new(config.protected, config.blocked, config.rules, hold_days))
    }

    /// Whether `address` is protected.
    pub fn is_protected(&self, address: &str) -> Option<&Entry> {
        self.protected.iter().find(|e| e.matches(address))
    }

    /// Whether `address` is blocked, and by which entry.
    pub fn is_blocked(&self, address: &str) -> Option<&Entry> {
        self.blocked.iter().find(|e| e.matches(address))
    }

    /// How long blocked mail is held, in days.
    pub fn hold_days(&self) -> i64 {
        self.hold_days
    }

    /// The addresses and domains no rule may move.
    pub fn protected(&self) -> &[Entry] {
        &self.protected
    }

    /// The addresses and domains that are held.
    pub fn blocked(&self) -> &[Entry] {
        &self.blocked
    }

    /// The decision for one message. Total: every message gets exactly one outcome.
    pub fn decide(&self, m: &Message) -> Outcome {
        if let Some(entry) = self.is_protected(&m.from.email) {
            return Outcome::Protected { reason: ProtectReason::Address(entry.value.clone()) };
        }
        if let Some(entry) = self.is_blocked(&m.from.email) {
            let reason = if entry.domain { BlockReason::Domain(entry.value.clone()) } else { BlockReason::Address(entry.value.clone()) };
            let since = m.received;
            return Outcome::Blocked { reason, since, due: self.due(since) };
        }

        let mut winner: Option<(&Rule, Vec<Action>)> = None;
        let mut targets: Vec<Id> = Vec::new();
        let mut conflicting: Vec<Id> = Vec::new();
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            // A rule of another account is not this message's rule; 0 is for every account's mail.
            if rule.account != 0 && rule.account != m.account {
                continue;
            }
            if !rule.matches(m) {
                continue;
            }
            for action in &rule.actions {
                if let Action::MoveTo(folder) = action
                    && !targets.contains(folder)
                {
                    targets.push(*folder);
                    if !conflicting.contains(&rule.id) {
                        conflicting.push(rule.id);
                    }
                }
            }
            if winner.is_none() {
                winner = Some((rule, rule.actions.clone()));
            }
            if rule.stop {
                break;
            }
        }

        // Two rules would send one message to different places: hold it and ask, never pick.
        if targets.len() > 1 {
            return Outcome::Conflicting { rules: conflicting };
        }
        match winner {
            Some((rule, actions)) => Outcome::Filed { rule: rule.id, actions },
            None => Outcome::Untouched,
        }
    }

    /// When a message that arrived at `since` is due to leave the Blocked folder. Saturating: a
    /// timestamp near the end of the clock never wraps into the past.
    pub fn due(&self, since: Timestamp) -> Timestamp {
        since.saturating_add(self.hold_days.saturating_mul(SECONDS_PER_DAY))
    }

    /// Whether a message that entered the Blocked folder at `since` is due to move at `now`.
    pub fn is_due(&self, since: Timestamp, now: Timestamp) -> bool {
        now >= self.due(since)
    }
}

/// Addresses compare as the mail does: without the letters' case and without surrounding space.
fn normalize(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

#[cfg(test)]
mod policy_tests;
