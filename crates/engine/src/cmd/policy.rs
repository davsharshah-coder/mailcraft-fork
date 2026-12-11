// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The owner's standing policy: what no rule may touch, and what is held before anything else
//! looks at it.
//!
//! A rule is a test and the actions it takes. This decides whether any rule may act on a message
//! at all, and what happens when two of them would send it to different folders. It is kept in
//! the session ([`Session::policy`]) and is empty until the owner sets one, so a mailbox with no
//! policy behaves exactly as it did before (#2719).

use serde_json::{Value, json};

use super::bad;
use crate::{CmdResult, CommandSpec, Session};

pub fn specs() -> Vec<CommandSpec> {
    vec![
        CommandSpec::new("policy.get", "Show Policy", "File", get).reads(),
        CommandSpec::new("policy.set", "Set Policy", "File", set).pure().params(
            r#"{"protected"?: [string], "blocked"?: [string], "holdDays"?: number} — the whole policy, replaced at once. A line is an address (`someone@example.com`) or a domain and everything under it (`@example.com`); anything else is refused and nothing changes. `holdDays` is 1 to 365, default 7. Answers the policy as it now stands."#,
        ),
        CommandSpec::new("policy.decide", "Policy for a Message", "File", decide)
            .reads()
            .params(r#"{"id": number} — what the policy says about that message: `protected`, `blocked` (with when it is due), `filed` (the rule and its actions), `conflicting` (the rules that disagree) or `untouched`"#),
    ]
}

/// Every rule and its state, as the owner set it.
fn get(s: &mut Session, _p: &Value) -> CmdResult {
    Ok(describe(&s.policy))
}

/// Replace the whole policy. A line that is not an entry, or a list past its limit, is refused
/// before anything changes: a policy that cannot be kept to is not a policy.
fn set(s: &mut Session, p: &Value) -> CmdResult {
    let config: mailcraft_policy::PolicyConfig = serde_json::from_value(p.clone()).map_err(|e| bad(format!("that is not a policy: {e}")))?;
    let policy = mailcraft_policy::Policy::from_config(config).map_err(|e| bad(e.to_string()))?;
    s.policy = policy;
    Ok(describe(&s.policy))
}

/// What the policy says about one message.
fn decide(s: &mut Session, p: &Value) -> CmdResult {
    let Some(id) = p.get("id").and_then(Value::as_u64) else {
        return Err(bad("a message id is needed"));
    };
    let Some(message) = s.mailbox.message(id) else {
        return Err(bad(format!("no message {id} here")));
    };
    let outcome = s.policy.decide(message);
    Ok(match outcome {
        mailcraft_policy::Outcome::Protected { reason } => json!({
            "outcome": "protected",
            "reason": protect_reason(&reason),
        }),
        mailcraft_policy::Outcome::Blocked { reason, since, due } => json!({
            "outcome": "blocked",
            "reason": block_reason(&reason),
            "since": since,
            "due": due,
        }),
        mailcraft_policy::Outcome::Filed { rule, actions } => json!({
            "outcome": "filed",
            "rule": rule,
            "actions": actions,
        }),
        mailcraft_policy::Outcome::Conflicting { rules } => json!({
            "outcome": "conflicting",
            "rules": rules,
        }),
        mailcraft_policy::Outcome::Untouched => json!({"outcome": "untouched"}),
    })
}

fn describe(policy: &mailcraft_policy::Policy) -> Value {
    let entries = |list: &[mailcraft_policy::Entry]| -> Vec<String> { list.iter().map(|e| String::from(e.clone())).collect() };
    json!({
        "protected": entries(policy.protected()),
        "blocked": entries(policy.blocked()),
        "holdDays": policy.hold_days(),
    })
}

fn protect_reason(reason: &mailcraft_policy::ProtectReason) -> Value {
    match reason {
        mailcraft_policy::ProtectReason::Address(address) => json!({"address": address}),
    }
}

fn block_reason(reason: &mailcraft_policy::BlockReason) -> Value {
    match reason {
        mailcraft_policy::BlockReason::Address(address) => json!({"address": address}),
        mailcraft_policy::BlockReason::Domain(domain) => json!({"domain": domain}),
    }
}
