// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The owner's standing policy through the command registry: it is empty until set, it refuses
//! what it cannot keep to, and it decides one message into exactly one outcome (#2719).

use serde_json::{Value, json};

use crate::Session;

const NOW: i64 = 1_800_000_000;

fn session() -> Session {
    Session::at(crate::sample::mailbox(NOW, 0), NOW, 0)
}

fn run(s: &mut Session, id: &str, params: Value) -> Value {
    s.run(id, &params).unwrap_or_else(|e| panic!("{id} {params}: {e}"))
}

/// A message that is really in the sample mailbox, and its sender, so a test blocks one that is
/// there rather than one it has invented.
fn first_message(s: &Session) -> (u64, String) {
    s.mailbox.messages.iter().min_by_key(|(id, _)| **id).map(|(id, m)| (*id, m.from.email.clone())).unwrap_or((0, String::new()))
}

#[test]
fn a_mailbox_starts_with_no_policy_and_therefore_changes_nothing() {
    let mut s = session();
    let listed = run(&mut s, "policy.get", json!({}));
    assert_eq!(listed["protected"], json!([]));
    assert_eq!(listed["blocked"], json!([]));
    assert_eq!(listed["holdDays"], json!(7));
    let (id, _) = first_message(&s);
    assert_eq!(run(&mut s, "policy.decide", json!({"id": id}))["outcome"], json!("untouched"));
}

#[test]
fn a_policy_set_is_the_policy_read_back() {
    let mut s = session();
    let listed = run(&mut s, "policy.set", json!({"protected": ["Kept@Example.com"], "blocked": ["@example"], "holdDays": 3}));
    assert_eq!(listed["protected"], json!(["kept@example.com"]));
    assert_eq!(listed["blocked"], json!(["@example"]));
    assert_eq!(listed["holdDays"], json!(3));
    assert_eq!(run(&mut s, "policy.get", json!({}))["holdDays"], json!(3));
}

#[test]
fn a_line_that_is_not_an_entry_is_refused_and_nothing_changes() {
    let mut s = session();
    run(&mut s, "policy.set", json!({"blocked": ["@spam.test"], "holdDays": 5}));
    let refused = s.run("policy.set", &json!({"blocked": ["not an address"]}));
    assert!(refused.is_err(), "a bad line must be refused");
    // The policy that was there is still the policy.
    let listed = run(&mut s, "policy.get", json!({}));
    assert_eq!(listed["blocked"], json!(["@spam.test"]));
    assert_eq!(listed["holdDays"], json!(5));
}

#[test]
fn a_blocked_sender_is_held_with_the_day_it_is_due() {
    let mut s = session();
    let (id, sender) = first_message(&s);
    assert!(!sender.is_empty(), "the sample mailbox has a sender");
    run(&mut s, "policy.set", json!({"blocked": [sender]}));
    let decided = run(&mut s, "policy.decide", json!({"id": id}));
    assert_eq!(decided["outcome"], json!("blocked"));
    let due = decided["due"].as_i64().unwrap_or(0);
    let since = decided["since"].as_i64().unwrap_or(0);
    assert_eq!(due - since, 7 * 86_400);
}

#[test]
fn a_protected_sender_is_not_touched_by_a_rule_or_a_block() {
    let mut s = session();
    let (id, sender) = first_message(&s);
    run(&mut s, "policy.set", json!({"protected": [sender], "blocked": ["@example"]}));
    let decided = run(&mut s, "policy.decide", json!({"id": id}));
    assert_eq!(decided["outcome"], json!("protected"));
}

#[test]
fn deciding_a_message_that_is_not_here_is_an_error_not_a_guess() {
    let mut s = session();
    assert!(s.run("policy.decide", &json!({"id": 999_999})).is_err());
    assert!(s.run("policy.decide", &json!({})).is_err());
}
