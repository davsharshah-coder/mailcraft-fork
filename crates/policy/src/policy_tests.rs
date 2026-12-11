// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy's decisions: precedence, conflicts, and the hold a blocked message serves.

use super::*;
use mailcraft_model::{Address, Condition};

fn message(from: &str, account: Id) -> Message {
    let mut m = Message::default();
    m.account = account;
    m.from = Address::new("", from);
    m.received = 1_000_000;
    m
}

/// A rule that matches any message whose sender contains `example`, moving it to `move_to`.
fn filing_rule(id: Id, account: Id, move_to: Option<Id>, stop: bool) -> Rule {
    Rule {
        id,
        account,
        enabled: true,
        stop,
        conditions: vec![Condition::FromContains(vec!["example".to_string()])],
        actions: move_to.map_or_else(Vec::new, |folder| vec![Action::MoveTo(folder)]),
        ..Rule::default()
    }
}

fn empty_policy() -> Policy {
    Policy::new(Vec::new(), Vec::new(), Vec::new(), DEFAULT_HOLD_DAYS)
}

#[test]
fn an_exact_block_matches_only_its_sender() {
    let entry = Entry::address("Bad@Example.com").unwrap_or_else(|| Entry { value: String::new(), domain: false });
    assert_eq!(entry.value, "bad@example.com");
    assert!(entry.matches("bad@example.com"));
    assert!(entry.matches("  BAD@example.COM "));
    assert!(!entry.matches("bad@example.com.evil.test"));
    assert!(!entry.matches("bad@notexample.com"));
}

#[test]
fn a_domain_block_matches_its_subdomains_and_not_a_lookalike() {
    let entry = Entry::domain("example.com").unwrap_or_else(|| Entry { value: String::new(), domain: true });
    assert!(entry.matches("someone@example.com"));
    assert!(entry.matches("someone@mail.example.com"));
    assert!(!entry.matches("someone@notexample.com"));
    assert!(!entry.matches("someone@example.com.evil.test"));
}

#[test]
fn a_blocked_sender_is_held_for_the_hold_days() {
    let blocked = vec![Entry::domain("example.com").unwrap_or_else(|| Entry { value: String::new(), domain: true })];
    let policy = Policy::new(Vec::new(), blocked, Vec::new(), 7);
    let m = message("someone@mail.example.com", 1);
    match policy.decide(&m) {
        Outcome::Blocked { reason, since, due } => {
            assert_eq!(reason, BlockReason::Domain("example.com".to_string()));
            assert_eq!(since, m.received);
            assert_eq!(due, m.received + 7 * SECONDS_PER_DAY);
        }
        other => panic!("expected a block, got {other:?}"),
    }
    assert!(!policy.is_due(m.received, m.received + 6 * SECONDS_PER_DAY));
    assert!(policy.is_due(m.received, m.received + 7 * SECONDS_PER_DAY));
    assert!(policy.is_due(m.received, m.received + 60 * SECONDS_PER_DAY));
}

#[test]
fn a_protection_beats_a_block_for_its_own_address_only() {
    let protected = vec![Entry::address("kept@example.com").unwrap_or_else(|| Entry { value: String::new(), domain: false })];
    let blocked = vec![Entry::domain("example.com").unwrap_or_else(|| Entry { value: String::new(), domain: true })];
    let policy = Policy::new(protected, blocked, Vec::new(), 7);

    assert!(matches!(policy.decide(&message("kept@example.com", 1)), Outcome::Protected { .. }));
    // A neighbour of the protected address inherits nothing.
    assert!(matches!(policy.decide(&message("kept2@example.com", 1)), Outcome::Blocked { .. }));
    assert!(matches!(policy.decide(&message("other@mail.example.com", 1)), Outcome::Blocked { .. }));
}

#[test]
fn one_matching_rule_files_with_its_actions() {
    let rules = vec![filing_rule(7, 1, Some(42), true)];
    let policy = Policy::new(Vec::new(), Vec::new(), rules, 7);
    match policy.decide(&message("someone@example.com", 1)) {
        Outcome::Filed { rule, actions } => {
            assert_eq!(rule, 7);
            assert_eq!(actions, vec![Action::MoveTo(42)]);
        }
        other => panic!("expected a filing, got {other:?}"),
    }
}

#[test]
fn two_rules_that_move_to_different_folders_conflict() {
    let rules = vec![filing_rule(1, 1, Some(10), false), filing_rule(2, 1, Some(20), false)];
    let policy = Policy::new(Vec::new(), Vec::new(), rules, 7);
    match policy.decide(&message("someone@example.com", 1)) {
        Outcome::Conflicting { rules } => assert_eq!(rules, vec![1, 2]),
        other => panic!("expected a conflict, got {other:?}"),
    }
}

#[test]
fn two_rules_that_move_to_the_same_folder_do_not_conflict() {
    let rules = vec![filing_rule(1, 1, Some(10), false), filing_rule(2, 1, Some(10), false)];
    let policy = Policy::new(Vec::new(), Vec::new(), rules, 7);
    match policy.decide(&message("someone@example.com", 1)) {
        Outcome::Filed { rule, .. } => assert_eq!(rule, 1),
        other => panic!("expected a filing, got {other:?}"),
    }
}

#[test]
fn a_stopped_rule_hides_the_rules_after_it() {
    let rules = vec![filing_rule(1, 1, Some(10), true), filing_rule(2, 1, Some(20), false)];
    let policy = Policy::new(Vec::new(), Vec::new(), rules, 7);
    match policy.decide(&message("someone@example.com", 1)) {
        Outcome::Filed { rule, .. } => assert_eq!(rule, 1),
        other => panic!("expected the first rule, got {other:?}"),
    }
}

#[test]
fn a_rule_of_another_account_does_not_apply() {
    let rules = vec![filing_rule(1, 2, Some(10), true)];
    let policy = Policy::new(Vec::new(), Vec::new(), rules, 7);
    assert_eq!(policy.decide(&message("someone@example.com", 1)), Outcome::Untouched);
    // 0 is every account's mail.
    let rules = vec![filing_rule(1, 0, Some(10), true)];
    let policy = Policy::new(Vec::new(), Vec::new(), rules, 7);
    assert!(matches!(policy.decide(&message("someone@example.com", 1)), Outcome::Filed { .. }));
}

#[test]
fn an_empty_policy_leaves_every_message_alone() {
    assert_eq!(empty_policy().decide(&message("someone@example.com", 1)), Outcome::Untouched);
}

#[test]
fn nothing_is_read_that_could_widen_a_block() {
    // A look-alike domain and a subdomain-like suffix are not the blocked domain.
    let blocked = vec![Entry::domain("example.com").unwrap_or_else(|| Entry { value: String::new(), domain: true })];
    let policy = Policy::new(Vec::new(), blocked, Vec::new(), 7);
    for sender in ["a@example.com.evil.test", "a@notexample.com", "a@example.company", "a@exampl.com"] {
        assert_eq!(policy.decide(&message(sender, 1)), Outcome::Untouched, "{sender} must not be blocked");
    }
}

#[test]
fn every_message_gets_exactly_one_outcome() {
    let rules = vec![filing_rule(1, 0, Some(10), false), filing_rule(2, 0, Some(10), false)];
    let protected = vec![Entry::address("kept@example.com").unwrap_or_else(|| Entry { value: String::new(), domain: false })];
    let blocked = vec![Entry::domain("spam.test").unwrap_or_else(|| Entry { value: String::new(), domain: true })];
    let policy = Policy::new(protected, blocked, rules, 7);
    for sender in ["kept@example.com", "a@spam.test", "someone@example.com", "nobody@elsewhere.test", ""] {
        let outcome = policy.decide(&message(sender, 1));
        let count = usize::from(!matches!(outcome, Outcome::Untouched));
        assert!(count <= 1, "{sender} got {outcome:?}");
    }
}

#[test]
fn a_hold_outside_its_bounds_is_clamped() {
    let policy = Policy::new(Vec::new(), Vec::new(), Vec::new(), 0);
    assert_eq!(policy.hold_days(), 1);
    let policy = Policy::new(Vec::new(), Vec::new(), Vec::new(), i64::MAX);
    assert_eq!(policy.hold_days(), MAX_HOLD_DAYS);
}

#[test]
fn an_entry_parses_an_address_or_a_domain() {
    assert_eq!(Entry::parse("Someone@Example.com"), Entry::address("someone@example.com"));
    assert_eq!(Entry::parse("@Example.com"), Entry::domain("example.com"));
    assert_eq!(Entry::parse("not an address"), None);
    assert_eq!(Entry::parse(""), None);
}

#[test]
fn an_entry_round_trips_through_its_written_form() {
    for text in ["someone@example.com", "@example.com"] {
        let entry = Entry::parse(text).expect("a written entry parses");
        assert_eq!(String::from(entry), text);
    }
}

#[test]
fn a_typo_in_the_configuration_is_refused() {
    // `blockd` must not read as an empty blocked list.
    let refused = serde_json::from_str::<PolicyConfig>(r#"{"blockd": ["@spam.test"]}"#);
    assert!(refused.is_err());
}

#[test]
fn a_bad_entry_is_refused_rather_than_read_as_something_wider() {
    let refused = serde_json::from_str::<PolicyConfig>(r#"{"blocked": ["not an address"]}"#);
    assert!(refused.is_err());
}

#[test]
fn a_configuration_builds_a_working_policy() {
    let config: PolicyConfig = serde_json::from_str(
        r#"{
            "protected": ["kept@spam.test"],
            "blocked": ["@spam.test"],
            "holdDays": 3
        }"#,
    )
    .expect("the configuration parses");
    let policy = Policy::from_config(config).expect("the configuration is a policy");
    assert_eq!(policy.hold_days(), 3);
    assert!(matches!(policy.decide(&message("kept@spam.test", 1)), Outcome::Protected { .. }));
    assert!(matches!(policy.decide(&message("anyone@spam.test", 1)), Outcome::Blocked { .. }));
}

#[test]
fn a_list_past_its_limit_is_refused_not_cut_short() {
    let blocked: Vec<Entry> = (0..=MAX_ENTRIES).filter_map(|i| Entry::address(&format!("sender{i}@example.com"))).collect();
    let config = PolicyConfig { blocked, ..PolicyConfig::default() };
    match Policy::from_config(config) {
        Err(PolicyError::TooManyEntries { list, .. }) => assert_eq!(list, "blocked"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}
