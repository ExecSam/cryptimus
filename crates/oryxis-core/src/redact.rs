//! Names in the debug log.
//!
//! The log is a plain file that outlives the lock, and people attach it to
//! public issues. A host name, a user name or an address therefore goes in
//! as a tag: the same name reads the same within one run, so the lines about
//! one host still line up, and says nothing about which host that is.

use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher as _;
use std::sync::OnceLock;

/// `name` as the log may show it, e.g. `#1f0c9a2e`. Keyed at random per
/// process, so a guessed name cannot be checked against a log. The port of a
/// `host:port` stays, beside the tag the host has everywhere else.
pub fn tag(name: impl AsRef<str>) -> String {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    let name = name.as_ref();
    if name.is_empty() {
        return "#none".to_string();
    }
    if let Some((host, port)) = name.rsplit_once(':')
        && port.parse::<u16>().is_ok()
        && (!host.contains(':') || host.starts_with('['))
    {
        return format!("{}:{port}", tag(host.trim_matches(['[', ']'])));
    }
    format!("#{:08x}", KEY.get_or_init(RandomState::new).hash_one(name) as u32)
}

/// `text` with every one of `names` standing in it as a word of its own put
/// as its [`tag`]: the net under the lines that quote somebody else's error
/// message. `names` longest first, or a name inside a longer one breaks it.
pub fn scrub<'a>(text: &'a str, names: &[String]) -> Cow<'a, str> {
    let mut text = Cow::Borrowed(text);
    for name in names.iter().filter(|n| !n.is_empty()) {
        if let Cow::Owned(scrubbed) = replace_word(&text, name) {
            text = Cow::Owned(scrubbed);
        }
    }
    text
}

fn replace_word<'a>(text: &'a str, name: &str) -> Cow<'a, str> {
    let mut out = String::new();
    let mut done = 0;
    for (at, _) in text.match_indices(name) {
        let end = at + name.len();
        let inside = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        if inside(text[..at].chars().next_back()) || inside(text[end..].chars().next()) {
            continue;
        }
        out.push_str(&text[done..at]);
        out.push_str(&tag(name));
        done = end;
    }
    if done == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[done..]);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_is_stable_and_says_nothing_of_the_name() {
        assert_eq!(tag("db01.example"), tag("db01.example"));
        assert_ne!(tag("db01.example"), tag("db02.example"));
        assert!(!tag("db01.example").contains("db01"));
        assert_eq!(tag("db01.example:22"), format!("{}:22", tag("db01.example")));
        assert_eq!(tag("[2001:db8::1]:22"), format!("{}:22", tag("2001:db8::1")));
        assert!(!tag("2001:db8::1").contains(':'));
    }

    #[test]
    fn a_scrubbed_line_keeps_its_words_and_loses_its_names() {
        let names = ["db01.example", "root", "db", ""].map(String::from);
        let line = scrub("connect db01.example:22 as root (db01.example): the db rooted", &names);
        let host = tag("db01.example");
        assert_eq!(line, format!("connect {host}:22 as {} ({host}): the {} rooted", tag("root"), tag("db")));
        assert!(matches!(scrub("nothing here", &names), Cow::Borrowed(_)));
    }
}
