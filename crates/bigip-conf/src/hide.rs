// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Hides the secret values in configuration text and in the JSON of iControl
//! REST, for output that people share.
//!
//! [`crate::secrets`] is for another job: it rewrites the values that the master
//! key encrypts, and must not touch others.

use std::sync::LazyLock;

use bigip_conf_tree::tmsh;
use regex::Regex;
use serde_json::Value as Json;

use crate::view_text::kebab;

/// What stands in place of a value.
pub const HIDDEN: &str = "<REDACTED>";

/// Whether a field of a kind is for a secret, in clear text, encrypted or as a
/// hash. The names are those of `bigip_call::secret`, by the letters of the
/// tmsh, REST or binding name. An empty kind is an unknown one.
#[must_use]
pub fn is_secret(kind: &str, field: &str) -> bool {
    const ENDINGS: [&str; 7] = [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "hmac",
        "privatekey",
        "sharedkey",
    ];
    const NAMES: [&str; 23] = [
        "accesskey",
        "apiauthkey",
        "apikey",
        "authkey",
        "awssecretkey",
        "bindpw",
        "clientjwekey",
        "clientsidekey",
        "communityname",
        "controlkey",
        "cookiekey",
        "customerkey",
        "encryptionkey",
        "encryptkey",
        "hpkekey",
        "jwtrefreshtokenenckey",
        "masterkey",
        "mdmtoken",
        "restrictedkey",
        "snmpcommunity",
        "symunitkey",
        "token",
        "trapcommunity",
    ];
    let letters = field.chars().filter(|letter| !matches!(letter, '-' | '_'));
    let name: String = letters.flat_map(char::to_lowercase).collect();
    let name = name.strip_suffix("encrypted").unwrap_or(&name);
    NAMES.contains(&name)
        || ENDINGS.iter().any(|ending| name.ends_with(ending))
        || match name {
            // The community of BGP is not a secret.
            "community" => kind.is_empty() || kind.contains("snmp"),
            "key" => matches!(kind, "sys dynad key" | "sys/dynad/key"),
            "registrationkey" | "addonkeys" => matches!(kind, "sys license" | "sys/license"),
            _ => false,
        }
}

/// Whether the last word of a name sounds like a secret, for a name that
/// [`is_secret`] does not know. The value can still be a switch or the name of
/// an object, see [`Doubt::Perhaps`].
fn sounds_secret(kind: &str, field: &str) -> bool {
    const ENDINGS: [&str; 17] = [
        "community",
        "credential",
        "credentials",
        "hmac",
        "key",
        "keys",
        "pass",
        "passphrase",
        "passwd",
        "password",
        "passwords",
        "psk",
        "pw",
        "pwd",
        "secret",
        "secrets",
        "token",
    ];
    // Each of these is a switch, a public value or the name of something. The
    // reasons are in `fixtures/secrets/names.toml` of bigip-control-rs.
    const OTHERS: [&str; 18] = [
        "aws-access-key",
        "certmap-key",
        "generate-refresh-token",
        "grant-token",
        "group-key",
        "group-member-key",
        "istats-key",
        "monitoring-key",
        "persist-key",
        "prefetch-key",
        "public-key",
        "reuse-access-token",
        "reuse-refresh-token",
        "role-key",
        "server-tsig-key",
        "site-key",
        "tsig-key",
        "user-key",
    ];
    let name = field.strip_suffix("-encrypted").unwrap_or(field);
    let last = name.rsplit(['-', '_', '.']).next().unwrap_or(name);
    let is_other = match name {
        "community" => kind.starts_with("net routing") || kind == "ltm profile sip",
        "key" => matches!(kind, "gtm persist" | "ltm persistence persist-records"),
        _ => OTHERS.contains(&name),
    };
    ENDINGS.contains(&last) && !is_other
}

/// What the name of a setting says about its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Doubt {
    Public,
    /// A secret, unless the value is a switch or the full name of an object.
    Perhaps,
    Secret,
}

impl Doubt {
    fn of(kind: &str, field: &str) -> Self {
        if field.contains('/') {
            Self::Public
        } else if is_secret(kind, field) {
            Self::Secret
        } else if sounds_secret(kind, field) {
            Self::Perhaps
        } else {
            Self::Public
        }
    }

    fn hides(self, value: &str) -> bool {
        if matches!(value, "" | "none" | HIDDEN) {
            return false;
        }
        let is_name =
            || value.starts_with('/') && value[1..].contains('/') && !value.contains(['+', '=']);
        match self {
            Self::Public => false,
            Self::Perhaps => !is_switch(value) && !is_name(),
            Self::Secret => true,
        }
    }
}

fn is_switch(value: &str) -> bool {
    matches!(
        value,
        "none" | "yes" | "no" | "enabled" | "disabled" | "true" | "false" | "default" | HIDDEN
    )
}

/// Kinds whose text is code or has names that a person chose, such as the keys
/// of a data group.
const FREE_TEXT: [&str; 6] = [
    "ltm rule",
    "gtm rule",
    "ltm data-group",
    "sys icall script",
    "sys application template",
    "cli script",
];

/// Writes [`HIDDEN`] in place of each secret value and each private key in
/// configuration text, and counts them. All other text stays the same.
///
/// A value is also hidden if [`is_secret`] does not know the name of its setting
/// and the name sounds like a secret. A secret in the code of an iRule, in a data
/// group, or in a text such as the `send` of a monitor has no such name, so it
/// stays.
#[must_use]
pub fn hide_secrets(source: &str) -> (String, usize) {
    let mut out = String::with_capacity(source.len());
    let mut count = 0;
    let mut last = 0;
    // Text that is not in a stanza, such as a part of one, has no kind.
    let no_kind = |field: &str| Doubt::of("", field);
    for stanza in tmsh::stanzas(source).0 {
        if stanza.start < last {
            continue;
        }
        count += hide(&source[last..stanza.start], &no_kind, &mut out);
        last = stanza.end;
        let text = &source[stanza.start..stanza.end];
        let words = tmsh::words(&stanza.header);
        let named = words.len().min(words.len().max(3) - 1);
        let kind = words[..named].join(" ");
        if FREE_TEXT.iter().any(|free| stanza.header.starts_with(free)) {
            out.push_str(text);
            continue;
        }
        let (header, body) = text.split_at(text.find('{').unwrap_or(text.len()));
        out.push_str(header);
        let name = words.last().map_or("", String::as_str);
        let is_setting = kind == "sys db" && is_secret("", name.rsplit('.').next().unwrap_or(""));
        count += if words.len() == 1 && is_secret("", name) {
            hide_all(body, Doubt::Secret, &mut out)
        } else {
            let doubt = |field: &str| {
                if is_setting && field.ends_with("value") {
                    Doubt::Secret
                } else {
                    Doubt::of(&kind, field)
                }
            };
            hide(body, &doubt, &mut out)
        };
    }
    count += hide(&source[last..], &no_kind, &mut out);
    let (out, keys) = hide_private_keys(&out);
    (out, count + keys)
}

/// [`hide_secrets`] for the text in the braces of an object of a kind.
#[must_use]
pub fn hide_in_block(kind: &str, block: &str) -> String {
    let mut out = String::with_capacity(block.len());
    hide(block, &|field| Doubt::of(kind, field), &mut out);
    hide_private_keys(&out).0
}

/// Whether [`hide_in_block`] hides the value of this setting.
#[must_use]
pub fn is_hidden(kind: &str, field: &str, value: &str) -> bool {
    Doubt::of(kind, field).hides(value)
}

/// The objects that can hold a secret that [`hide_secrets`] does not find,
/// because it has no name: code, data groups, and the text that a monitor sends.
/// Each one has a word such as `authorization` or `token` in it.
#[must_use]
pub fn places_to_check(source: &str) -> Vec<String> {
    static HINT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)authorization|bearer|credential|passwd|password|passphrase|secret|token|api[-_ ]?key|cookie:",
        )
        .expect("a valid pattern")
    });
    let is_monitor =
        |header: &str| header.starts_with("ltm monitor") || header.starts_with("gtm monitor");
    tmsh::stanzas(source)
        .0
        .into_iter()
        .filter(|stanza| {
            if is_monitor(&stanza.header) {
                let settings = tmsh::settings(&stanza.body).into_iter();
                let mut texts =
                    settings.filter(|one| matches!(one.key.as_str(), "send" | "args" | "run"));
                texts.any(|one| HINT.is_match(&one.value))
            } else {
                FREE_TEXT.iter().any(|free| stanza.header.starts_with(free))
                    && (HINT.is_match(&stanza.header) || HINT.is_match(&stanza.body))
            }
        })
        .map(|stanza| stanza.header)
        .collect()
}

/// A secret value of an object, for a comparison. It has no `Debug`, so that the
/// value does not get into a message.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    /// The names of the blocks and of the setting, such as
    /// `cert-key-chain rsa passphrase`.
    pub path: String,
    /// The value without its quotes, or the whole text of a list.
    pub value: String,
}

/// Each value that [`hide_in_block`] hides because of its name, in order.
#[must_use]
pub fn secrets_in_block(kind: &str, block: &str) -> Vec<SecretValue> {
    let mut found = Vec::new();
    walk(
        block,
        &|field| Doubt::of(kind, field),
        &mut String::new(),
        &mut |path, value| {
            found.push(SecretValue {
                path,
                value: value.to_owned(),
            });
        },
    );
    found
}

/// Hides the secrets in the JSON that iControl REST gives for an object.
pub fn hide_in_json(kind: &str, json: &mut Json) {
    match json {
        Json::Object(fields) => {
            for (name, value) in fields {
                match Doubt::of(kind, &kebab(name)) {
                    Doubt::Public => hide_in_json(kind, value),
                    doubt => hide_json_values(value, doubt),
                }
            }
        }
        Json::Array(items) => items.iter_mut().for_each(|item| hide_in_json(kind, item)),
        Json::String(text) if text.contains("PRIVATE KEY-----") => {
            *text = hide_private_keys(text).0;
        }
        _ => {}
    }
}

fn hide_json_values(json: &mut Json, doubt: Doubt) {
    let is_hidden = match json {
        Json::Object(fields) => {
            for value in fields.values_mut() {
                hide_json_values(value, doubt);
            }
            false
        }
        Json::Array(items) => {
            for item in items {
                hide_json_values(item, doubt);
            }
            false
        }
        Json::String(text) => doubt.hides(text),
        Json::Number(_) => doubt == Doubt::Secret,
        Json::Bool(_) | Json::Null => false,
    };
    if is_hidden {
        *json = Json::String(HIDDEN.to_owned());
    }
}

/// Copies `text` without its secrets, and counts them.
fn hide(text: &str, doubt: &dyn Fn(&str) -> Doubt, out: &mut String) -> usize {
    let mut count = 0;
    walk(text, doubt, out, &mut |_, _| count += 1);
    count
}

/// Copies `text`, hides the value of each setting that `doubt` names, and gives
/// it to `found` with its path.
///
/// A value can have the name of a secret field, as in `username token`. The word
/// after it is then hidden too, because on one line only the count of the words
/// tells a name from a value.
fn walk(
    text: &str,
    doubt: &dyn Fn(&str) -> Doubt,
    out: &mut String,
    found: &mut dyn FnMut(String, &str),
) {
    let mut next = Doubt::Public;
    let mut line_is_new = true;
    let mut place = 0;
    let mut path: Vec<&str> = Vec::new();
    let mut before = "";
    while let Some(letter) = text[place..].chars().next() {
        let mut end = place + letter.len_utf8();
        match letter {
            '\n' => (next, line_is_new) = (Doubt::Public, true),
            _ if letter.is_whitespace() => {}
            '#' if line_is_new => {
                end = text[place..]
                    .find('\n')
                    .map_or(text.len(), |line| place + line);
            }
            '{' if next == Doubt::Secret || next == Doubt::Perhaps && is_list(&text[place..]) => {
                end = block_end(text, place);
                let block = &text[place..end];
                if hide_all(block, next, out) > 0 {
                    found(path_to(&path, before), block);
                }
                (next, place) = (Doubt::Public, end);
                continue;
            }
            '{' => {
                next = Doubt::Public;
                path.push(std::mem::take(&mut before));
            }
            '}' => {
                next = Doubt::Public;
                path.pop();
            }
            _ => {
                end = token_end(text, place);
                let word = unquoted(&text[place..end]);
                line_is_new = false;
                let is_secret = std::mem::replace(&mut next, doubt(word)).hides(word);
                let name = std::mem::replace(&mut before, word);
                if is_secret {
                    out.push_str(HIDDEN);
                    found(path_to(&path, name), word);
                    place = end;
                    continue;
                }
            }
        }
        out.push_str(&text[place..end]);
        place = end;
    }
}

fn path_to(blocks: &[&str], name: &str) -> String {
    let names = blocks.iter().chain([&name]).filter(|name| !name.is_empty());
    names.copied().collect::<Vec<_>>().join(" ")
}

fn unquoted(word: &str) -> &str {
    let word = word.strip_prefix('"').unwrap_or(word);
    word.strip_suffix('"').unwrap_or(word)
}

/// Copies the block of a secret field, and hides each value in it. A word that
/// starts a line with more words is the name of a setting.
fn hide_all(block: &str, doubt: Doubt, out: &mut String) -> usize {
    let mut count = 0;
    let mut place = 0;
    let mut line_is_new = false;
    while let Some(letter) = block[place..].chars().next() {
        let is_word = !(letter.is_whitespace() || matches!(letter, '{' | '}'));
        let end = if is_word {
            token_end(block, place)
        } else {
            place + letter.len_utf8()
        };
        let rest = block[end..].trim_start_matches([' ', '\t']);
        let is_name = line_is_new && !rest.is_empty() && !rest.starts_with(['\n', '\r', '}']);
        let token = &block[place..end];
        if is_word && !is_name && !is_switch(unquoted(token)) && doubt.hides(unquoted(token)) {
            out.push_str(HIDDEN);
            count += 1;
        } else {
            out.push_str(token);
        }
        line_is_new = letter == '\n' || line_is_new && !is_word;
        place = end;
    }
    count
}

/// Whether the block at the start of `text` is a list of words on one line.
fn is_list(text: &str) -> bool {
    let end = text[1..].find(['{', '}', '\n']);
    end.is_some_and(|end| text.as_bytes()[1 + end] == b'}')
}

/// The end of the word that starts at `start`: text in quotes, or up to a space
/// or a brace.
fn token_end(text: &str, start: usize) -> usize {
    let mut letters = text[start..].char_indices().peekable();
    if letters.next_if(|(_, letter)| *letter == '"').is_some() {
        while let Some((place, letter)) = letters.next() {
            match letter {
                '\\' => _ = letters.next(),
                '"' => return start + place + 1,
                _ => {}
            }
        }
        return text.len();
    }
    letters
        .find(|(_, letter)| letter.is_whitespace() || matches!(letter, '{' | '}'))
        .map_or(text.len(), |(place, _)| start + place)
}

/// The end of the block that opens at `start`.
fn block_end(text: &str, start: usize) -> usize {
    let mut depth = 0_usize;
    let mut place = start;
    while let Some(letter) = text[place..].chars().next() {
        match letter {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ if letter.is_whitespace() => {}
            _ => {
                place = token_end(text, place);
                continue;
            }
        }
        place += letter.len_utf8();
        if depth == 0 {
            return place;
        }
    }
    text.len()
}

/// A private key can stand in any field, and in code. The second form is a key
/// that is cut off.
fn hide_private_keys(text: &str) -> (String, usize) {
    static KEYS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----(?:.*?-----END [A-Z ]*PRIVATE KEY-----|[A-Za-z0-9+/=\s]*)",
        )
        .expect("a valid pattern")
    });
    let count = KEYS.find_iter(text).count();
    (KEYS.replace_all(text, HIDDEN).into_owned(), count)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each secret has the word SENTINEL. The other words stay.
    const SECRETS: &str = include_str!("../tests/fixtures/secrets.conf");

    #[test]
    fn a_quotation_mark_alone_in_code_does_not_stop_the_hiding() {
        let rule = "ltm rule /A/r {\n    # a \" here\n}\n";
        let user = "auth user u {\n    encrypted-password $6$abc\n}\n";
        for text in [format!("{rule}{user}"), format!("{rule}{user}{rule}")] {
            let (shown, count) = hide_secrets(&text);
            assert_eq!(count, 1, "{shown}");
            assert!(!shown.contains("$6$abc"), "{shown}");
        }
    }

    #[test]
    fn a_text_that_looks_like_an_object_does_not_stop_the_hiding() {
        let monitor = "ltm monitor https /A/m {\n    description \"a\n}\nltm pool /A/x { }\n\"\n    password marked-1\n}\n";
        let server = "ltm auth ldap /A/l {\n    bind-pw marked-2\n}\n";
        let (shown, count) = hide_secrets(&format!("{monitor}{server}"));
        assert_eq!(count, 2, "{shown}");
        assert!(!shown.contains("marked"), "{shown}");
    }

    #[test]
    fn each_secret_is_hidden_and_the_rest_stays() {
        let (text, count) = hide_secrets(SECRETS);
        assert!(!text.contains("SENTINEL"), "{text}");
        assert_eq!(count, 24);
        assert_eq!(hide_secrets(&text), (text.clone(), 0));
        let stays = SECRETS
            .lines()
            .filter(|line| !line.contains("SENTINEL") && !line.contains("PRIVATE KEY"));
        for line in stays {
            assert!(text.contains(line), "{line}");
        }
        for kept in [
            "username token",
            "community 65000:1",
            "password none",
            "HTTP::header value password",
            "sys db ui.system.preferences {",
        ] {
            assert!(text.contains(kept), "{kept}");
        }
    }

    #[test]
    fn a_secret_is_hidden_in_text_that_is_not_complete() {
        for text in [
            "    bind-pw SENTINEL\n",
            "auth ldap /Common/a {\n    bind-pw SENTINEL",
            "password \"SENTINEL",
            "    api-key { SENTINEL SENTINEL",
            "api-key { SENTINEL SENTINEL }",
            "x -----BEGIN RSA PRIVATE KEY-----\nSENTINEL",
        ] {
            let (hidden, count) = hide_secrets(text);
            assert!(!hidden.contains("SENTINEL"), "{hidden}");
            assert!(count > 0);
        }
    }

    #[test]
    fn a_text_without_a_name_is_a_place_to_check() {
        let text = "ltm monitor http /Shop/a {\n send \"GET / HTTP/1.1\\r\\nAuthorization: Basic eA==\"\n}\n\
                    ltm monitor http /Shop/b {\n password x\n send \"GET /\"\n}\n\
                    ltm rule /Shop/r {\n set token abc\n}\nltm rule /Shop/s {\n pool p\n}\n\
                    ltm data-group internal /Shop/api_keys {\n records { x { } }\n}\n";
        let expected = [
            "ltm monitor http /Shop/a",
            "ltm rule /Shop/r",
            "ltm data-group internal /Shop/api_keys",
        ];
        assert_eq!(places_to_check(text), expected);
        assert!(
            is_hidden("auth ldap", "bind-pw", "x") && !is_hidden("auth ldap", "bind-pw", "none")
        );
    }

    #[test]
    fn a_secret_has_a_path() {
        let block = "{\n cert-key-chain {\n rsa {\n key /Common/a.key\n passphrase \"a b\"\n }\n }\n \
                     api-key { one two }\n password none\n}";
        let found: Vec<_> = secrets_in_block("ltm profile client-ssl", block)
            .into_iter()
            .map(|one| (one.path, one.value))
            .collect();
        let expected = [
            ("cert-key-chain rsa passphrase", "a b"),
            ("api-key", "{ one two }"),
        ];
        assert_eq!(
            found,
            expected.map(|(path, value)| (path.into(), value.into()))
        );
    }

    #[test]
    fn json_of_a_device_is_hidden() {
        let mut json = serde_json::json!({
            "name": "a", "bindPw": "SENTINEL", "password": "none", "apiKey": ["SENTINEL"],
            "newToken": "SENTINEL", "caKey": "/Common/ca.key", "reuseAccessToken": "x",
            "certKeyChain": [{ "key": "/Common/a.key", "passphrase": "SENTINEL" }],
        });
        hide_in_json("auth ldap", &mut json);
        assert_eq!(
            json,
            serde_json::json!({
                "name": "a", "bindPw": HIDDEN, "password": "none", "apiKey": [HIDDEN],
                "newToken": HIDDEN, "caKey": "/Common/ca.key", "reuseAccessToken": "x",
                "certKeyChain": [{ "key": "/Common/a.key", "passphrase": HIDDEN }],
            })
        );
    }
}
