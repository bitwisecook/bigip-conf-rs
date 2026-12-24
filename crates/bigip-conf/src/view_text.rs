// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Configuration text for the objects of a view.
//!
//! A saved configuration leaves out each default. REST and `all-properties`
//! state them, so a value that equals the catalogue default is left out here
//! too. The text of a live device can then be compared with a saved one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use bigip_conf_tree::objects::{keeps_backslashes, quote, quote_field};
use bigip_object::{Field, FieldState, Form, Object, Schema, Value, View};
use serde_json::Value as Json;

/// The text of the objects of a view, and the fields that it leaves out.
#[derive(Debug, Default)]
pub struct ViewText {
    /// One stanza for each object, as in a file that BIG-IP saves.
    pub text: String,
    /// `kind field` for each setting that the source gave in a form that is
    /// not enough to write it, and `kind` for an object of which the view does
    /// not hold the fields.
    pub left_out: BTreeSet<String>,
}

/// Writes the objects that `wanted` accepts, in the order of the view.
///
/// REST also gives fields that the catalogue does not describe, and some are
/// not settings, such as `generation`. `is_setting` gets the tmsh kind and the
/// field, and tells which ones to write.
#[must_use]
pub fn view_text(
    view: &View,
    wanted: impl Fn(Object<'_>) -> bool,
    is_setting: impl Fn(&str, &str) -> bool,
) -> ViewText {
    let mut writer = Writer {
        out: ViewText::default(),
        partitions: partitions(view),
        is_setting: &is_setting,
    };
    let objects = view.objects().filter(|object| object.parent().is_none());
    for object in objects.filter(|object| wanted(*object)) {
        writer.object(object, view.schema());
    }
    writer.out
}

struct Writer<'a> {
    out: ViewText,
    partitions: BTreeSet<String>,
    is_setting: &'a dyn Fn(&str, &str) -> bool,
}

impl Writer<'_> {
    fn object(&mut self, object: Object<'_>, schema: &Schema) {
        let code = schema
            .get(object.kind())
            .and_then(|kind| kind.code.as_ref());
        let _ = write!(self.out.text, "{}", object.kind());
        if let Some(name) = object.name() {
            let _ = write!(self.out.text, " {}", quote(name));
        }
        self.out.text.push_str(" {\n");
        if code.is_some() {
            if let FieldState::Known { value, .. } = object.field("code") {
                let _ = writeln!(self.out.text, "{value}");
            }
        } else {
            self.fields(object, schema, 1);
        }
        self.out.text.push_str("}\n");
    }

    fn fields(&mut self, object: Object<'_>, schema: &Schema, depth: usize) {
        let Some(observation) = object.observation() else {
            self.out.left_out.insert(object.kind().to_string());
            return;
        };
        let pad = "    ".repeat(depth);
        let known = schema.get(object.kind());
        let translation = ["source-address-translation", "sourceAddressTranslation"]
            .iter()
            .any(|name| observation.fields.contains_key(*name));
        // The adaptor reads `source-address-translation` as `snat` and `snatpool`
        // too. The partition is in the name, and text has no such setting.
        let not_text = |name: &str| match name {
            "snat" => object.kind().as_str() == "ltm virtual",
            "snatpool" => translation,
            _ => name == "tm-partition",
        };
        let mut blocks: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let fields = observation.fields.iter();
        for (name, state) in fields.filter(|(name, _)| !not_text(name)) {
            let field = known.and_then(|kind| kind.get(name));
            let from_rest_source = &*observation.provenance.source == "rest";
            let line = match (state, field) {
                (FieldState::Known { value, .. }, Some(field)) => self.stated(object, field, value),
                (FieldState::Opaque(text), Some(field))
                    if from_rest_source && let Some(text) = tmsh_text(text, depth) =>
                {
                    (text != "{ }").then(|| format!("{} {text}", field.tmsh))
                }
                (FieldState::Opaque(text), _) if from_rest_source => {
                    let line = self.undescribed(object, name, text, depth);
                    if let Err(left_out) = &line {
                        self.out.left_out.extend(left_out.clone());
                    }
                    line.ok()
                }
                (FieldState::Opaque(text), _) if text.trim() != "none" => {
                    Some(format!("{name} {}", rooted(text, &self.partitions)))
                }
                _ => None,
            };
            // The catalogue gives a setting in a block as `block.setting`.
            let block = field.and_then(|field| field.tmsh.split_once('.'));
            match (line, block) {
                (Some(line), Some((block, _))) => {
                    let line = line[block.len() + 1..].to_owned();
                    blocks.entry(block).or_default().push(line);
                }
                (Some(line), None) => {
                    let _ = writeln!(self.out.text, "{pad}{line}");
                }
                (None, _) => {}
            }
        }
        for (block, lines) in blocks {
            let _ = writeln!(self.out.text, "{pad}{block} {{");
            for line in lines {
                let _ = writeln!(self.out.text, "{pad}    {line}");
            }
            let _ = writeln!(self.out.text, "{pad}}}");
        }
        let parts = known.into_iter().flat_map(|kind| &kind.fields);
        for field in parts {
            let Form::Parts(kind) = &field.form else {
                continue;
            };
            let mut parts = object.parts().filter(|part| part.kind() == kind).peekable();
            if parts.peek().is_none() {
                continue;
            }
            let _ = writeln!(self.out.text, "{pad}{} {{", field.tmsh);
            for part in parts {
                let name = quote(part.name().unwrap_or_default());
                let _ = writeln!(self.out.text, "{pad}    {name} {{");
                self.fields(part, schema, depth + 2);
                let _ = writeln!(self.out.text, "{pad}    }}");
            }
            let _ = writeln!(self.out.text, "{pad}}}");
        }
    }

    /// The line of a field that the catalogue describes. `None` for a default, and
    /// for a field that a saved configuration does not have.
    fn stated(&self, object: Object<'_>, field: &Field, value: &Value) -> Option<String> {
        if is_state(object, &field.name) {
            return state(&field.name, &value.to_string());
        }
        let default = field.omitted.as_ref().map(|text| field.form.read(text));
        // The device calculates the node of a pool member from its name.
        let from_name = object.parent().is_some() && &*field.name == "node";
        if field.device || from_name || default.as_ref() == Some(value) {
            return None;
        }
        let name = &field.tmsh;
        let value = match (&field.form, value) {
            (Form::Parts(_), _) => return None,
            (Form::Flag, Value::Flag(true)) => return Some(name.to_string()),
            (Form::Flag, Value::Flag(false)) => {
                return field.opposite.as_ref().map(|(tmsh, _)| tmsh.to_string());
            }
            (_, Value::List(items)) if items.is_empty() => return None,
            (_, Value::List(items)) => {
                let items = items
                    .iter()
                    .map(|item| quote(&item.to_string()).into_owned());
                format!("{{ {} }}", items.collect::<Vec<_>>().join(" "))
            }
            (Form::Endpoint(_), Value::Endpoint(endpoint)) => {
                let folder = object.links_at(&field.name).into_iter().find_map(|link| {
                    let name = match link.target {
                        Ok(target) => target.name().map(str::to_owned),
                        Err(missing) => missing.target.map(String::from),
                    };
                    name?.rsplit_once('/').map(|(folder, _)| folder.to_owned())
                });
                match folder {
                    Some(folder) => format!("{folder}/{endpoint}"),
                    None => endpoint.to_string(),
                }
            }
            (Form::Monitors(_), value) => value.to_string(),
            (_, Value::Text(text)) if text.starts_with('{') && text.ends_with('}') => {
                rooted(text, &self.partitions)
            }
            // The catalogue has some links as text, so the adaptor leaves the path
            // that tmsh wrote. A description is not a path.
            (Form::Text, Value::Text(text))
                if &*field.name != "description"
                    && !keeps_backslashes(object.kind().as_str(), name)
                    && !text.contains(char::is_whitespace) =>
            {
                quote(&rooted(text, &self.partitions)).into_owned()
            }
            (_, value) => {
                quote_field(object.kind().as_str(), name, &value.to_string()).into_owned()
            }
        };
        Some(format!("{name} {value}"))
    }

    /// The line of a REST field that the catalogue does not describe. The error has
    /// the field if it is a setting and the text is not enough to write it.
    fn undescribed(
        &self,
        object: Object<'_>,
        rest: &str,
        text: &str,
        depth: usize,
    ) -> Result<String, Option<String>> {
        let name = kebab(rest.strip_suffix("Reference").unwrap_or(rest));
        if is_state(object, &name) {
            return state(&name, text).ok_or(None);
        }
        if let Some(block) = tmsh_text(text, depth) {
            let words: Vec<_> = block.split_whitespace().collect();
            // REST states these also for an object that does not use them.
            let unused = match name.as_str() {
                "fqdn" => !words.contains(&"name"),
                "source-address-translation" => words == ["{", "type", "none", "}"],
                _ => words == ["{", "}"],
            };
            return if unused {
                Err(None)
            } else {
                Ok(format!("{name} {block}"))
            };
        }
        let mut lines = text.lines();
        match (lines.next(), lines.next()) {
            // An empty subcollection has only its flag.
            (Some("true"), None) if rest.ends_with("Reference") => Err(None),
            (Some(value), None) if self.is_setting(object, &name) => {
                Ok(format!("{name} {}", quote(value)))
            }
            _ => Err(self
                .is_setting(object, &name)
                .then(|| format!("{} {name}", object.kind()))),
        }
    }

    fn is_setting(&self, object: Object<'_>, field: &str) -> bool {
        (self.is_setting)(object.kind().as_str(), field)
    }
}

/// Whether the field is the state of a node or a pool member.
fn is_state(object: Object<'_>, field: &str) -> bool {
    ["ltm node", "ltm pool members"].contains(&object.kind().as_str())
        && ["session", "state"].contains(&field)
}

/// The line of a state. Only a user disables a member or forces it offline. Any
/// other value is the default, or what the monitors found.
fn state(field: &str, value: &str) -> Option<String> {
    ["user-disabled", "user-down"]
        .contains(&value)
        .then(|| format!("{field} {value}"))
}

/// The partitions of a view. tmsh writes a path of one relative to `/`.
#[must_use]
pub fn partitions(view: &View) -> BTreeSet<String> {
    view.objects()
        .filter_map(Object::partition)
        .chain(["Common"])
        .map(str::to_owned)
        .collect()
}

/// Text of tmsh with a `/` before each path that is relative to `/`, such as
/// `Common/http`. See [`partitions`].
#[must_use]
pub fn rooted(text: &str, partitions: &BTreeSet<String>) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(char::is_whitespace) {
        let relative = word
            .split_once('/')
            .is_some_and(|(first, _)| partitions.contains(first));
        if relative {
            out.push('/');
        }
        out.push_str(word);
    }
    out
}

/// A REST list or object as tmsh writes it. The adaptor keeps its JSON if the
/// catalogue does not describe it. `depth` is the indent of the field. `None`
/// for other text.
#[must_use]
pub fn tmsh_text(json: &str, depth: usize) -> Option<String> {
    let json: Json = serde_json::from_str(json).ok()?;
    (json.is_array() || json.is_object()).then(|| tmsh_value(&json, depth))
}

fn tmsh_value(json: &Json, depth: usize) -> String {
    match json {
        Json::Null => "none".to_owned(),
        Json::String(text) => quote(text).into_owned(),
        Json::Bool(_) | Json::Number(_) => json.to_string(),
        Json::Array(items) if items.iter().any(Json::is_object) => {
            let entries = items.iter().map(|item| tmsh_entry(item, depth + 1));
            lines_in_braces(&entries.collect::<Vec<_>>(), depth)
        }
        Json::Array(items) if items.is_empty() => "{ }".to_owned(),
        Json::Array(items) => {
            let items: Vec<_> = items.iter().map(|item| tmsh_value(item, depth)).collect();
            format!("{{ {} }}", items.join(" "))
        }
        Json::Object(fields) => match fields.get("items") {
            Some(items)
                if fields
                    .keys()
                    .all(|key| key == "items" || key == SUBCOLLECTION) =>
            {
                tmsh_value(items, depth)
            }
            _ => lines_in_braces(&tmsh_settings(fields, &[], depth + 1), depth),
        },
    }
}

/// Each setting has its own line, as in a file that BIG-IP saves.
fn lines_in_braces(lines: &[String], depth: usize) -> String {
    if lines.is_empty() {
        return "{ }".to_owned();
    }
    let end = format!("\n{}", "    ".repeat(depth));
    let start = format!("{end}    ");
    format!("{{{start}{}{end}}}", lines.join(&start))
}

const SUBCOLLECTION: &str = "isSubcollection";

/// The fields that make the name of an entry, and its count of changes.
const IDENTITY: &[&str] = &["name", "partition", "subPath", "fullPath", "generation"];

/// An entry of a list. One with a name has the name before its settings.
fn tmsh_entry(json: &Json, depth: usize) -> String {
    let word = |name: &str| json.get(name).and_then(Json::as_str);
    let (Json::Object(fields), Some(name)) = (json, word("name")) else {
        return tmsh_value(json, depth);
    };
    let path = match (word("fullPath"), word("partition"), word("subPath")) {
        (Some(path), ..) => path.to_owned(),
        (None, Some(partition), Some(folder)) => format!("/{partition}/{folder}/{name}"),
        (None, Some(partition), None) => format!("/{partition}/{name}"),
        (None, None, _) => name.to_owned(),
    };
    let settings = lines_in_braces(&tmsh_settings(fields, IDENTITY, depth + 1), depth);
    format!("{} {settings}", quote(&path))
}

/// The settings in the order of their tmsh names, as tmsh lists them.
fn tmsh_settings(
    fields: &serde_json::Map<String, Json>,
    without: &[&str],
    depth: usize,
) -> Vec<String> {
    let mut settings: Vec<_> = fields
        .iter()
        .filter(|(name, _)| !without.contains(&name.as_str()) && *name != SUBCOLLECTION)
        .filter_map(|(name, value)| tmsh_setting(name, value, depth))
        .collect();
    settings.sort();
    settings
}

/// `None` for a keyword that is off, and for a link to another reply.
fn tmsh_setting(rest: &str, value: &Json, depth: usize) -> Option<String> {
    let reference = rest.strip_suffix("Reference");
    if reference.is_some() && value.get("items").is_none() {
        return None;
    }
    let name = kebab(reference.unwrap_or(rest));
    // REST has `tmName` where `name` has another meaning.
    let name = name.strip_prefix("tm-").unwrap_or(&name);
    match value {
        Json::Bool(on) => on.then(|| name.to_owned()),
        // The default side of a profile, which tmsh leaves out.
        Json::String(side) if name == "context" && side == "all" => None,
        value => Some(format!("{name} {}", tmsh_value(value, depth))),
    }
}

/// The tmsh name of a REST field.
#[must_use]
pub fn kebab(rest: &str) -> String {
    let mut out = String::with_capacity(rest.len() + 4);
    for letter in rest.chars() {
        if letter.is_ascii_uppercase() {
            out.push('-');
        }
        out.push(letter.to_ascii_lowercase());
    }
    out
}

#[cfg(test)]
mod tests {
    use bigip_conf_tree::ltm;
    use bigip_conf_tree::objects::read_objects;
    use bigip_object::{Coverage, Input, ObjectRef, Observation, Origin, Provenance};

    use super::*;

    /// A view of one object that `source` gave, with each field as its state.
    fn view(source: &str, kind: &str, name: &str, fields: &[(&str, FieldState)]) -> View {
        let provenance = Provenance {
            source: source.into(),
            revision: None,
            complete: true,
        };
        let mut seen = Observation::present("lab", ObjectRef::new(kind, name), provenance);
        let fields = fields.iter().cloned();
        seen.fields = fields.map(|(name, state)| (name.into(), state)).collect();
        let inputs = vec![Input::new(kind, name)];
        View::build("lab", &ltm::schema(), Coverage::Everything, inputs)
            .unwrap()
            .observed([seen])
    }

    fn opaque(text: &str) -> FieldState {
        FieldState::Opaque(text.into())
    }

    fn known(value: Value) -> FieldState {
        FieldState::Known {
            value,
            origin: Origin::Explicit,
        }
    }

    fn write(view: &View) -> ViewText {
        view_text(view, |_| true, |_, field| field != "generation")
    }

    #[test]
    fn the_text_reads_back_as_the_same_object() {
        let description = "a \"b\" {c} \\d; e";
        let fields = [
            ("description", known(Value::Text(description.into()))),
            ("newList", opaque(r#"["one", "two words"]"#)),
            (
                "newBlock",
                opaque(r#"{"someName": "x", "on": true, "off": false}"#),
            ),
            ("generation", opaque("42")),
        ];
        let written = write(&view("rest", "ltm pool", "/Shop/p", &fields));
        assert_eq!(
            written.text,
            "ltm pool /Shop/p {\n    description \"a \\\"b\\\" {c} \\d; e\"\n    \
             new-block {\n        on\n        some-name x\n    }\n    \
             new-list { one \"two words\" }\n}\n"
        );
        assert!(written.left_out.is_empty(), "{:?}", written.left_out);
        let read = read_objects(&written.text, "/Common", &ltm::schema());
        assert!(read.complete);
        assert_eq!(
            read.inputs[0].words.get("description").map(|word| &**word),
            Some(description)
        );
    }

    #[test]
    fn a_path_of_tmsh_becomes_full() {
        let fields = [("rules-of-new-kind", opaque("{ Shop/a Common/b x/y }"))];
        let written = write(&view("tmsh", "ltm pool", "/Shop/p", &fields));
        assert_eq!(
            written.text,
            "ltm pool /Shop/p {\n    rules-of-new-kind { /Shop/a /Common/b x/y }\n}\n"
        );
    }

    #[test]
    fn only_the_wanted_objects_are_written() {
        let view = view("rest", "ltm pool", "/Shop/p", &[]);
        let written = view_text(
            &view,
            |object| object.name() != Some("/Shop/p"),
            |_, _| true,
        );
        assert_eq!(written.text, "");
    }

    #[test]
    fn what_cannot_be_written_is_named() {
        let fields = [("newText", opaque("first\nsecond"))];
        let written = write(&view("rest", "ltm pool", "/Shop/p", &fields));
        assert_eq!(written.text, "ltm pool /Shop/p {\n}\n");
        assert_eq!(written.left_out, ["ltm pool new-text".to_owned()].into());

        let inputs = vec![Input::new("ltm pool", "/Shop/p")];
        let bare = View::build("lab", &ltm::schema(), Coverage::Everything, inputs).unwrap();
        assert_eq!(write(&bare).left_out, ["ltm pool".to_owned()].into());
    }
}
