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
use bigip_object::{Field, FieldState, Form, Object, Origin, Schema, Value, View};
use serde_json::Value as Json;
use tcl_registry::bigip::{ValueKind, default_registry};

/// The text of the objects of a view, and the fields that it leaves out.
#[derive(Debug, Default)]
pub struct ViewText {
    /// One stanza for each object, as in a file that BIG-IP saves.
    pub text: String,
    /// `kind field` for each setting, and each other field with a name in its
    /// text, that the source gave in a form that is not enough to write it, and `kind` for an object of which the view does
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
    write(view, wanted, &is_setting, false)
}

/// As [`view_text`], with every value that the source gave: also each default,
/// each empty value, and each REST field that the catalogue does not describe.
/// It is for a comparison, which must not lose a setting.
#[must_use]
pub fn full_text(view: &View, wanted: impl Fn(Object<'_>) -> bool) -> ViewText {
    write(view, wanted, &|_, _| true, true)
}

fn write(
    view: &View,
    wanted: impl Fn(Object<'_>) -> bool,
    is_setting: &dyn Fn(&str, &str) -> bool,
    full: bool,
) -> ViewText {
    let mut writer = Writer {
        out: ViewText::default(),
        partitions: partitions(view),
        is_setting,
        full,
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
    /// Whether to write defaults and empty values too.
    full: bool,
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
        let mut written = BTreeSet::new();
        let fields = observation.fields.iter();
        for (name, state) in fields.filter(|(name, _)| !not_text(name)) {
            let field = known.and_then(|kind| kind.get(name));
            let from_rest_source = &*observation.provenance.source == "rest";
            let line = match (state, field) {
                // The source did not give this one.
                (
                    FieldState::Known {
                        origin: Origin::Default { .. },
                        ..
                    },
                    _,
                ) if self.full => None,
                (FieldState::Known { value, .. }, Some(field)) => self.stated(object, field, value),
                (FieldState::Opaque(text), Some(field))
                    if from_rest_source && let Some(text) = tmsh_text(text, depth) =>
                {
                    let text = if self.full && text == "{ }" {
                        "none"
                    } else {
                        &*text
                    };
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
                    let setting = line.split(' ').next().unwrap_or_default();
                    written.insert(setting.to_owned());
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
        self.parts(object, &written, schema, depth);
    }

    /// The lists of parts, without the ones that a field has written.
    fn parts(
        &mut self,
        object: Object<'_>,
        written: &BTreeSet<String>,
        schema: &Schema,
        depth: usize,
    ) {
        let Some(observation) = object.observation() else {
            return;
        };
        let pad = "    ".repeat(depth);
        let known = schema.get(object.kind());
        // The catalogue has a field for some lists of parts. The key of a part of
        // another list starts with the name of the list.
        let mut lists: Vec<(&str, Vec<Object<'_>>)> = Vec::new();
        for field in known.into_iter().flat_map(|kind| &kind.fields) {
            if let Form::Parts(kind) = &field.form {
                let parts = object.parts().filter(|part| part.kind() == kind);
                lists.push((&field.tmsh, parts.collect()));
            }
        }
        for (key, part) in &observation.parts {
            let is_written = |(_, parts): &(&str, Vec<Object<'_>>)| {
                parts.iter().any(|one| *one.reference() == part.key)
            };
            let list = key.split_once('/').map_or("", |(list, _)| list);
            if list.is_empty() || written.contains(list) || lists.iter().any(is_written) {
                continue;
            }
            let Some(part) = object.parts().find(|one| *one.reference() == part.key) else {
                continue;
            };
            match lists.iter_mut().find(|(name, _)| *name == list) {
                Some((_, parts)) => parts.push(part),
                None => lists.push((list, vec![part])),
            }
        }
        for (list, parts) in lists.into_iter().filter(|(_, parts)| !parts.is_empty()) {
            let _ = writeln!(self.out.text, "{pad}{list} {{");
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
        let is_default = !self.full && default.as_ref() == Some(value);
        if field.device || from_name || is_default {
            return None;
        }
        let name = &field.tmsh;
        let value = match (&field.form, value) {
            (Form::Parts(_), _) => return None,
            (Form::Flag, Value::Flag(true)) => return Some(name.to_string()),
            (Form::Flag, Value::Flag(false)) => {
                return field.opposite.as_ref().map(|(tmsh, _)| tmsh.to_string());
            }
            (_, Value::List(items)) if items.is_empty() => {
                return self.full.then(|| format!("{name} none"));
            }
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
        // The variables of an external monitor. Their names are not field names.
        if rest == "apiRawValues" {
            return raw_values(text, depth).ok_or(None);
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
        let lines: Vec<_> = text.lines().collect();
        // A name shows a use of an object, which `cleanup` must see, so it is
        // written for each field.
        let is_name = |line: &&str| line.starts_with('/') && !line.contains(char::is_whitespace);
        if !lines.is_empty() && lines.iter().all(is_name) {
            let list = undescribed_list(object.kind().as_str(), &name, text);
            return Ok(match (list, lines.as_slice()) {
                (Some(list), _) => format!("{name} {list}"),
                (None, [one]) => format!("{name} {one}"),
                (None, _) => format!("{name} {{ {} }}", lines.join(" ")),
            });
        }
        let left_out = || Err(Some(format!("{} {name}", object.kind())));
        if !self.is_setting(object, &name) {
            let has_name = text.split_whitespace().any(|word| word.starts_with('/'));
            return if has_name { left_out() } else { Err(None) };
        }
        if let Some(list) = undescribed_list(object.kind().as_str(), &name, text) {
            return Ok(format!("{name} {list}"));
        }
        match lines.as_slice() {
            // An empty subcollection has only its flag.
            ["true"] if rest.ends_with("Reference") => Err(None),
            [value] => Ok(format!("{name} {}", quote(value))),
            _ => left_out(),
        }
    }

    fn is_setting(&self, object: Object<'_>, field: &str) -> bool {
        (self.is_setting)(object.kind().as_str(), field)
    }
}

/// The settings that REST has only as text, such as `userDefined NAME`. A value
/// has the escapes of tmsh, so it needs only the quotation marks.
fn raw_values(json: &str, depth: usize) -> Option<String> {
    let Ok(Json::Object(fields)) = serde_json::from_str(json) else {
        return None;
    };
    let lines = fields.iter().map(|(rest, value)| {
        let (field, name) = rest.split_once(' ').unwrap_or((rest, ""));
        let name = if name.is_empty() {
            String::new()
        } else {
            format!(" {}", quote(name))
        };
        let value = match value {
            Json::String(text) => format!("\"{text}\""),
            other => tmsh_value(other, depth),
        };
        format!("{}{name} {value}", kebab(field))
    });
    let lines: Vec<_> = lines.collect();
    (!lines.is_empty()).then(|| lines.join(&format!("\n{}", "    ".repeat(depth))))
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
        // The folder `/` is in no partition.
        .filter(|partition| !partition.is_empty())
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

/// A REST list that the catalogue of the view does not describe, as tmsh writes
/// it. The view holds one item on each line, as it does a text of several lines,
/// so the registry tells which of the two it is. None if it does not.
#[must_use]
pub fn undescribed_list(kind: &str, name: &str, text: &str) -> Option<String> {
    let (module, object_type) = kind.split_once(' ')?;
    let spec = default_registry().get_by_header(module, object_type)?;
    let property = spec.properties.iter().find(|known| known.name == name)?;
    let is_list = match property.value_type {
        // `true` is the flag of an empty subcollection.
        ValueKind::List => !matches!(text, "" | "none" | "true") && !text.starts_with(['{', '[']),
        ValueKind::String => false,
        _ => text.lines().nth(1).is_some(),
    };
    is_list.then(|| {
        let items: Vec<_> = text.lines().map(quote).collect();
        format!("{{ {} }}", items.join(" "))
    })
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
        // `useHttp_503OnError` is `use-http-503-on-error`.
        if letter == '_' || letter.is_ascii_uppercase() {
            out.push('-');
        }
        if letter != '_' {
            out.push(letter.to_ascii_lowercase());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use bigip_conf_tree::ltm;
    use bigip_conf_tree::objects::{read_objects, read_view};
    use bigip_object::{Coverage, Input, ObjectRef, Observation, Provenance};

    use super::*;
    use crate::cleanup::compute_cleanup;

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

    /// One word shows no list, and two lines can be one text.
    #[test]
    fn the_registry_tells_a_rest_list_from_a_text() {
        let list = |name, text| undescribed_list("ltm profile client-ssl", name, text);
        let extensions = "cert-extension-includes";
        let two = "basic-constraints\nsubject-alternative-name";
        assert_eq!(
            list(extensions, two).as_deref(),
            Some("{ basic-constraints subject-alternative-name }")
        );
        assert_eq!(list(extensions, "a b").as_deref(), Some("{ \"a b\" }"));
        assert_eq!(list(extensions, "none"), None);
        assert_eq!(list("description", two), None);
        assert_eq!(list("not-in-the-registry", two), None);

        let fields = [("certExtensionIncludes", opaque(two))];
        let written = write(&view("rest", "ltm profile client-ssl", "/Shop/c", &fields));
        assert!(written.left_out.is_empty(), "{:?}", written.left_out);
        assert!(written.text.contains(
            "    cert-extension-includes { basic-constraints subject-alternative-name }\n"
        ));
    }

    /// `false` for a setting is how a caller says that it does not know the field.
    #[test]
    fn cleanup_sees_a_name_in_a_field_that_no_one_describes() {
        let fields = [
            ("newLink", opaque("/Shop/one")),
            ("newList", opaque("/Shop/two\n/Shop/three")),
            ("newRule", opaque("min 1 of /Shop/four")),
            ("newState", opaque("up")),
        ];
        let view = view("rest", "ltm virtual", "/Shop/web", &fields);
        let written = view_text(&view, |_| true, |_, _| false);
        assert_eq!(
            written.text,
            "ltm virtual /Shop/web {\n    new-link /Shop/one\n    \
             new-list { /Shop/two /Shop/three }\n}\n"
        );
        assert_eq!(written.left_out, ["ltm virtual new-rule".to_owned()].into());
        let pools = ["one", "two", "three", "spare"];
        let pools = pools.map(|name| format!("ltm pool /Shop/{name} {{ }}\n"));
        let text = written.text + &pools.concat();
        let files = [("lab", text.as_str())];
        let read = read_view("lab", &files).unwrap().view;
        let report = compute_cleanup(&read, &files, &HashSet::<String>::new(), &[]);
        let deletes: Vec<_> = report
            .candidates
            .iter()
            .map(|one| &*one.full_path)
            .collect();
        assert_eq!(deletes, ["/Shop/spare"]);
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
    fn the_full_text_has_defaults_and_fields_that_no_one_describes() {
        let fields = [
            ("newState", opaque("up")),
            ("newList", opaque("[]")),
            ("enabled", known(Value::Flag(true))),
        ];
        let virtual_server = view("rest", "ltm virtual", "/Shop/web", &fields);
        let short = view_text(&virtual_server, |_| true, |_, _| false);
        assert_eq!(short.text, "ltm virtual /Shop/web {\n}\n");
        assert_eq!(
            full_text(&virtual_server, |_| true).text,
            "ltm virtual /Shop/web {\n    enabled\n    new-state up\n}\n"
        );
    }

    #[test]
    fn the_variables_of_an_external_monitor_keep_their_names() {
        let fields = [(
            "apiRawValues",
            opaque(r#"{"userDefined My_Var": "a \\\\ b"}"#),
        )];
        let written = write(&view("rest", "ltm monitor external", "/Shop/m", &fields));
        assert_eq!(
            written.text,
            "ltm monitor external /Shop/m {\n    user-defined My_Var \"a \\\\ b\"\n}\n"
        );
    }

    #[test]
    fn the_root_folder_does_not_change_a_full_path() {
        let folder = view("rest", "sys folder", "/", &[]);
        assert_eq!(
            rooted("/Common/a Common/b", &partitions(&folder)),
            "/Common/a /Common/b"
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
