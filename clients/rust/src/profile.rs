// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

//! **[D]** Environment profiles as a client sees them (protocol.md 5.9): the
//! plan `profile.resolve` answers (never a value) and a profile loaded with
//! its values.

use std::collections::BTreeMap;

use crate::error::{Error, ErrorInfo, Result};
use crate::json::{Object, Value as Json};
use crate::value::Value;

/// How a variable of a profile reaches the command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// In the command's environment.
    Env,
    /// As the path of a temporary file only the user reads.
    File,
    /// As the path of a named pipe served once (Linux, macOS).
    Pipe,
}

impl Delivery {
    /// The name on the wire: `env`, `file` or `pipe`.
    pub fn wire_name(self) -> &'static str {
        match self {
            Delivery::Env => "env",
            Delivery::File => "file",
            Delivery::Pipe => "pipe",
        }
    }

    fn of(name: Option<&str>) -> Delivery {
        match name {
            Some("file") => Delivery::File,
            Some("pipe") => Delivery::Pipe,
            _ => Delivery::Env,
        }
    }
}

/// One variable of a plan: never a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variable {
    /// The environment variable's name.
    pub name: String,
    /// The reference its value is read from.
    pub reference: String,
    /// How it reaches the command.
    pub delivery: Delivery,
    /// The profile that names it (the profile itself or an include).
    pub profile: String,
    /// The dimension values of the overlay its reference resolved to.
    pub bound: BTreeMap<String, String>,
}

/// The plan of a profile under its dimensions (`profile.plan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The profile's reference as resolved.
    pub profile: String,
    /// The dimensions every variable is read under (given and defaults).
    pub dimensions: BTreeMap<String, String>,
    /// The profile's description.
    pub description: String,
    /// The variables, the includes' first.
    pub variables: Vec<Variable>,
    /// SHA-256 of the plan: what a `tsm-env` grant names.
    pub digest: String,
}

fn string_map(v: Option<&Json>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(o) = v.and_then(Json::as_object) {
        for (k, x) in o {
            if let Some(s) = x.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}

fn text(m: &Object, key: &str) -> String {
    m.get(key).and_then(Json::as_str).unwrap_or("").to_owned()
}

impl Plan {
    /// The plan of a `profile.plan` message.
    pub(crate) fn from_message(m: &Object) -> Plan {
        let empty = Object::new();
        let variables = m
            .get("variables")
            .and_then(Json::as_array)
            .map(|list| {
                list.iter()
                    .map(|x| {
                        let v = x.as_object().unwrap_or(&empty);
                        Variable {
                            name: text(v, "name"),
                            reference: text(v, "reference"),
                            delivery: Delivery::of(v.get("delivery").and_then(Json::as_str)),
                            profile: text(v, "profile"),
                            bound: string_map(v.get("bound")),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        Plan {
            profile: text(m, "profile"),
            dimensions: string_map(m.get("dimensions")),
            description: text(m, "description"),
            variables,
            digest: text(m, "digest"),
        }
    }

    /// The `profile` member of a `getMany` reading this plan's values.
    pub(crate) fn request(&self) -> Json {
        let mut dims = Object::new();
        for (k, v) in &self.dimensions {
            dims.insert(k.clone(), v.as_str().into());
        }
        let mut o = Object::new();
        o.insert("ref".into(), self.profile.as_str().into());
        o.insert("dims".into(), Json::Object(dims));
        o.insert("digest".into(), self.digest.as_str().into());
        Json::Object(o)
    }
}

/// A profile loaded with its values: one result per variable of `plan`,
/// in its order. Its values are overwritten when it is dropped.
#[derive(Debug)]
pub struct LoadedProfile {
    /// The plan the values were read for.
    pub plan: Plan,
    /// The values (or errors), one per variable.
    pub results: Vec<Result<Value>>,
}

impl LoadedProfile {
    /// The first error, or None when every variable has its value.
    pub fn first_error(&self) -> Option<&Error> {
        self.results.iter().find_map(|r| r.as_ref().err())
    }

    /// The text values of the variables delivered by `env`, name → value:
    /// what to add to a child process's environment
    /// (`Command::envs(loaded.environment()?)`). Fails with the first
    /// error, or as malformed for a binary value.
    pub fn environment(&self) -> Result<BTreeMap<String, String>> {
        let mut env = BTreeMap::new();
        for (variable, result) in self.plan.variables.iter().zip(&self.results) {
            if variable.delivery != Delivery::Env {
                continue;
            }
            let value = result.as_ref().map_err(Clone::clone)?;
            let text = value.text().ok_or_else(|| {
                Error::Malformed(ErrorInfo::new(
                    format!(
                        "{} is binary and cannot be an environment variable",
                        variable.name
                    ),
                    Object::new(),
                ))
            })?;
            env.insert(variable.name.clone(), text.to_owned());
        }
        Ok(env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;
    use crate::ErrorKind;

    fn frame(op: &str) -> Object {
        let path = format!(
            "{}/../../protocol/vectors/frames.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let v = json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
        v.get("frames")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .filter_map(|f| f.get("json").and_then(Json::as_object))
            .find(|j| j.get("op").and_then(Json::as_str) == Some(op))
            .unwrap()
            .clone()
    }

    fn value(text: &str) -> Value {
        let m = json::parse(&format!(
            r#"{{"op":"value","value":"{text}","encoding":"utf8",
            "entry":{{"store":"fleet","uuid":"0123456789abcdef0123456789abcdef",
            "source":"github","fetchedAt":"2026-11-10T12:00:00Z"}},"bound":{{}},
            "version":{{"modified":"2026-11-01T08:30:00Z","revision":"r1"}}}}"#
        ))
        .unwrap();
        Value::from_message("fleet/Db", m.as_object().unwrap()).unwrap()
    }

    #[test]
    fn the_plan_frame_reads_as_a_plan() {
        let plan = Plan::from_message(&frame("profile.plan"));
        assert_eq!(plan.profile, "fleet/Profiles/Web");
        assert_eq!(plan.description, "the demo web shop");
        assert_eq!(plan.dimensions.get("env").map(String::as_str), Some("prod"));
        assert_eq!(plan.variables.len(), 1);
        assert_eq!(plan.variables[0].name, "DB_PASSWORD");
        assert_eq!(plan.variables[0].delivery, Delivery::Pipe);
        assert_eq!(plan.digest, "0".repeat(64));
        let request = plan.request();
        assert_eq!(
            request.get("digest").and_then(Json::as_str),
            Some(plan.digest.as_str())
        );
    }

    #[test]
    fn a_loaded_profile_gives_its_environment() {
        let variable = |name: &str, delivery| Variable {
            name: name.into(),
            reference: name.to_lowercase(),
            delivery,
            profile: "p".into(),
            bound: BTreeMap::new(),
        };
        let plan = Plan {
            profile: "p".into(),
            dimensions: BTreeMap::new(),
            description: String::new(),
            variables: vec![variable("A", Delivery::Env), variable("B", Delivery::File)],
            digest: "d".into(),
        };
        let loaded = LoadedProfile {
            plan: plan.clone(),
            results: vec![Ok(value("one")), Ok(value("two"))],
        };
        let env = loaded.environment().unwrap();
        assert_eq!(env.get("A").map(String::as_str), Some("one"));
        assert_eq!(env.len(), 1);
        assert!(loaded.first_error().is_none());
        let denied = Error::new(ErrorKind::Denied, ErrorInfo::new("no", Object::new()));
        let failed = LoadedProfile {
            plan,
            results: vec![Err(denied), Ok(value("two"))],
        };
        assert!(failed.first_error().is_some());
        assert_eq!(
            failed.environment().unwrap_err().kind(),
            Some(ErrorKind::Denied)
        );
    }
}
