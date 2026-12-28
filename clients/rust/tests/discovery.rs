// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

//! A client takes the first candidate runtime directory holding its
//! endpoint, else the first; a service binds in the first (protocol.md 3.1).

use std::collections::HashMap;
use std::fs;

use tom_secrets_client::discovery::system_lstat;
use tom_secrets_client::{discover_with, LookFor};

#[test]
fn a_client_takes_the_first_candidate_holding_its_endpoint() {
    let dir = std::env::temp_dir().join(format!("tsm_find_{}", std::process::id()));
    let a = dir.join("a");
    let b = dir.join("b");
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    let windows = cfg!(windows);
    let (os, list, client) = if windows {
        ("windows", ";", "client.port")
    } else {
        ("linux", ":", "client.sock")
    };
    let (a_s, b_s) = (a.to_str().unwrap(), b.to_str().unwrap());
    let env: HashMap<String, String> =
        [("TSM_RUNTIME_DIR".to_owned(), format!("{a_s}{list}{b_s}"))]
            .into_iter()
            .collect();
    let dir_of = |look_for| {
        discover_with(os, &env, || 1000, system_lstat, look_for)
            .unwrap()
            .directory
    };
    assert_eq!(dir_of(Some(LookFor::Client)), a_s);
    fs::write(b.join(client), b"").unwrap();
    assert_eq!(dir_of(Some(LookFor::Client)), b_s);
    assert_eq!(dir_of(Some(LookFor::Admin)), a_s);
    assert_eq!(dir_of(None), a_s, "a service binds in the first");
    fs::remove_dir_all(&dir).unwrap();
}
