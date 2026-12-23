//! Installed software, from the registry's Uninstall keys: the machine's
//! (64-bit and 32-bit views) and each signed-in user's.

use forensicat_core::live::{utf16_text, Software};
use serde_json::json;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};

use super::sys::{error_text, Accounts, Key};
use super::Taken;
use crate::windows::api::hku_sids;

const ERROR_FILE_NOT_FOUND: u32 = 2;

pub fn software(accounts: &mut Accounts) -> Taken<Software> {
    const PATH: &str = r"Microsoft\Windows\CurrentVersion\Uninstall";
    let mut t = Taken::default();
    let base = Software {
        scope: "machine".into(),
        source: "registry_uninstall".into(),
        ..Default::default()
    };
    for (view, arch, shown) in [
        (KEY_WOW64_64KEY, "x64", r"HKLM\SOFTWARE"),
        (KEY_WOW64_32KEY, "x86", r"HKLM\SOFTWARE\WOW6432Node"),
    ] {
        let b = Software {
            architecture: Some(arch.into()),
            ..base.clone()
        };
        read(
            HKEY_LOCAL_MACHINE,
            &format!(r"SOFTWARE\{PATH}"),
            view,
            &format!(r"{shown}\{PATH}"),
            &b,
            &mut t,
        );
    }
    for sid in hku_sids() {
        let b = Software {
            scope: "user".into(),
            user: Some(accounts.of_text(&sid)),
            ..base.clone()
        };
        for soft in ["SOFTWARE", r"SOFTWARE\WOW6432Node"] {
            let p = format!(r"{sid}\{soft}\{PATH}");
            read(HKEY_USERS, &p, 0, &format!(r"HKU\{p}"), &b, &mut t);
        }
    }
    t
}

fn read(root: HKEY, path: &str, view: u32, shown: &str, base: &Software, t: &mut Taken<Software>) {
    let k = match Key::open(root, path, view) {
        Ok(k) => k,
        Err(ERROR_FILE_NOT_FOUND) => return,
        Err(e) => return t.problem(json!({ "key": shown }), &error_text(e)),
    };
    let (names, stopped) = k.subkeys();
    if let Some(e) = stopped {
        t.problem(
            json!({ "key": shown }),
            &format!("the list stopped early: {}", error_text(e)),
        );
    }
    for name in names {
        let key = format!(r"{shown}\{name}");
        let k = match k.subkey(&name, view) {
            Ok(k) => k,
            Err(e) => {
                t.problem(json!({ "key": key }), &error_text(e));
                continue;
            }
        };
        let mut s = Software {
            key,
            key_modified_utc: k.modified_utc(),
            hidden: (k.dword("SystemComponent") == Some(1)).then_some(true),
            ..base.clone()
        };
        let mut get = |v: &str, field: &str| k.text(v).map(|u| utf16_text(&u, field, &mut s.lossy));
        let (a, b, c, d, e, f) = (
            get("DisplayName", "name"),
            get("DisplayVersion", "version"),
            get("Publisher", "publisher"),
            get("InstallDate", "install_date"),
            get("InstallLocation", "install_location"),
            get("UninstallString", "uninstall_command"),
        );
        (s.name, s.version, s.publisher) = (a, b, c);
        (s.install_date, s.install_location, s.uninstall_command) = (d, e, f);
        t.rows.push(s);
    }
}
