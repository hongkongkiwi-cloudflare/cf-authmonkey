use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::Config;
use crate::crypto;
use crate::store::{Store, StoreError};
use crate::web;

pub fn run(argv: &[String]) -> Result<i32> {
    match argv.first().map(String::as_str) {
        Some("serve") => cmd_serve(&argv[1..]),
        Some("backup") => cmd_backup(&argv[1..]),
        Some("check") => cmd_check(&argv[1..]),
        Some("user") => cmd_user(&argv[1..]),
        Some("--help") | Some("-h") | Some("help") | None => {
            print_usage();
            Ok(0)
        }
        Some(other) => {
            eprintln!("unknown command: {other}");
            print_usage();
            Ok(2)
        }
    }
}

fn print_usage() {
    println!(
        "authmonkey — small identity provider and forward-auth gate

usage:
  authmonkey serve [--config PATH]
  authmonkey check [--config PATH]
  authmonkey user add <USERNAME> [--group NAME]... [--display NAME] [--email ADDR] [--password-file PATH] [--config PATH]
  authmonkey user passwd <USERNAME> [--password-file PATH] [--config PATH]
  authmonkey user enable <USERNAME> on|off [--config PATH]
  authmonkey user rm <USERNAME> --yes [--config PATH]
  authmonkey user list [--json] [--config PATH]

Passwords are read from stdin, one line. `backup` writes a consistent snapshot of the SQLite store (safe while the service runs). The default config file is
./authmonkey.toml; settings can also come from AUTHMONKEY_* environment
variables, which win over the file."
    );
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn values_flag(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name
            && let Some(v) = args.get(i + 1)
        {
            out.push(v.clone());
            i += 1;
        }
        i += 1;
    }
    out
}

fn positionals(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            i += if value_flags.contains(&a.as_str()) {
                2
            } else {
                1
            };
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

fn config_from(args: &[String]) -> Result<Config> {
    let path = flag(args, "--config").map(PathBuf::from);
    Config::load(path.as_deref())
}

/// Read one line: from `--password-file` when given (the OPNsense plugin
/// passes a 0600 temp file), else from stdin. Refuses a TTY, where the
/// password would echo.
fn read_password(what: &str, password_file: Option<&str>) -> Result<String> {
    if let Some(path) = password_file {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("read password file {path}"))?;
        let pw = raw.trim_end_matches(['\r', '\n']);
        if pw.len() < 8 {
            bail!("{what} must be at least 8 characters");
        }
        if pw.len() > 1024 {
            bail!("{what} must be at most 1024 characters");
        }
        return Ok(pw.to_string());
    }
    if std::io::stdin().is_terminal() {
        bail!(
            "refusing to read the {what} from the terminal (it would echo); pipe it in, e.g.:\n  \
             read -rs PW && printf '%s\\n' \"$PW\" | authmonkey user add NAME"
        );
    }
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("read stdin")?;
    let pw = line.trim_end_matches(['\r', '\n']);
    if pw.len() < 8 {
        bail!("{what} must be at least 8 characters");
    }
    if pw.len() > 1024 {
        bail!("{what} must be at most 1024 characters");
    }
    Ok(pw.to_string())
}

fn normalize_username(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let u = trimmed.to_lowercase();
    if u != trimmed {
        bail!("username must be lowercase");
    }
    let ok = !u.is_empty()
        && u.len() <= 64
        && !u.starts_with('.')
        && !u.ends_with('.')
        && u.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if !ok {
        bail!("username must be 1-64 chars of [a-z0-9._-] and must not start or end with '.'");
    }
    Ok(u)
}

fn cmd_serve(args: &[String]) -> Result<i32> {
    let cfg = config_from(args)?;
    let rt = tokio::runtime::Runtime::new().context("start tokio runtime")?;
    rt.block_on(web::serve(cfg))?;
    Ok(0)
}

fn cmd_backup(args: &[String]) -> Result<i32> {
    let Some(dest) = positionals(args, &["--config"]).into_iter().next() else {
        bail!("usage: authmonkey backup <DEST.db> [--config PATH]");
    };
    if Path::new(&dest).exists() {
        bail!("refusing to overwrite existing file: {dest}");
    }
    let cfg = config_from(args)?;
    let store = Store::open(&cfg.database)?;
    store.backup_to(Path::new(&dest))?;
    println!("backup written to {dest}");
    Ok(0)
}

fn cmd_check(args: &[String]) -> Result<i32> {
    let cfg = config_from(args)?;
    let store = Store::open(&cfg.database)?;
    store.ping()?;
    println!("config ok; database ok ({})", cfg.database.display());
    Ok(0)
}

fn cmd_user(args: &[String]) -> Result<i32> {
    match args.first().map(String::as_str) {
        Some("add") => user_add(&args[1..]),
        Some("passwd") => user_passwd(&args[1..]),
        Some("rm") => user_rm(&args[1..]),
        Some("enable") => user_enable(&args[1..]),
        Some("list") => user_list(&args[1..]),
        _ => {
            print_usage();
            Ok(2)
        }
    }
}

fn user_enable(args: &[String]) -> Result<i32> {
    let pos = positionals(args, &["--config"]);
    let (Some(username), Some(state)) = (pos.first(), pos.get(1)) else {
        bail!("usage: authmonkey user enable <USERNAME> on|off [--config PATH]");
    };
    let username = normalize_username(username)?;
    let enabled = match state.to_lowercase().as_str() {
        "on" | "1" | "true" | "yes" => true,
        "off" | "0" | "false" | "no" => false,
        other => bail!("state must be on or off, got {other}"),
    };
    let cfg = config_from(args)?;
    let store = Store::open(&cfg.database)?;
    if !store.set_enabled(&username, enabled)? {
        bail!("no such user: {username}");
    }
    println!(
        "{} {}",
        if enabled { "enabled" } else { "disabled" },
        username
    );
    Ok(0)
}

fn user_add(args: &[String]) -> Result<i32> {
    let value_flags = [
        "--config",
        "--group",
        "--display",
        "--email",
        "--password-file",
    ];
    let Some(raw) = positionals(args, &value_flags).into_iter().next() else {
        bail!(
            "usage: authmonkey user add <USERNAME> [--group NAME]... [--display NAME] [--email ADDR] [--config PATH]"
        );
    };
    let username = normalize_username(&raw)?;
    let groups = values_flag(args, "--group");
    for group in &groups {
        if !crate::config::valid_group_name(group) {
            bail!("group name must be 1-64 chars of [A-Za-z0-9_-]: {group:?}");
        }
    }
    let cfg = config_from(args)?;
    let password = read_password("password", flag(args, "--password-file").as_deref())?;
    let hash = crypto::hash_password(password.as_bytes()).context("hash password")?;
    let store = Store::open(&cfg.database)?;
    match store.create_user(
        &username,
        &hash,
        &flag(args, "--display").unwrap_or_default(),
        &flag(args, "--email").unwrap_or_default(),
    ) {
        Ok(_) => {}
        Err(StoreError::UsernameTaken) => bail!("user {username} already exists"),
        Err(e) => return Err(e.into()),
    }
    for group in groups {
        store.add_group(&username, &group)?;
    }
    println!("created user {username}");
    Ok(0)
}

fn user_passwd(args: &[String]) -> Result<i32> {
    let Some(raw) = positionals(args, &["--config", "--password-file"])
        .into_iter()
        .next()
    else {
        bail!("usage: authmonkey user passwd <USERNAME> [--config PATH]");
    };
    let username = normalize_username(&raw)?;
    let cfg = config_from(args)?;
    let password = read_password("new password", flag(args, "--password-file").as_deref())?;
    let hash = crypto::hash_password(password.as_bytes()).context("hash password")?;
    let store = Store::open(&cfg.database)?;
    if !store.set_password(&username, &hash)? {
        bail!("no such user: {username}");
    }
    println!("password updated for {username}");
    Ok(0)
}

fn user_rm(args: &[String]) -> Result<i32> {
    let Some(raw) = positionals(args, &["--config"]).into_iter().next() else {
        bail!("usage: authmonkey user rm <USERNAME> --yes [--config PATH]");
    };
    if !args.iter().any(|a| a == "--yes") {
        bail!("refusing to delete a user without --yes");
    }
    let username = normalize_username(&raw)?;
    let cfg = config_from(args)?;
    let store = Store::open(&cfg.database)?;
    if !store.delete_user(&username)? {
        bail!("no such user: {username}");
    }
    println!("deleted user {username}");
    Ok(0)
}

fn user_list(args: &[String]) -> Result<i32> {
    let cfg = config_from(args)?;
    let store = Store::open(&cfg.database)?;
    let rows = store.list_users()?;
    if args.iter().any(|a| a == "--json") {
        println!("{}", serde_json::to_string(&rows)?);
    } else {
        for r in rows {
            println!(
                "{}\tenabled={} groups=[{}] {} <{}>",
                r.username,
                r.enabled,
                r.groups.join(","),
                r.display_name,
                r.email
            );
        }
    }
    Ok(0)
}
