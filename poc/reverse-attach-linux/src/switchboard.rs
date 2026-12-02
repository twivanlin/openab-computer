//! Outbound Linux client for an openab-sb switchboard.
use std::ffi::OsString;
use std::fs;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Duration;
use tungstenite::Error as WsError;
use crate::attach::client::{build_ws_request, serve_socket, DialTuning, SocketEnd};
use crate::attach::disposition_handshake;
use crate::mcp::{normalize_profile, DEFAULT_PROFILE};
const MAX_BACKOFF_SECS: u64 = 60;
const BAD_SECRET_RETRY_SECS: u64 = 300;
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Config { pub(crate) url: String, pub(crate) secret_file: String, pub(crate) profile: String }

pub(crate) fn config_from_args(args: &[OsString]) -> Result<Option<Config>, String> {
    let mut url = None; let mut secret_file = None; let mut profile = None; let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_str().ok_or("arguments must be UTF-8")?;
        match arg {
            "--switchboard" => { i += 1; url = Some(value(args, i, arg)?); }
            "--switchboard-secret-file" => { i += 1; secret_file = Some(value(args, i, arg)?); }
            "--switchboard-profile" => { i += 1; profile = Some(value(args, i, arg)?); }
            _ => {}
        }
        i += 1;
    }
    let url = url.or_else(|| std::env::var("SWITCHBOARD_URL").ok());
    let secret_file = secret_file.or_else(|| std::env::var("SWITCHBOARD_SECRET_FILE").ok());
    let profile = profile.or_else(|| std::env::var("SWITCHBOARD_PROFILE").ok()).unwrap_or_else(|| DEFAULT_PROFILE.to_string());
    if url.is_none() && secret_file.is_none() { return Ok(None); }
    let url = url.ok_or("--switchboard or SWITCHBOARD_URL is required")?;
    let secret_file = secret_file.ok_or("--switchboard-secret-file or SWITCHBOARD_SECRET_FILE is required")?;
    validate_url(&url)?;
    let profile = normalize_profile(&profile).ok_or("--switchboard-profile wants observe or owner")?.to_string();
    if secret_file.is_empty() { return Err("switchboard secret file must not be empty".into()); }
    Ok(Some(Config { url, secret_file, profile }))
}
fn value(args: &[OsString], index: usize, flag: &str) -> Result<String, String> {
    args.get(index).and_then(|v| v.to_str()).map(str::to_string).ok_or_else(|| format!("missing value for {flag}"))
}
pub(crate) fn validate_url(url: &str) -> Result<(), String> {
    let (scheme, rest) = url.split_once("://").ok_or("--switchboard wants a ws:// or wss:// URL ending in /vm/attach")?;
    if (scheme != "ws" && scheme != "wss") || rest.is_empty() || rest.contains(['?', '#', '@', '\\']) || !rest.ends_with("/vm/attach") { return Err("--switchboard wants a ws:// or wss:// URL ending in /vm/attach".into()); }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() { return Err("--switchboard URL is missing a host".into()); }
    if scheme == "ws" && !is_loopback(authority) { return Err("--switchboard: ws:// is only allowed to loopback; use wss:// for a remote host".into()); }
    Ok(())
}
fn is_loopback(authority: &str) -> bool {
    let host = authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority).trim_matches(['[', ']']).to_ascii_lowercase();
    host == "localhost" || host == "::1" || host.starts_with("127.")
}
pub(crate) fn spawn(config: Config) { thread::Builder::new().name("switchboard-dial".into()).spawn(move || run(config)).expect("failed to start switchboard thread"); }
fn run(config: Config) {
    eprintln!("switchboard: dialing {} as {}", config.url, config.profile); let mut backoff = 1u64;
    loop {
        let secret = match read_secret(&config.secret_file) { Ok(s) => s, Err(e) => { eprintln!("switchboard: cannot read secret: {e}; retrying in {BAD_SECRET_RETRY_SECS}s"); thread::sleep(Duration::from_secs(BAD_SECRET_RETRY_SECS)); continue; } };
        let request = match build_ws_request(&config.url, &secret) { Ok(r) => r, Err(e) => { eprintln!("switchboard: invalid dial request: {e}"); thread::sleep(Duration::from_secs(MAX_BACKOFF_SECS)); continue; } };
        match tungstenite::connect(request) {
            Ok((mut socket, _)) => { eprintln!("switchboard: attached"); let cancel = AtomicBool::new(false); match serve_socket(&mut socket, &config.profile, &cancel, &DialTuning::default(), true) { SocketEnd::Stop(reason) if reason == "replaced" || reason == "revoked" => { eprintln!("switchboard: stopped ({reason})"); return; }, SocketEnd::Stop(reason) => eprintln!("switchboard: reconnect after {reason}"), SocketEnd::Redial | SocketEnd::Cancelled => eprintln!("switchboard: disconnected"), } backoff = 1; }
            Err(WsError::Http(response)) if response.status().as_u16() == 401 => { eprintln!("switchboard: authentication rejected; retrying in {BAD_SECRET_RETRY_SECS}s"); thread::sleep(Duration::from_secs(BAD_SECRET_RETRY_SECS)); continue; }
            Err(WsError::Http(response)) => { let status = response.status().as_u16(); match disposition_handshake(status) { crate::attach::Disposition::Stop(reason) => eprintln!("switchboard: handshake {status} ({reason})"), crate::attach::Disposition::Redial => eprintln!("switchboard: handshake {status}; retrying"), } }
            Err(e) => eprintln!("switchboard: dial failed: {e}"),
        }
        thread::sleep(Duration::from_secs(backoff)); backoff = (backoff * 2).min(MAX_BACKOFF_SECS);
    }
}
fn read_secret(path: &str) -> Result<String, String> {
    let secret = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?.trim().to_string();
    if secret.is_empty() { return Err(format!("{path}: file is empty")); }
    if secret.chars().any(|c| c.is_control()) { return Err(format!("{path}: secret contains a control character")); }
    Ok(secret)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn args(items: &[&str]) -> Vec<OsString> { items.iter().map(OsString::from).collect() }
    #[test] fn accepts_secure_remote_and_local_urls() { assert!(validate_url("wss://sb.example.ts.net/vm/attach").is_ok()); assert!(validate_url("ws://127.0.0.1:8790/vm/attach").is_ok()); }
    #[test] fn rejects_insecure_remote_and_wrong_path() { assert!(validate_url("ws://sb.example.ts.net/vm/attach").is_err()); assert!(validate_url("wss://sb.example.ts.net/mcp").is_err()); }
    #[test] fn parses_switchboard_flags() { let got = config_from_args(&args(&["--switchboard", "wss://sb.example.ts.net/vm/attach", "--switchboard-secret-file", "/run/secrets/sb", "--switchboard-profile", "owner"])).unwrap().unwrap(); assert_eq!(got.profile, "owner"); assert_eq!(got.secret_file, "/run/secrets/sb"); }
}
