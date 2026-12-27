use std::{net::SocketAddr, path::PathBuf, str::FromStr};

use url::Url;

pub const DEFAULT_SESSION_IDLE_SECS: u64 = 2 * 60 * 60;
pub const MAX_SESSION_IDLE_SECS: u64 = 12 * 60 * 60;

#[derive(Clone, Debug)]
pub enum CliCommand {
    Hub(Config),
    Install(Config),
    AgentJoin(AgentJoinConfig),
    AgentRun(AgentRunConfig),
    HostsList { state_file: PathBuf },
    HostsRevoke { state_file: PathBuf, target: String },
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub origin: Url,
    pub origin_header: String,
    pub rp_id: String,
    pub state_file: PathBuf,
    pub state_file_explicit: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub host_name: String,
    pub enable_local: bool,
    pub session_idle_secs: u64,
    /// When too many sign-ins are pending, drop the oldest one instead of
    /// refusing new ones.
    pub evict_oldest_challenge: bool,
}

#[derive(Clone, Debug)]
pub enum TokenSource {
    Stdin,
    File(PathBuf),
    EnvOrPrompt,
}

#[derive(Clone, Debug)]
pub struct AgentJoinConfig {
    pub hub_url: Url,
    pub expected_name: Option<String>,
    pub state_file: PathBuf,
    pub hub_fingerprint: Option<String>,
    pub hub_pubkey: Option<String>,
    pub hub_ca: Option<PathBuf>,
    pub require_passkey: bool,
    pub token_source: TokenSource,
}

#[derive(Clone, Debug)]
pub struct AgentRunConfig {
    pub state_file: PathBuf,
    pub hub_url_override: Option<Url>,
    pub hub_fingerprint_override: Option<String>,
    pub hub_ca_override: Option<PathBuf>,
    pub require_passkey: bool,
    pub max_sessions: usize,
    pub max_upload_total_mb: u64,
}

impl CliCommand {
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Self>, String> {
        let mut iter = args.into_iter().peekable();
        match iter.peek().map(String::as_str) {
            Some("install") => {
                iter.next();
                Ok(Config::parse(iter)?.map(CliCommand::Install))
            }
            Some("agent") => {
                iter.next();
                parse_agent_command(iter)
            }
            Some("hosts") => {
                iter.next();
                parse_hosts_command(iter)
            }
            Some("hub") => {
                iter.next();
                Ok(Config::parse(iter)?.map(CliCommand::Hub))
            }
            _ => Ok(Config::parse(iter)?.map(CliCommand::Hub)),
        }
    }
}

impl Config {
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Self>, String> {
        let mut listen = "127.0.0.1:4173".to_owned();
        let mut origin = None;
        let mut state_file = None;
        let mut tls_cert = None;
        let mut tls_key = None;
        let mut host_name = None;
        let mut enable_local = true;
        let mut session_idle_secs = DEFAULT_SESSION_IDLE_SECS;
        let mut evict_oldest_challenge = false;
        let mut args = args.into_iter();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--listen" => listen = next_value(&mut args, &arg)?,
                "--origin" => origin = Some(next_value(&mut args, &arg)?),
                "--state" => state_file = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--tls-cert" => tls_cert = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--tls-key" => tls_key = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--host-name" => host_name = Some(next_value(&mut args, &arg)?),
                "--no-local" => enable_local = false,
                "--evict-oldest-challenge" => evict_oldest_challenge = true,
                "--session-idle-secs" => {
                    let raw = next_value(&mut args, &arg)?;
                    session_idle_secs = raw
                        .parse::<u64>()
                        .map_err(|_| "--session-idle-secs must be a non-negative integer".to_owned())?;
                    if session_idle_secs > MAX_SESSION_IDLE_SECS {
                        return Err(format!(
                            "--session-idle-secs cannot exceed {MAX_SESSION_IDLE_SECS}"
                        ));
                    }
                }
                "--help" | "-h" => {
                    print_help();
                    return Ok(None);
                }
                _ => return Err(format!("unknown argument: {arg}")),
            }
        }

        let listen = SocketAddr::from_str(&listen)
            .map_err(|_| "--listen must be an IP address and port".to_owned())?;
        let state_file_explicit = state_file.is_some();
        let state_file = match state_file {
            Some(path) => path,
            None => default_state_file("state.json")?,
        };
        let origin_value = origin.unwrap_or_else(|| format!("http://localhost:{}", listen.port()));
        let origin = Url::parse(&origin_value).map_err(|e| format!("invalid --origin: {e}"))?;
        if !matches!(origin.scheme(), "http" | "https")
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(
                "--origin must be an HTTP(S) origin without a path, credentials, query, or fragment"
                    .into(),
            );
        }
        let rp_id = origin
            .host_str()
            .ok_or_else(|| "--origin must include a host".to_owned())?
            .to_owned();
        let origin_header = origin.origin().ascii_serialization();

        match (&tls_cert, &tls_key) {
            (Some(_), Some(_)) => {
                if origin.scheme() != "https" {
                    return Err("--origin must use https when TLS is enabled".into());
                }
            }
            (None, None) => {
                if !listen.ip().is_loopback() {
                    return Err(
                        "non-loopback listeners require --tls-cert and --tls-key; use a local TLS reverse proxy and bind to 127.0.0.1 if preferred".into(),
                    );
                }
                if origin.scheme() == "http" && rp_id != "localhost" {
                    return Err("plain HTTP is allowed only for localhost; use HTTPS for passkeys on a host name".into());
                }
            }
            _ => return Err("--tls-cert and --tls-key must be supplied together".into()),
        }

        let host_name = match host_name {
            Some(name) => {
                validate_host_name(&name)?;
                name
            }
            None => default_local_host_name(),
        };

        Ok(Some(Self {
            listen,
            origin,
            origin_header,
            rp_id,
            state_file,
            state_file_explicit,
            tls_cert,
            tls_key,
            host_name,
            enable_local,
            session_idle_secs,
            evict_oldest_challenge,
        }))
    }
}

fn parse_agent_command(mut args: impl Iterator<Item = String>) -> Result<Option<CliCommand>, String> {
    let Some(sub) = args.next() else {
        print_help();
        return Ok(None);
    };
    match sub.as_str() {
        "join" => parse_agent_join(args),
        "run" => parse_agent_run(args),
        "--help" | "-h" => {
            print_help();
            Ok(None)
        }
        _ => Err(format!("unknown agent subcommand: {sub}")),
    }
}

fn parse_agent_join(mut args: impl Iterator<Item = String>) -> Result<Option<CliCommand>, String> {
    let mut hub_url = None;
    let mut expected_name = None;
    let mut state_file = None;
    let mut hub_fingerprint = None;
    let mut hub_pubkey = None;
    let mut hub_ca = None;
    let mut require_passkey = false;
    let mut token_source = TokenSource::EnvOrPrompt;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--hub" => hub_url = Some(next_value(&mut args, &arg)?),
            "--name" => expected_name = Some(next_value(&mut args, &arg)?),
            "--state" => state_file = Some(PathBuf::from(next_value(&mut args, &arg)?)),
            "--hub-fingerprint" => hub_fingerprint = Some(next_value(&mut args, &arg)?),
            "--hub-pubkey" => hub_pubkey = Some(next_value(&mut args, &arg)?),
            "--hub-ca" => hub_ca = Some(PathBuf::from(next_value(&mut args, &arg)?)),
            "--require-passkey" => require_passkey = true,
            "--token-stdin" => token_source = TokenSource::Stdin,
            "--token-file" => {
                token_source = TokenSource::File(PathBuf::from(next_value(&mut args, &arg)?));
            }
            "--help" | "-h" => {
                print_help();
                return Ok(None);
            }
            _ => return Err(format!("unknown argument for `agent join`: {arg}")),
        }
    }

    let hub_raw = hub_url.ok_or_else(|| "`agent join` requires --hub <URL>".to_owned())?;
    let hub_url = parse_hub_url(&hub_raw)?;
    if let Some(name) = &expected_name {
        validate_host_name(name)?;
    }
    if let Some(fp) = &hub_fingerprint {
        parse_sha256_fingerprint(fp)?;
    }
    let state_file = match state_file {
        Some(path) => path,
        None => default_state_file("agent.json")?,
    };

    Ok(Some(CliCommand::AgentJoin(AgentJoinConfig {
        hub_url,
        expected_name,
        state_file,
        hub_fingerprint,
        hub_pubkey,
        hub_ca,
        require_passkey,
        token_source,
    })))
}

fn parse_agent_run(mut args: impl Iterator<Item = String>) -> Result<Option<CliCommand>, String> {
    let mut state_file = None;
    let mut hub_url_override = None;
    let mut hub_fingerprint_override = None;
    let mut hub_ca_override = None;
    let mut require_passkey = false;
    let mut max_sessions = 16usize;
    let mut max_upload_total_mb = 200u64;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state" => state_file = Some(PathBuf::from(next_value(&mut args, &arg)?)),
            "--hub" => hub_url_override = Some(parse_hub_url(&next_value(&mut args, &arg)?)?),
            "--hub-fingerprint" => {
                let fp = next_value(&mut args, &arg)?;
                parse_sha256_fingerprint(&fp)?;
                hub_fingerprint_override = Some(fp);
            }
            "--hub-ca" => hub_ca_override = Some(PathBuf::from(next_value(&mut args, &arg)?)),
            "--require-passkey" => require_passkey = true,
            "--max-sessions" => {
                let raw = next_value(&mut args, &arg)?;
                max_sessions = raw
                    .parse::<usize>()
                    .map_err(|_| "--max-sessions must be an integer between 1 and 64".to_owned())?;
                if !(1..=64).contains(&max_sessions) {
                    return Err("--max-sessions must be between 1 and 64".to_owned());
                }
            }
            "--max-upload-mb" => {
                let raw = next_value(&mut args, &arg)?;
                max_upload_total_mb = raw
                    .parse::<u64>()
                    .map_err(|_| "--max-upload-mb must be an integer between 50 and 4096".to_owned())?;
                if !(50..=4096).contains(&max_upload_total_mb) {
                    return Err("--max-upload-mb must be between 50 and 4096".to_owned());
                }
            }
            "--help" | "-h" => {
                print_help();
                return Ok(None);
            }
            _ => return Err(format!("unknown argument for `agent run`: {arg}")),
        }
    }

    let state_file = match state_file {
        Some(path) => path,
        None => default_state_file("agent.json")?,
    };

    Ok(Some(CliCommand::AgentRun(AgentRunConfig {
        state_file,
        hub_url_override,
        hub_fingerprint_override,
        hub_ca_override,
        require_passkey,
        max_sessions,
        max_upload_total_mb,
    })))
}

fn parse_hosts_command(mut args: impl Iterator<Item = String>) -> Result<Option<CliCommand>, String> {
    let Some(sub) = args.next() else {
        print_help();
        return Ok(None);
    };
    match sub.as_str() {
        "list" => {
            let mut state_file = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--state" => state_file = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                    "--help" | "-h" => {
                        print_help();
                        return Ok(None);
                    }
                    _ => return Err(format!("unknown argument for `hosts list`: {arg}")),
                }
            }
            let state_file = match state_file {
                Some(path) => path,
                None => default_state_file("state.json")?,
            };
            Ok(Some(CliCommand::HostsList { state_file }))
        }
        "revoke" => {
            let mut state_file = None;
            let mut target = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--state" => state_file = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                    "--help" | "-h" => {
                        print_help();
                        return Ok(None);
                    }
                    val if !val.starts_with('-') && target.is_none() => {
                        target = Some(val.to_owned());
                    }
                    _ => return Err(format!("unknown argument for `hosts revoke`: {arg}")),
                }
            }
            let target = target.ok_or_else(|| "`hosts revoke` requires <HOST_ID_OR_NAME>".to_owned())?;
            let state_file = match state_file {
                Some(path) => path,
                None => default_state_file("state.json")?,
            };
            Ok(Some(CliCommand::HostsRevoke { state_file, target }))
        }
        "--help" | "-h" => {
            print_help();
            Ok(None)
        }
        _ => Err(format!("unknown hosts subcommand: {sub}")),
    }
}

pub fn parse_hub_url(raw: &str) -> Result<Url, String> {
    let mut url = Url::parse(raw).map_err(|e| format!("invalid --hub URL: {e}"))?;
    match url.scheme() {
        "https" => {
            let _ = url.set_scheme("wss");
        }
        "http" => {
            let _ = url.set_scheme("ws");
        }
        "wss" | "ws" => {}
        _ => return Err("--hub must use https://, wss://, http:// (loopback only), or ws:// (loopback only)".to_owned()),
    }
    let host = url
        .host_str()
        .ok_or_else(|| "--hub must include a host".to_owned())?
        .to_owned();
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return Err("--hub URL must not contain credentials, query, or fragment".to_owned());
    }
    if url.scheme() == "ws" && !is_loopback_host(&host) {
        return Err("plain ws:// or http:// hub URLs are allowed only for localhost/loopback; use wss:// or https://".to_owned());
    }
    Ok(url)
}

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn parse_sha256_fingerprint(raw: &str) -> Result<[u8; 32], String> {
    let stripped = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim());
    let clean: String = stripped.chars().filter(|c| *c != ':').collect();
    let bytes = hex::decode(&clean).map_err(|_| {
        "invalid --hub-fingerprint: expected sha256:<64 hex characters>".to_owned()
    })?;
    if bytes.len() != 32 {
        return Err("invalid --hub-fingerprint: SHA-256 digest must be 32 bytes".to_owned());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn validate_host_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("host name must be 1 to 64 characters".to_owned());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err("host name may contain only ASCII letters, digits, '.', '-', and '_'".to_owned());
    }
    Ok(())
}

fn default_local_host_name() -> String {
    if let Ok(name) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = name.trim();
        if validate_host_name(trimmed).is_ok() {
            return trimmed.to_owned();
        }
    }
    "local".to_owned()
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn default_state_file(filename: &str) -> Result<PathBuf, String> {
    if let Some(state_home) = std::env::var_os("XDG_STATE_HOME") {
        return Ok(PathBuf::from(state_home).join("shellgate").join(filename));
    }
    let home = match std::env::var_os("HOME") {
        Some(home) => home,
        None if unsafe { libc::geteuid() } == 0 => {
            return Ok(PathBuf::from("/var/lib/shellgate").join(filename));
        }
        None => return Err("HOME is unset; provide an explicit --state path".to_owned()),
    };
    Ok(PathBuf::from(home).join(".local/state/shellgate").join(filename))
}

fn print_help() {
    println!(
        "Shellgate — passkey-protected E2EE multi-host browser terminal\n\n\
         Hub usage:\n  \
           shellgate [--listen IP:PORT] [--origin URL] [--state FILE]\n            \
                     [--tls-cert FILE --tls-key FILE] [--host-name NAME]\n            \
                     [--no-local] [--session-idle-secs SECS] [--evict-oldest-challenge]\n\n\
         Install a systemd service (system-wide when run as root):\n  \
           shellgate install [Hub options]\n\n\
         Agent usage:\n  \
           shellgate agent join --hub URL [--name NAME] [--state FILE]\n                       \
                                [--token-stdin | --token-file PATH]\n                       \
                                [--hub-fingerprint sha256:HEX] [--hub-ca PEM]\n                       \
                                [--hub-pubkey B64] [--require-passkey]\n  \
           shellgate agent run  [--state FILE] [--hub URL] [--hub-fingerprint sha256:HEX]\n                       \
                                [--hub-ca PEM] [--require-passkey]\n                       \
                                [--max-sessions N] [--max-upload-mb MB]\n\n\
         Host state management:\n  \
           shellgate hosts list   [--state FILE]\n  \
           shellgate hosts revoke <HOST_ID_OR_NAME> [--state FILE]\n\n\
         Defaults to 127.0.0.1:4173 and http://localhost:4173.\n\
         Non-loopback hub listeners and agent connections require TLS.\n\n\
         --evict-oldest-challenge  When too many sign-ins are pending, drop the\n\
         oldest instead of refusing new ones (default: refuse)."
    );
}

#[cfg(test)]
mod tests {
    use super::{CliCommand, Config, parse_hub_url, parse_sha256_fingerprint};

    fn parse(args: &[&str]) -> Result<Option<Config>, String> {
        Config::parse(args.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn defaults_use_loopback_and_localhost_origin() {
        let config = parse(&["--state", "/tmp/shellgate-test.json"])
            .unwrap()
            .unwrap();
        assert_eq!(config.listen.to_string(), "127.0.0.1:4173");
        assert_eq!(config.origin_header, "http://localhost:4173");
        assert_eq!(config.rp_id, "localhost");
        assert!(config.enable_local);
        assert!(!config.evict_oldest_challenge);
    }

    #[test]
    fn remote_listener_requires_tls() {
        let err = parse(&[
            "--listen",
            "0.0.0.0:4173",
            "--origin",
            "https://terminal.example.test",
            "--state",
            "/tmp/state.json",
        ])
        .unwrap_err();
        assert!(err.contains("require --tls-cert and --tls-key"));
    }

    #[test]
    fn rejects_http_on_non_local_domain() {
        let err = parse(&[
            "--origin",
            "http://terminal.example.test",
            "--state",
            "/tmp/state.json",
        ])
        .unwrap_err();
        assert!(err.contains("plain HTTP is allowed only for localhost"));
    }

    #[test]
    fn rejects_partial_tls_configuration() {
        let err = parse(&["--tls-cert", "cert.pem", "--state", "/tmp/state.json"]).unwrap_err();
        assert!(err.contains("must be supplied together"));
    }

    #[test]
    fn agent_rejects_plaintext_non_loopback_hub() {
        assert!(parse_hub_url("http://hub.example.test:4173").is_err());
        assert!(parse_hub_url("ws://hub.example.test:4173").is_err());
        assert_eq!(
            parse_hub_url("https://hub.example.test").unwrap().scheme(),
            "wss"
        );
        assert_eq!(
            parse_hub_url("http://127.0.0.1:4173").unwrap().scheme(),
            "ws"
        );
    }

    #[test]
    fn parses_agent_join_and_sha256_pin() {
        let fp = format!("sha256:{}", "ab".repeat(32));
        assert!(parse_sha256_fingerprint(&fp).is_ok());
        let cmd = CliCommand::parse([
            "agent".to_owned(),
            "join".to_owned(),
            "--hub".to_owned(),
            "https://hub.example.test".to_owned(),
            "--token-stdin".to_owned(),
            "--hub-fingerprint".to_owned(),
            fp,
            "--require-passkey".to_owned(),
            "--state".to_owned(),
            "/tmp/agent.json".to_owned(),
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(cmd, CliCommand::AgentJoin(j) if j.require_passkey));
    }
}
