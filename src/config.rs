use std::{net::SocketAddr, path::PathBuf, str::FromStr};

use url::Url;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub origin: Url,
    pub origin_header: String,
    pub rp_id: String,
    pub state_file: PathBuf,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

impl Config {
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Self>, String> {
        let mut listen = "127.0.0.1:4173".to_owned();
        let mut origin = None;
        let mut state_file = None;
        let mut tls_cert = None;
        let mut tls_key = None;
        let mut args = args.into_iter();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--listen" => listen = next_value(&mut args, &arg)?,
                "--origin" => origin = Some(next_value(&mut args, &arg)?),
                "--state" => state_file = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--tls-cert" => tls_cert = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--tls-key" => tls_key = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--help" | "-h" => {
                    println!(
                        "Shellgate — passkey-protected browser terminal\n\n\
                         Usage: shellgate [--listen IP:PORT] [--origin URL] [--state FILE]\n\
                         [--tls-cert FILE --tls-key FILE]\n\n\
                         Defaults to 127.0.0.1:4173 and http://localhost:4173.\n\
                         Non-loopback listeners require TLS certificates."
                    );
                    return Ok(None);
                }
                _ => return Err(format!("unknown argument: {arg}")),
            }
        }

        let listen = SocketAddr::from_str(&listen)
            .map_err(|_| "--listen must be an IP address and port".to_owned())?;
        let state_file = match state_file {
            Some(path) => path,
            None => default_state_file()?,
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
            return Err("--origin must be an HTTP(S) origin without a path, credentials, query, or fragment".into());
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

        Ok(Some(Self {
            listen,
            origin,
            origin_header,
            rp_id,
            state_file,
            tls_cert,
            tls_key,
        }))
    }
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn default_state_file() -> Result<PathBuf, String> {
    if let Some(state_home) = std::env::var_os("XDG_STATE_HOME") {
        return Ok(PathBuf::from(state_home).join("shellgate/state.json"));
    }
    let home = std::env::var_os("HOME")
        .ok_or_else(|| "HOME is unset; provide an explicit --state path".to_owned())?;
    Ok(PathBuf::from(home).join(".local/state/shellgate/state.json"))
}

#[cfg(test)]
mod tests {
    use super::Config;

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
}
