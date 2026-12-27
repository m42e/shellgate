use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use url::Url;

const FALLBACK_PATH_ENV: &str = "SHELLGATE_OPEN_FALLBACK_PATH";
const SOCKET_PATH_ENV: &str = "SHELLGATE_OPEN_SOCKET";
const OPENERS: &[&str] = &[
    "shellgate-open",
    "xdg-open",
    "sensible-browser",
    "open",
    "gio",
];
const MAX_URL_LENGTH: usize = 16 * 1024;

/// Returns a user-private temporary directory root on Unix when `XDG_RUNTIME_DIR`
/// passes ownership and permission checks, falling back to `std::env::temp_dir()`.
pub fn private_temp_base() -> PathBuf {
    #[cfg(unix)]
    if let Some(runtime_dir) = env::var_os("XDG_RUNTIME_DIR") {
        let candidate = PathBuf::from(runtime_dir);
        if is_safe_private_dir(&candidate) {
            return candidate;
        }
    }
    env::temp_dir()
}

#[cfg(unix)]
fn is_safe_private_dir(path: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !path.is_absolute() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        return false;
    }
    // On Linux (/proc/self exists), verify directory UID matches current process UID.
    if let Ok(self_meta) = fs::symlink_metadata("/proc/self")
        && meta.uid() != self_meta.uid()
    {
        return false;
    }
    true
}

pub struct BrowserOpeners {
    #[cfg(unix)]
    directory: PathBuf,
    path: OsString,
    fallback_path: OsString,
    #[cfg(unix)]
    browser_command: OsString,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(unix)]
    requests: Option<tokio::sync::mpsc::Receiver<String>>,
}

impl BrowserOpeners {
    pub fn install() -> io::Result<Self> {
        let fallback_path = env::var_os("PATH").unwrap_or_default();

        #[cfg(unix)]
        {
            use std::{
                os::unix::{
                    fs::{PermissionsExt, symlink},
                    net::UnixListener,
                },
                thread,
            };

            let executable = env::current_exe()?;
            // Keep BROWSER usable when a login profile replaces PATH or a tmux
            // pane keeps an older PATH after its opener directory is removed.
            // The webbrowser crate splits BROWSER on whitespace and colons and
            // expands percent codes, so only use paths that survive that parsing.
            let browser_command = executable
                .to_str()
                .filter(|path| {
                    !path
                        .chars()
                        .any(|character| {
                            character.is_whitespace() || matches!(character, ':' | '%')
                        })
                })
                .map(|path| OsString::from(format!("{path} --open-url")))
                .unwrap_or_else(|| OsString::from("shellgate-open"));
            let directory =
                // Kept short: macOS limits socket paths to 103 bytes, and its
                // temporary directory already takes up half of that.
                private_temp_base().join(format!("shellgate-{}", uuid::Uuid::new_v4().simple()));
            fs::create_dir(&directory)?;
            if let Err(error) = fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)) {
                let _ = fs::remove_dir_all(&directory);
                return Err(error);
            }

            let install_result = (|| {
                for name in OPENERS {
                    symlink(&executable, directory.join(name))?;
                }

                let mut paths = vec![directory.as_os_str().to_owned()];
                paths.extend(env::split_paths(&fallback_path).map(PathBuf::into_os_string));
                let path = env::join_paths(paths)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

                let socket_path = directory.join("open.sock");
                let listener = UnixListener::bind(&socket_path)?;
                let (request_tx, requests) = tokio::sync::mpsc::channel(16);
                thread::Builder::new()
                    .name("shellgate-browser-opener".to_owned())
                    .spawn(move || serve_open_requests(listener, request_tx))?;

                Ok((path, socket_path, requests))
            })();

            match install_result {
                Ok((path, socket_path, requests)) => Ok(Self {
                    directory,
                    path,
                    fallback_path,
                    browser_command,
                    socket_path,
                    requests: Some(requests),
                }),
                Err(error) => {
                    let _ = fs::remove_dir_all(directory);
                    Err(error)
                }
            }
        }

        #[cfg(not(unix))]
        {
            Ok(Self {
                path: fallback_path.clone(),
                fallback_path,
            })
        }
    }

    pub fn path(&self) -> &OsStr {
        &self.path
    }

    pub fn fallback_path(&self) -> &OsStr {
        &self.fallback_path
    }

    #[cfg(unix)]
    pub fn browser_command(&self) -> &OsStr {
        &self.browser_command
    }

    #[cfg(unix)]
    pub fn socket_path(&self) -> &OsStr {
        self.socket_path.as_os_str()
    }

    #[cfg(unix)]
    pub fn take_requests(&mut self) -> Option<tokio::sync::mpsc::Receiver<String>> {
        self.requests.take()
    }
}

impl Drop for BrowserOpeners {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            self.requests.take();
            let _ = std::os::unix::net::UnixStream::connect(&self.socket_path);
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

/// Dispatches invocations made through the temporary opener links, or the
/// explicit `--open-url` mode. Returns `None` for normal Shellgate startup.
pub fn dispatch() -> Option<i32> {
    let mut args = env::args_os();
    let invoked_as = args.next()?;
    let invoked_as = Path::new(&invoked_as).file_name()?.to_str()?.to_owned();
    let args: Vec<OsString> = args.collect();

    if args.first().and_then(|arg| arg.to_str()) == Some("--open-url") {
        return Some(match args.get(1) {
            Some(url) => match emit_open_url(url) {
                Ok(()) => 0,
                Err(error) => report_error(error),
            },
            None => report_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--open-url requires an HTTP(S) URL",
            )),
        });
    }

    if !OPENERS.contains(&invoked_as.as_str()) {
        return None;
    }

    Some(if invoked_as == "shellgate-open" {
        match args.first() {
            Some(url) => match emit_open_url(url) {
                Ok(()) => 0,
                Err(error) => report_error(error),
            },
            None => report_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shellgate-open requires an HTTP(S) URL",
            )),
        }
    } else {
        let url_arguments =
            if invoked_as == "gio" && args.first().and_then(|arg| arg.to_str()) == Some("open") {
                &args[1..]
            } else if invoked_as == "gio" {
                &[]
            } else {
                &args[..]
            };
        match url_arguments.iter().find_map(|arg| web_url(arg)) {
            Some(url) => match emit_open_url_string(&url) {
                Ok(()) => 0,
                Err(error) => report_error(error),
            },
            None => match delegate_to_system_opener(&invoked_as, &args) {
                Ok(code) => code,
                Err(error) => report_error(error),
            },
        }
    })
}

fn emit_open_url(raw: &OsStr) -> io::Result<()> {
    let url = web_url(raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected an HTTP(S) URL"))?;
    emit_open_url_string(&url)
}

fn web_url(raw: &OsStr) -> Option<String> {
    let raw = raw.to_str()?;
    if raw.len() > MAX_URL_LENGTH || raw.chars().any(char::is_control) {
        return None;
    }

    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    let normalized = url.to_string();
    (normalized.len() <= MAX_URL_LENGTH).then_some(normalized)
}

fn emit_open_url_string(url: &str) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(socket_path) = env::var_os(SOCKET_PATH_ENV) {
        if let Ok(mut socket) = std::os::unix::net::UnixStream::connect(PathBuf::from(socket_path))
        {
            socket.write_all(url.as_bytes())?;
            return Ok(());
        }
    }

    #[cfg(unix)]
    if env::var_os("TMUX").is_some() && write_to_tmux_client(url).unwrap_or(false) {
        return Ok(());
    }

    let stdout = io::stdout();
    let mut stdout = stdout.lock();
    write!(stdout, "\x1b]777;open-url;{url}\x1b\\")?;
    stdout.flush()
}

#[cfg(unix)]
fn write_to_tmux_client(url: &str) -> io::Result<bool> {
    let Some(pane) = env::var_os("TMUX_PANE") else {
        return Ok(false);
    };
    let output = Command::new("tmux")
        .args(["display-message", "-p", "-t"])
        .arg(pane)
        .arg("#{client_tty}")
        .output()?;
    if !output.status.success() {
        return Ok(false);
    }

    let tty = String::from_utf8_lossy(&output.stdout);
    let tty = tty.trim();
    if !tty.starts_with("/dev/") || tty == "/dev/null" {
        return Ok(false);
    }
    let mut tty = fs::OpenOptions::new().write(true).open(tty)?;
    write!(tty, "\x1b]777;open-url;{url}\x1b\\")?;
    tty.flush()?;
    Ok(true)
}

#[cfg(unix)]
const SOCKET_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(unix)]
fn serve_open_requests(
    listener: std::os::unix::net::UnixListener,
    requests: tokio::sync::mpsc::Sender<String>,
) {
    while !requests.is_closed() {
        match listener.accept() {
            Ok((socket, _)) => {
                if requests.is_closed() {
                    break;
                }
                let _ = socket.set_read_timeout(Some(SOCKET_READ_TIMEOUT));
                let mut buffer = Vec::new();
                let result = socket
                    .take((MAX_URL_LENGTH + 1) as u64)
                    .read_to_end(&mut buffer);
                if result.is_err() || buffer.len() > MAX_URL_LENGTH {
                    continue;
                }
                let Ok(raw) = String::from_utf8(buffer) else {
                    continue;
                };
                if let Some(url) = web_url(OsStr::new(&raw)) {
                    let _ = requests.blocking_send(url);
                }
            }
            Err(_) => break,
        }
    }
}

fn delegate_to_system_opener(program: &str, args: &[OsString]) -> io::Result<i32> {
    let mut search_paths = env::var_os("PATH")
        .map(|path| env::split_paths(&path).collect::<Vec<_>>())
        .unwrap_or_default();
    if let Some(fallback_path) = env::var_os(FALLBACK_PATH_ENV) {
        search_paths.extend(env::split_paths(&fallback_path));
    }
    let own_executable = env::current_exe().ok();

    for directory in search_paths {
        let candidate = directory.join(program);
        if !candidate.is_file() {
            continue;
        }
        if own_executable
            .as_ref()
            .is_some_and(|own| fs::canonicalize(&candidate).ok() == fs::canonicalize(own).ok())
        {
            continue;
        }

        let status = Command::new(candidate).args(args).status()?;
        return Ok(status.code().unwrap_or(1));
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("could not find the system {program} outside Shellgate's opener directory"),
    ))
}

fn report_error(error: io::Error) -> i32 {
    eprintln!("shellgate browser opener: {error}");
    1
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    #[tokio::test]
    async fn stalled_socket_client_does_not_block_subsequent_open_requests() {
        let mut openers = BrowserOpeners::install().unwrap();
        let socket_path = PathBuf::from(openers.socket_path());
        let mut requests = openers.take_requests().unwrap();

        let _stalled = UnixStream::connect(&socket_path).unwrap();
        let mut valid = UnixStream::connect(&socket_path).unwrap();
        valid.write_all(b"https://example.com/docs").unwrap();
        drop(valid);

        let received = tokio::time::timeout(Duration::from_secs(5), requests.recv())
            .await
            .expect("opener should recover after read timeout")
            .expect("opener should forward valid URL");
        assert_eq!(received, "https://example.com/docs");
    }
}
