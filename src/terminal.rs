use std::{
    io::{self, Read, Write},
    thread,
    time::{Duration, Instant},
};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

use crate::opener::BrowserOpeners;

const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_millis(250);
const GRACEFUL_STOP_POLL: Duration = Duration::from_millis(10);

pub struct PtyProcess {
    pub master: Box<dyn MasterPty + Send>,
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    pub browser_requests: Option<tokio::sync::mpsc::Receiver<String>>,
    child: Box<dyn Child + Send + Sync>,
    _browser_openers: Option<BrowserOpeners>,
}

impl PtyProcess {
    pub fn stop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        #[cfg(unix)]
        if let Some(pid) = self.child.process_id() {
            let _ = std::process::Command::new("kill")
                .args(["-s", "HUP", "--", &format!("-{pid}"), &pid.to_string()])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
            while Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    return;
                }
                thread::sleep(GRACEFUL_STOP_POLL);
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for PtyProcess {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub fn spawn_shell_sized(cols: u16, rows: u16) -> io::Result<PtyProcess> {
    let shell = login_shell();
    let mut command = CommandBuilder::new(shell);
    command.arg("-l");
    command.env("TERM", "xterm-256color");
    command.env("COLORTERM", "truecolor");

    let mut browser_openers = match BrowserOpeners::install() {
        Ok(openers) => Some(openers),
        Err(error) => {
            tracing::warn!(%error, "could not install Shellgate browser openers");
            None
        }
    };
    #[cfg(unix)]
    if let Some(openers) = &browser_openers {
        command.env("PATH", openers.path());
        command.env("BROWSER", openers.browser_command());
        command.env("SHELLGATE_OPEN_FALLBACK_PATH", openers.fallback_path());
        command.env("SHELLGATE_OPEN_SOCKET", openers.socket_path());
    }

    let mut process = spawn_sized(command, cols, rows)?;
    #[cfg(unix)]
    if let Some(openers) = &mut browser_openers {
        process.browser_requests = openers.take_requests();
    }
    process._browser_openers = browser_openers;
    Ok(process)
}

fn login_shell() -> String {
    #[cfg(unix)]
    {
        std::env::var("SHELL")
            .ok()
            .filter(|path| path.starts_with('/') && std::path::Path::new(path).is_file())
            .unwrap_or_else(|| "/bin/sh".to_owned())
    }
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".to_owned())
    }
}

#[cfg(test)]
fn spawn(command: CommandBuilder) -> io::Result<PtyProcess> {
    spawn_sized(command, 120, 36)
}

fn spawn_sized(command: CommandBuilder, cols: u16, rows: u16) -> io::Result<PtyProcess> {
    let system = native_pty_system();
    let pair = system
        .openpty(PtySize {
            rows: rows.clamp(1, 250),
            cols: cols.clamp(1, 500),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|error| io::Error::other(error.to_string()))?;
    let child = pair
        .slave
        .spawn_command(command)
        .map_err(|error| io::Error::other(error.to_string()))?;
    drop(pair.slave);
    let master = pair.master;
    let reader = master
        .try_clone_reader()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let writer = master
        .take_writer()
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(PtyProcess {
        master,
        reader,
        writer,
        browser_requests: None,
        child,
        _browser_openers: None,
    })
}

#[cfg(test)]
mod tests {
    use super::spawn;
    use portable_pty::CommandBuilder;
    use std::io::Read;

    #[cfg(unix)]
    #[test]
    fn child_process_receives_a_real_terminal() {
        let mut command = CommandBuilder::new("/bin/sh");
        command.arg("-c");
        command.arg("test -t 0 && printf PTY_OK");
        let mut child = spawn(command).unwrap();
        let mut output = String::new();
        child.reader.read_to_string(&mut output).unwrap();
        let status = child.child.wait().unwrap();
        assert!(status.success());
        assert!(
            output.contains("PTY_OK"),
            "unexpected PTY output: {output:?}"
        );
    }

    #[test]
    fn login_shell_is_an_absolute_executable_path_on_unix() {
        #[cfg(unix)]
        assert!(super::login_shell().starts_with('/'));
    }

    #[cfg(unix)]
    #[test]
    fn stop_sends_sighup_before_forcing_kill() {
        let mut command = CommandBuilder::new("/bin/sh");
        command.arg("-c");
        command.arg("trap 'printf HUP_OK; exit 0' HUP; printf READY; while :; do sleep 1; done");
        let mut child = spawn(command).unwrap();
        let mut ready = [0u8; 5];
        child.reader.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"READY");

        child.stop();
        let mut rest = String::new();
        child.reader.read_to_string(&mut rest).unwrap();
        assert!(
            rest.contains("HUP_OK"),
            "expected SIGHUP handler output, got: {rest:?}"
        );
    }
}
