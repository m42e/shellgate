use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::mpsc;

use crate::opener::BrowserOpeners;

const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_millis(250);
const GRACEFUL_STOP_POLL: Duration = Duration::from_millis(10);
/// Input waiting for a program that is not reading. Far larger than any
/// sensible paste; it only bounds memory use.
const MAX_QUEUED_INPUT: usize = 8 * 1024 * 1024;
const WRITE_CHUNK: usize = 512;
const READ_CHUNK: usize = 16 * 1024;
const OUTPUT_QUEUE: usize = 4;
const INTERRUPT: &[u8] = b"\x03";

/// A program on its own PTY.
///
/// PTY reads and writes block, so each runs on its own thread. None of the
/// methods wait for the program in the terminal, except `stop`, which gives it
/// a moment to exit.
pub struct PtyProcess {
    master: Box<dyn MasterPty + Send>,
    input: Arc<InputQueue>,
    output: Option<mpsc::Receiver<Vec<u8>>>,
    pub browser_requests: Option<mpsc::Receiver<String>>,
    child: Box<dyn Child + Send + Sync>,
    _browser_openers: Option<BrowserOpeners>,
}

#[derive(Default)]
struct InputQueue {
    state: Mutex<InputState>,
    changed: Condvar,
}

#[derive(Default)]
struct InputState {
    bytes: VecDeque<u8>,
    closed: bool,
}

impl InputQueue {
    fn lock(&self) -> MutexGuard<'_, InputState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.bytes.clear();
        self.changed.notify_all();
    }

    /// Waits for the next chunk; `None` once the queue is closed.
    fn next_chunk(&self) -> Option<Vec<u8>> {
        let mut state = self
            .changed
            .wait_while(self.lock(), |state| state.bytes.is_empty() && !state.closed)
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return None;
        }
        let length = state.bytes.len().min(WRITE_CHUNK);
        Some(state.bytes.drain(..length).collect())
    }
}

impl PtyProcess {
    /// Takes the terminal output. The channel ends when the shell exits.
    pub fn take_output(&mut self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.output.take()
    }

    /// Queues input for the program without waiting for it to be read.
    pub fn send_input(&mut self, data: &[u8]) -> io::Result<()> {
        let mut state = self.input.lock();
        if state.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        // The kernel discards unread input when it sees Ctrl+C, but it cannot
        // see a Ctrl+C that is stuck behind a full input buffer. Discard first
        // so that the interrupt always gets through.
        if data == INTERRUPT && interrupt_discards_input(self.master.as_ref()) {
            state.bytes.clear();
            discard_unread_input(self.master.as_ref());
        }
        if state.bytes.len() + data.len() > MAX_QUEUED_INPUT {
            return Err(io::Error::other("too much unread terminal input"));
        }
        state.bytes.extend(data);
        self.input.changed.notify_all();
        Ok(())
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        self.master.resize(pty_size(cols, rows)).map_err(to_io)
    }

    /// Lets go of everything that could keep the program from exiting.
    ///
    /// On macOS a process cannot finish exiting until its output has been read,
    /// and the reader thread only discards output once nobody waits for it.
    /// Discarding input frees the writer thread if it is stuck on a full buffer.
    fn release(&mut self) {
        self.output = None;
        self.input.close();
        discard_unread_input(self.master.as_ref());
    }

    /// Stops the program. Drop the receiver from `take_output` first, see
    /// `release`.
    pub fn stop(&mut self) {
        self.release();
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
        self.release();
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(unix)]
fn open_terminal(master: &(dyn MasterPty + Send)) -> Option<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags, open};
    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    open(master.tty_name()?, flags, Mode::empty()).ok()
}

/// Whether Ctrl+C currently interrupts the program and drops unread input, as
/// opposed to being an ordinary key for a full-screen program.
#[cfg(unix)]
fn interrupt_discards_input(master: &(dyn MasterPty + Send)) -> bool {
    use rustix::termios::{LocalModes, SpecialCodeIndex, tcgetattr};
    open_terminal(master)
        .and_then(|terminal| tcgetattr(terminal).ok())
        .is_some_and(|settings| {
            settings.local_modes.contains(LocalModes::ISIG)
                && !settings.local_modes.contains(LocalModes::NOFLSH)
                && [settings.special_codes[SpecialCodeIndex::VINTR]] == INTERRUPT
        })
}

/// Drops input that was written to the PTY but not yet read by the program.
#[cfg(unix)]
fn discard_unread_input(master: &(dyn MasterPty + Send)) {
    use rustix::termios::{QueueSelector, tcflush};
    // Linux holds input in a second buffer in front of the terminal's own,
    // which can only be cleared from the master side.
    #[cfg(target_os = "linux")]
    if let Some(fd) = master.as_raw_fd() {
        // SAFETY: `master` owns the descriptor and is borrowed for this call.
        let fd = unsafe { rustix::fd::BorrowedFd::borrow_raw(fd) };
        let _ = tcflush(fd, QueueSelector::OFlush);
    }
    if let Some(terminal) = open_terminal(master) {
        let _ = tcflush(terminal, QueueSelector::IFlush);
    }
}

#[cfg(not(unix))]
fn interrupt_discards_input(_master: &(dyn MasterPty + Send)) -> bool {
    false
}

#[cfg(not(unix))]
fn discard_unread_input(_master: &(dyn MasterPty + Send)) {}

pub fn spawn_shell_sized(cols: u16, rows: u16) -> io::Result<PtyProcess> {
    // Tests must not type into the developer's own shell setup and history.
    let shell = if cfg!(test) {
        "/bin/sh".to_owned()
    } else {
        login_shell()
    };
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

fn to_io(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

fn pty_size(cols: u16, rows: u16) -> PtySize {
    PtySize {
        rows: rows.clamp(1, 250),
        cols: cols.clamp(1, 500),
        pixel_width: 0,
        pixel_height: 0,
    }
}

fn spawn_sized(command: CommandBuilder, cols: u16, rows: u16) -> io::Result<PtyProcess> {
    let pair = native_pty_system()
        .openpty(pty_size(cols, rows))
        .map_err(to_io)?;
    let reader = pair.master.try_clone_reader().map_err(to_io)?;
    let writer = input_writer(pair.master.as_ref())?;
    let child = pair.slave.spawn_command(command).map_err(to_io)?;
    drop(pair.slave);

    // Built before the threads start, so that a failure below stops the program.
    let (output_tx, output_rx) = mpsc::channel(OUTPUT_QUEUE);
    let process = PtyProcess {
        master: pair.master,
        input: Arc::default(),
        output: Some(output_rx),
        browser_requests: None,
        child,
        _browser_openers: None,
    };
    thread::Builder::new()
        .name("pty-reader".into())
        .spawn(move || read_output(reader, &output_tx))?;
    let input = process.input.clone();
    thread::Builder::new()
        .name("pty-writer".into())
        .spawn(move || write_input(writer, &input))?;
    Ok(process)
}

/// `take_writer` would type Enter and Ctrl+D into the terminal when dropped,
/// which runs a half-typed command when its tab closes.
#[cfg(unix)]
fn input_writer(master: &(dyn MasterPty + Send)) -> io::Result<Box<dyn Write + Send>> {
    let fd = master
        .as_raw_fd()
        .ok_or_else(|| io::Error::other("the PTY has no file descriptor"))?;
    // SAFETY: `master` owns the descriptor and is borrowed for this call.
    let fd = unsafe { rustix::fd::BorrowedFd::borrow_raw(fd) };
    Ok(Box::new(std::fs::File::from(fd.try_clone_to_owned()?)))
}

#[cfg(not(unix))]
fn input_writer(master: &(dyn MasterPty + Send)) -> io::Result<Box<dyn Write + Send>> {
    master.take_writer().map_err(to_io)
}

fn read_output(mut reader: Box<dyn Read + Send>, output: &mpsc::Sender<Vec<u8>>) {
    let mut buffer = [0u8; READ_CHUNK];
    let mut wanted = true;
    // Reads to the end even when nobody wants the output; see `release`.
    loop {
        match reader.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Ok(0) | Err(_) => break,
            Ok(length) if wanted => {
                wanted = output.blocking_send(buffer[..length].to_vec()).is_ok();
            }
            Ok(_) => {}
        }
    }
}

fn write_input(mut writer: Box<dyn Write + Send>, input: &InputQueue) {
    while let Some(chunk) = input.next_chunk() {
        if writer.write_all(&chunk).is_err() {
            input.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_QUEUED_INPUT, PtyProcess, spawn};
    use portable_pty::CommandBuilder;
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc;

    fn shell(script: &str) -> PtyProcess {
        let mut command = CommandBuilder::new("/bin/sh");
        command.arg("-c");
        command.arg(script);
        spawn(command).unwrap()
    }

    /// Reads output until it contains `needle`; panics if it never does.
    async fn wait_for(output: &mut mpsc::Receiver<Vec<u8>>, needle: &str) {
        let mut seen = String::new();
        let search = async {
            while let Some(bytes) = output.recv().await {
                seen.push_str(&String::from_utf8_lossy(&bytes));
                if seen.contains(needle) {
                    return true;
                }
            }
            false
        };
        let found = tokio::time::timeout(Duration::from_secs(10), search).await;
        assert_eq!(found, Ok(true), "no {needle:?} in PTY output: {seen:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn child_process_receives_a_real_terminal() {
        let mut pty = shell("test -t 0 && printf PTY_OK");
        wait_for(&mut pty.take_output().unwrap(), "PTY_OK").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interrupt_gets_past_unread_input() {
        let mut pty =
            shell("trap 'echo INTERRUPTED; exit' INT; echo READY; while :; do sleep 1; done");
        let mut output = pty.take_output().unwrap();
        wait_for(&mut output, "READY").await;

        let started = Instant::now();
        pty.send_input("x\n".repeat(50_000).as_bytes()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(1), "input blocked");
        tokio::time::sleep(Duration::from_millis(300)).await;
        pty.send_input(b"\x03").unwrap();
        wait_for(&mut output, "INTERRUPTED").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_works_with_unread_input_and_ends_the_writer() {
        let mut pty = shell("echo READY; sleep 30");
        wait_for(&mut pty.take_output().unwrap(), "READY").await;
        pty.send_input("x\n".repeat(50_000).as_bytes()).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let input = pty.input.clone();
        let started = Instant::now();
        pty.stop();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(pty.send_input(b"x").is_err());
        drop(pty);
        // The writer thread holds the only other reference.
        while std::sync::Arc::strong_count(&input) > 1 {
            assert!(started.elapsed() < Duration::from_secs(5), "writer stuck");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn queued_input_is_bounded() {
        let mut pty = shell("sleep 30");
        assert!(pty.send_input(&vec![b'x'; MAX_QUEUED_INPUT + 1]).is_err());
        assert!(pty.send_input(b"x").is_ok());
    }

    #[test]
    fn login_shell_is_an_absolute_executable_path_on_unix() {
        #[cfg(unix)]
        assert!(super::login_shell().starts_with('/'));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_sends_sighup_before_forcing_kill() {
        let mut pty = shell("trap 'printf HUP_OK; exit 0' HUP; printf READY; read -r line");
        let mut output = pty.take_output().unwrap();
        wait_for(&mut output, "READY").await;
        let stopped = tokio::task::spawn_blocking(move || pty.stop());
        wait_for(&mut output, "HUP_OK").await;
        drop(output);
        stopped.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_does_not_run_a_half_typed_command() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("created");
        let mut command = CommandBuilder::new("/bin/bash");
        command.args(["--noprofile", "--norc", "-i"]);
        command.env("HISTFILE", "");
        command.env("PS1", "READY");
        let mut pty = spawn(command).unwrap();
        let mut output = pty.take_output().unwrap();
        wait_for(&mut output, "READY").await;
        pty.send_input(format!("echo > '{}' # typed", file.display()).as_bytes())
            .unwrap();
        wait_for(&mut output, "typed").await;
        drop(output);
        tokio::task::spawn_blocking(move || pty.stop()).await.unwrap();
        assert!(!file.exists());
    }

    /// On macOS, waiting for a program with unread output used to hang.
    #[cfg(unix)]
    #[tokio::test]
    async fn stop_works_with_unread_output() {
        let mut pty = shell("trap '' HUP; while :; do echo xxxxxxxxxxxxxxxxxxxxxxxx; done");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = Instant::now();
        pty.stop();
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
