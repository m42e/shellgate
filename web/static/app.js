import {
  credentialToJSON,
  decodeCreationOptions,
  decodeRequestOptions,
} from '/webauthn.js';

const authView = document.querySelector('#auth-view');
const setupPanel = document.querySelector('#setup-panel');
const loginPanel = document.querySelector('#login-panel');
const authError = document.querySelector('#auth-error');
const terminalShell = document.querySelector('#terminal-shell');
const terminalContainer = document.querySelector('#terminal-container');
const terminalStatus = document.querySelector('#terminal-status');
const browserOpenNotice = document.querySelector('#browser-open-notice');
const RECONNECT_INITIAL_DELAY_MS = 1000;
const RECONNECT_MAX_DELAY_MS = 30_000;
let terminal;
let fitAddon;
let socket;
let resizeObserver;
let reconnectTimer;
let browserOpenNoticeTimer;
let reconnectDelayMs = RECONNECT_INITIAL_DELAY_MS;
let returningToLogin = false;

async function api(path, { method = 'GET', body, signal } = {}) {
  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error || `Request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function showError(error, node = authError) {
  node.textContent = error instanceof DOMException && error.name === 'NotAllowedError'
    ? 'Passkey request was cancelled or timed out.'
    : error.message || 'Something went wrong.';
  node.hidden = false;
}

async function refreshAuthView({ resumeSession = false } = {}) {
  try {
    const status = await api('/api/status');
    if (resumeSession && status.initialized) {
      try {
        await api('/api/session');
        await openTerminal();
        return;
      } catch {
        // No active session; fall through to the passkey login panel.
      }
    }
    setupPanel.hidden = status.initialized;
    loginPanel.hidden = !status.initialized;
    if (!status.initialized && status.setupCodeExpiresInSeconds === 0) {
      authError.textContent = 'The setup code expired. Restart Shellgate to create a new one.';
      authError.hidden = false;
    }
  } catch (error) {
    showError(error);
  }
}

async function registerPasskey(startPath, finishPath, body = {}) {
  const challenge = await api(startPath, { method: 'POST', body });
  const credential = await navigator.credentials.create({
    publicKey: decodeCreationOptions(challenge.options),
  });
  if (!credential) throw new Error('The authenticator returned no credential.');
  return api(finishPath, {
    method: 'POST',
    body: {
      challengeId: challenge.challengeId,
      credential: credentialToJSON(credential),
      ...body,
    },
  });
}

async function signIn() {
  const challenge = await api('/api/auth/start', { method: 'POST' });
  const credential = await navigator.credentials.get({
    publicKey: decodeRequestOptions(challenge.options),
  });
  if (!credential) throw new Error('The authenticator returned no assertion.');
  await api('/api/auth/finish', {
    method: 'POST',
    body: {
      challengeId: challenge.challengeId,
      credential: credentialToJSON(credential),
    },
  });
  await openTerminal();
}

function initializeTerminal() {
  if (terminal) return;
  terminal = new window.Terminal({
    allowProposedApi: true,
    allowTransparency: false,
    convertEol: false,
    cursorBlink: true,
    fontFamily: '"Hack Nerd Font Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
    fontSize: 15,
    lineHeight: 1.25,
    scrollback: 5000,
    theme: {
      background: '#10141b',
      foreground: '#e2e8f0',
      cursor: '#7dd3fc',
      selectionBackground: '#31516a',
      black: '#111827', red: '#f87171', green: '#86efac', yellow: '#fde68a',
      blue: '#93c5fd', magenta: '#d8b4fe', cyan: '#67e8f9', white: '#e2e8f0',
      brightBlack: '#64748b', brightRed: '#fca5a5', brightGreen: '#bbf7d0',
      brightYellow: '#fef08a', brightBlue: '#bfdbfe', brightMagenta: '#e9d5ff',
      brightCyan: '#a5f3fc', brightWhite: '#ffffff',
    },
  });
  fitAddon = new window.FitAddon.FitAddon();
  terminal.loadAddon(fitAddon);
  terminal.open(terminalContainer);
  terminal.parser.registerOscHandler(777, handleBrowserOpen);
  terminal.attachCustomKeyEventHandler(event => {
    if (event.type !== 'keydown') return true;
    const modifier = event.ctrlKey || event.metaKey;
    if (modifier && event.shiftKey && event.code === 'KeyC') {
      const selection = terminal.getSelection();
      if (selection) navigator.clipboard?.writeText(selection).catch(() => {});
      return false;
    }
    if (modifier && event.shiftKey && event.code === 'KeyV') {
      navigator.clipboard?.readText().then(text => terminal.paste(text)).catch(() => {});
      return false;
    }
    if (modifier && event.shiftKey && event.code === 'KeyF') {
      toggleFullscreen();
      return false;
    }
    return true;
  });
  resizeObserver = new ResizeObserver(() => fitTerminal());
  resizeObserver.observe(terminalContainer);
  window.addEventListener('resize', fitTerminal);
  terminal.onData(data => send({ type: 'input', data }));
  terminal.onResize(({ cols, rows }) => send({ type: 'resize', cols, rows }));
}

let uploading = false;
const uploadStatus = document.querySelector('#upload-status');

// Prevent the browser from navigating to dropped files, including outside the terminal.
window.addEventListener('dragover', event => {
  if (event.dataTransfer?.types.includes('Files')) event.preventDefault();
});
window.addEventListener('drop', event => {
  if (event.dataTransfer?.types.includes('Files')) event.preventDefault();
});
terminalShell.addEventListener('dragover', event => {
  if (!event.dataTransfer?.types.includes('Files')) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = uploading ? 'none' : 'copy';
});
terminalShell.addEventListener('drop', async event => {
  const files = Array.from(event.dataTransfer?.files || []);
  if (!files.length) return;
  event.preventDefault();
  if (uploading) return;
  const connection = socket;
  uploadStatus.hidden = false;
  if (connection?.readyState !== WebSocket.OPEN) {
    uploadStatus.textContent = 'Connect the terminal before uploading files.';
    return;
  }
  uploading = true;
  try {
    if (files.some(file => file.size > 50 * 1024 * 1024)) {
      throw new Error('Files must be 50 MiB or smaller.');
    }
    const paths = [];
    for (const [index, file] of files.entries()) {
      uploadStatus.textContent = `Uploading ${index + 1}/${files.length}: ${file.name}…`;
      const response = await fetch(`/api/upload?name=${encodeURIComponent(file.name)}`, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/octet-stream' }, body: file,
      });
      const data = await response.json();
      if (!response.ok) {
        if (response.status === 401) await returnToLogin();
        throw new Error(data.error || 'Upload failed.');
      }
      paths.push(data.path);
    }
    if (socket !== connection || connection.readyState !== WebSocket.OPEN || terminalShell.hidden) {
      throw new Error(`Files uploaded, but the terminal disconnected. Paths: ${paths.join(' ')}`);
    }
    terminal.paste(paths.map(path => "'" + path.replaceAll("'", "'\\''") + "'").join(' ') + ' ');
    terminal.focus();
    uploadStatus.textContent = `Uploaded ${files.length} file(s). Paths pasted into the terminal.`;
  } catch (error) {
    uploadStatus.textContent = error.message || 'Upload failed.';
  } finally {
    uploading = false;
  }
});

function handleBrowserOpen(payload) {
  const separator = payload.indexOf(';');
  if (separator < 0 || payload.slice(0, separator) !== 'open-url') return false;

  let destination;
  try {
    destination = new URL(payload.slice(separator + 1));
  } catch {
    return true;
  }
  if (!['http:', 'https:'].includes(destination.protocol) || !destination.hostname) return true;

  openBrowserTab(destination.href);
  return true;
}

function openBrowserTab(url) {
  let destination;
  try {
    destination = new URL(url);
  } catch {
    return;
  }
  if (!['http:', 'https:'].includes(destination.protocol) || !destination.hostname) return;

  try {
    const tab = window.open('about:blank', '_blank');
    if (tab) {
      tab.opener = null;
      tab.location.replace(destination.href);
      browserOpenNotice.hidden = true;
      return;
    }
  } catch {
    // Show a link below if the browser rejects the new tab.
  }

  showBrowserOpenLink(destination.href);
}

function showBrowserOpenLink(url) {
  window.clearTimeout(browserOpenNoticeTimer);
  const link = document.createElement('a');
  link.href = url;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.textContent = 'Open in a new tab';
  browserOpenNotice.replaceChildren(
    document.createTextNode('The browser blocked a new tab. '),
    link,
  );
  browserOpenNotice.hidden = false;
  browserOpenNoticeTimer = window.setTimeout(() => {
    browserOpenNotice.hidden = true;
  }, 15_000);
}

function fitTerminal() {
  if (!terminal || terminalShell.hidden || !fitAddon) return;
  try {
    fitAddon.fit();
  } catch {
    // The fit add-on can run before the browser has assigned a layout box.
  }
}

function connectTerminal() {
  if (terminalShell.hidden || returningToLogin) return;
  if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;
  clearReconnectTimer();
  const url = new URL('/api/terminal', location.href);
  url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const connection = new WebSocket(url);
  socket = connection;
  connection.binaryType = 'arraybuffer';
  connection.addEventListener('open', () => {
    if (socket !== connection || terminalShell.hidden) {
      connection.close();
      return;
    }
    reconnectDelayMs = RECONNECT_INITIAL_DELAY_MS;
    terminalStatus.hidden = true;
    fitTerminal();
    sendResize();
    terminal.focus();
    terminal.write('\r\n\x1b[90mShellgate PTY connected. Run tmux as usual; your tmux server keeps sessions alive after disconnect.\x1b[0m\r\n\r\n');
  });
  connection.addEventListener('message', event => {
    if (socket !== connection) return;
    if (typeof event.data === 'string') {
      let control;
      try { control = JSON.parse(event.data); } catch {}
      if (control?.type === 'open-url') {
        openBrowserTab(control.url);
        return;
      }
      terminal.write(event.data);
    } else terminal.write(new Uint8Array(event.data));
  });
  connection.addEventListener('close', () => {
    if (socket !== connection) return;
    socket = undefined;
    void reconnectAfterDisconnect();
  });
  connection.addEventListener('error', () => {
    if (socket !== connection || terminalShell.hidden) return;
    terminalStatus.textContent = 'Connection lost — checking session…';
    terminalStatus.hidden = false;
  });
}

function clearReconnectTimer() {
  if (reconnectTimer !== undefined) {
    window.clearTimeout(reconnectTimer);
    reconnectTimer = undefined;
  }
}

async function checkSession() {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 5000);
  try {
    await api('/api/session', { signal: controller.signal });
    return true;
  } catch (error) {
    if (error.status === 401) {
      await returnToLogin();
      return false;
    }
    return null;
  } finally {
    window.clearTimeout(timeout);
  }
}

async function reconnectAfterDisconnect() {
  if (terminalShell.hidden || returningToLogin) return;
  terminalStatus.textContent = 'Connection lost — checking session…';
  terminalStatus.hidden = false;
  const sessionActive = await checkSession();
  if (sessionActive === false || terminalShell.hidden) return;
  scheduleReconnect();
}

function scheduleReconnect() {
  if (reconnectTimer !== undefined || terminalShell.hidden || returningToLogin) return;
  const delay = reconnectDelayMs;
  reconnectDelayMs = Math.min(reconnectDelayMs * 2, RECONNECT_MAX_DELAY_MS);
  terminalStatus.textContent = `Disconnected — retrying in ${Math.ceil(delay / 1000)}s (click to retry now)`;
  terminalStatus.hidden = false;
  reconnectTimer = window.setTimeout(async () => {
    reconnectTimer = undefined;
    if (terminalShell.hidden || returningToLogin) return;
    const sessionActive = await checkSession();
    if (sessionActive === false || terminalShell.hidden) return;
    connectTerminal();
  }, delay);
}

async function retryTerminalNow() {
  if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) {
    terminalStatus.hidden = true;
    return;
  }
  clearReconnectTimer();
  const sessionActive = await checkSession();
  if (sessionActive === false || terminalShell.hidden) return;
  reconnectDelayMs = RECONNECT_INITIAL_DELAY_MS;
  terminalStatus.hidden = true;
  connectTerminal();
}

async function returnToLogin() {
  if (returningToLogin) return;
  returningToLogin = true;
  clearReconnectTimer();
  terminalShell.hidden = true;
  authView.hidden = false;
  const expiredSocket = socket;
  socket = undefined;
  expiredSocket?.close(1000, 'Session expired');
  terminal?.reset();
  try {
    await api('/api/logout', { method: 'POST', body: {} });
  } catch {
    // The session is already invalid; keep the login view available if logout cannot reach the server.
  }
  authError.textContent = 'Your session expired. Sign in again.';
  authError.hidden = false;
  await refreshAuthView();
  returningToLogin = false;
}

function send(value) {
  if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify(value));
}

function sendResize() {
  if (terminal) send({ type: 'resize', cols: terminal.cols, rows: terminal.rows });
}

async function openTerminal() {
  authView.hidden = true;
  terminalShell.hidden = false;
  if (document.fonts?.load) {
    await Promise.all([
      document.fonts.load('15px "Hack Nerd Font Mono"'),
      document.fonts.load('bold 15px "Hack Nerd Font Mono"'),
    ]).catch(() => {});
  }
  initializeTerminal();
  fitTerminal();
  connectTerminal();
  terminal.focus();
}

async function toggleFullscreen() {
  try {
    if (document.fullscreenElement) await document.exitFullscreen();
    else await terminalShell.requestFullscreen();
    requestAnimationFrame(fitTerminal);
  } catch (error) {
    showError(error, terminalStatus);
  }
}

document.querySelector('#setup-button').addEventListener('click', async () => {
  authError.hidden = true;
  const bootstrapToken = document.querySelector('#bootstrap-code').value.trim();
  if (!bootstrapToken) return showError(new Error('Enter the one-time setup code.'));
  try {
    await registerPasskey('/api/setup/register/start', '/api/setup/register/finish', { bootstrapToken });
    await openTerminal();
  } catch (error) {
    showError(error);
  }
});

document.querySelector('#login-button').addEventListener('click', async () => {
  authError.hidden = true;
  try {
    await signIn();
  } catch (error) {
    showError(error);
  }
});

document.querySelector('#add-passkey').addEventListener('click', async () => {
  terminalStatus.hidden = true;
  try {
    await registerPasskey('/api/passkeys/register/start', '/api/passkeys/register/finish');
    terminalStatus.textContent = 'Passkey added.';
    terminalStatus.hidden = false;
    window.setTimeout(() => { terminalStatus.hidden = true; }, 2500);
  } catch (error) {
    terminalStatus.textContent = error.message;
    terminalStatus.hidden = false;
  }
});

document.querySelector('#fullscreen-button').addEventListener('click', toggleFullscreen);
document.querySelector('#terminal-status').addEventListener('click', () => {
  void retryTerminalNow();
});
document.querySelector('#logout-button').addEventListener('click', async () => {
  clearReconnectTimer();
  terminalShell.hidden = true;
  authView.hidden = false;
  const loggedOutSocket = socket;
  socket = undefined;
  loggedOutSocket?.close();
  terminal?.reset();
  try {
    await api('/api/logout', { method: 'POST', body: {} });
  } catch (error) {
    showError(error);
  } finally {
    await refreshAuthView();
  }
});

document.addEventListener('fullscreenchange', () => requestAnimationFrame(fitTerminal));
window.addEventListener('beforeunload', () => {
  clearReconnectTimer();
  resizeObserver?.disconnect();
  terminalShell.hidden = true;
  const pageSocket = socket;
  socket = undefined;
  pageSocket?.close();
});

if (!window.isSecureContext) {
  showError(new Error('Passkeys require HTTPS, or localhost for local access.'));
} else if (!window.PublicKeyCredential) {
  showError(new Error('This browser does not support passkeys.'));
} else {
  await refreshAuthView({ resumeSession: true });
}
