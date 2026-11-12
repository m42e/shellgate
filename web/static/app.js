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
let terminal;
let fitAddon;
let socket;
let resizeObserver;

async function api(path, { method = 'GET', body } = {}) {
  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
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

async function refreshAuthView() {
  try {
    const status = await api('/api/status');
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
    allowTransparency: false,
    convertEol: false,
    cursorBlink: true,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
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

function fitTerminal() {
  if (!terminal || terminalShell.hidden || !fitAddon) return;
  try {
    fitAddon.fit();
  } catch {
    // The fit add-on can run before the browser has assigned a layout box.
  }
}

function connectTerminal() {
  if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;
  const url = new URL('/api/terminal', location.href);
  url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  socket = new WebSocket(url);
  socket.binaryType = 'arraybuffer';
  socket.addEventListener('open', () => {
    terminalStatus.hidden = true;
    fitTerminal();
    sendResize();
    terminal.focus();
    terminal.write('\r\n\x1b[90mShellgate PTY connected. Run tmux as usual; your tmux server keeps sessions alive after disconnect.\x1b[0m\r\n\r\n');
  });
  socket.addEventListener('message', event => {
    if (typeof event.data === 'string') terminal.write(event.data);
    else terminal.write(new Uint8Array(event.data));
  });
  socket.addEventListener('close', () => {
    terminalStatus.textContent = 'Disconnected — reconnect';
    terminalStatus.hidden = false;
  });
  socket.addEventListener('error', () => {
    terminalStatus.textContent = 'Connection error — click to reconnect';
    terminalStatus.hidden = false;
  });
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
  terminalStatus.hidden = true;
  connectTerminal();
});
document.querySelector('#logout-button').addEventListener('click', async () => {
  try {
    await api('/api/logout', { method: 'POST', body: {} });
  } finally {
    socket?.close();
    socket = undefined;
    terminalShell.hidden = true;
    authView.hidden = false;
    await refreshAuthView();
  }
});

document.addEventListener('fullscreenchange', () => requestAnimationFrame(fitTerminal));
window.addEventListener('beforeunload', () => {
  resizeObserver?.disconnect();
  socket?.close();
});

if (!window.isSecureContext) {
  showError(new Error('Passkeys require HTTPS, or localhost for local access.'));
} else if (!window.PublicKeyCredential) {
  showError(new Error('This browser does not support passkeys.'));
} else {
  await refreshAuthView();
}
