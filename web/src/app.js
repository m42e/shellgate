import {
  credentialToJSON,
  decodeCreationOptions,
  decodeRequestOptions,
  utf8Bytes,
} from '/webauthn.js';
import {
  PTY_PLAIN_ERROR,
  PTY_PLAIN_OPEN_URL,
  PTY_PLAIN_OUTPUT,
  PTY_PLAIN_READY,
  UPLOAD_CHUNK_PLAIN_BYTES,
  createEphemeralClientKey,
  establishClientE2eeSession,
  splitInput,
  validateAndQuoteUploadPath,
} from '/e2ee.js';

const authView = document.querySelector('#auth-view');
const setupPanel = document.querySelector('#setup-panel');
const loginPanel = document.querySelector('#login-panel');
const authError = document.querySelector('#auth-error');
const terminalShell = document.querySelector('#terminal-shell');
const terminalContainer = document.querySelector('#terminal-container');
const terminalStatus = document.querySelector('#terminal-status');
const browserOpenNotice = document.querySelector('#browser-open-notice');
const uploadStatus = document.querySelector('#upload-status');
const clipboardNotice = document.querySelector('#clipboard-notice');
const clipboardNoticeMessage = document.querySelector('#clipboard-notice-message');
const clipboardCopyButton = document.querySelector('#clipboard-copy-button');
const clipboardDismissButton = document.querySelector('#clipboard-dismiss-button');
const tabsBar = document.querySelector('#tabs-bar');
const hostSelect = document.querySelector('#host-select');
const toolbarHostLabel = document.querySelector('#toolbar-host-label');
const toolbarDot = document.querySelector('#toolbar-dot');

const hostsModal = document.querySelector('#hosts-modal');
const hostsModalAlert = document.querySelector('#hosts-modal-alert');
const hostsList = document.querySelector('#hosts-list');
const enrollForm = document.querySelector('#enroll-form');
const enrollOutput = document.querySelector('#enroll-output');
const forwardForm = document.querySelector('#forward-form');
const forwardPort = document.querySelector('#forward-port');
const forwardAlert = document.querySelector('#forward-alert');
const forwardList = document.querySelector('#forward-list');

const passkeysModal = document.querySelector('#passkeys-modal');
const passkeysModalAlert = document.querySelector('#passkeys-modal-alert');
const passkeysList = document.querySelector('#passkeys-list');
const passkeyName = document.querySelector('#passkey-name');

const RECONNECT_INITIAL_DELAY_MS = 1000;
const RECONNECT_MAX_DELAY_MS = 30_000;
const MAX_URL_NOTICES_PER_WINDOW = 5;
const MAX_OSC52_BYTES = 1024 * 1024;
// Hosts refuse terminals larger than this.
const MAX_COLS = 500;
const MAX_ROWS = 250;

const decoder = new TextDecoder();

let hosts = [];
const tabs = new Map();
const seenHostKeys = new Map();
let activeTabId = null;
let tabCounter = 0;
let browserOpenNoticeTimer;
let clipboardNoticeTimer;
let clipboardNoticeText = null;
let clipboardNoticeTabId = null;
let returningToLogin = false;
let reconnectingPaused = false;
let uploading = false;

async function api(path, { method = 'GET', body, rawBody, headers, signal } = {}) {
  const reqHeaders = { ...(headers || {}) };
  let payload;
  if (rawBody !== undefined) {
    payload = rawBody;
  } else if (body !== undefined) {
    reqHeaders['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: reqHeaders,
    body: payload,
    signal,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error || `Request failed (${response.status})`);
    error.status = response.status;
    error.code = data.error;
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
        await openWorkspace();
        return;
      } catch {
        // No active session; fall through to passkey login panel.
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

async function performPasskeyAssertion() {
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
}

async function signIn() {
  await performPasskeyAssertion();
  await openWorkspace();
}

async function withFreshAuthRetry(fn) {
  try {
    return await fn();
  } catch (error) {
    if (error.status === 401 && error.code === 'recent_passkey_sign_in_required') {
      await performPasskeyAssertion();
      return fn();
    }
    throw error;
  }
}

async function refreshHosts() {
  const data = await api('/api/hosts');
  hosts = data.hosts || [];
  renderHostSelect();
  if (!hostsModal.hidden) renderHostsModal();
}

function renderHostSelect() {
  const current = hostSelect.value;
  hostSelect.replaceChildren();
  for (const host of hosts) {
    const opt = document.createElement('option');
    opt.value = host.id;
    opt.textContent = host.online ? host.name : `${host.name} (offline)`;
    opt.disabled = !host.online;
    hostSelect.appendChild(opt);
  }
  if (hosts.some(h => h.id === current && h.online)) {
    hostSelect.value = current;
  } else {
    const firstOnline = hosts.find(h => h.online);
    if (firstOnline) hostSelect.value = firstOnline.id;
  }
}

function createTabTerminal(tab) {
  const pane = document.createElement('div');
  pane.className = 'terminal-pane';
  pane.hidden = true;
  terminalContainer.appendChild(pane);

  const terminal = new window.Terminal({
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
  const fitAddon = new window.FitAddon.FitAddon();
  terminal.loadAddon(fitAddon);
  terminal.open(pane);
  terminal.parser.registerOscHandler(777, payload => handleOscBrowserOpen(tab, payload));
  terminal.parser.registerOscHandler(52, payload => handleOscClipboard(tab, payload));
  terminal.attachCustomKeyEventHandler(event => {
    if (event.type !== 'keydown') return true;
    const macCopy = isMacPlatform() && event.metaKey && !event.shiftKey && event.code === 'KeyC';
    const controlCopy = event.ctrlKey && event.shiftKey && event.code === 'KeyC';
    if (macCopy || controlCopy) {
      event.preventDefault();
      event.stopPropagation();
      const selection = terminal.getSelection();
      const text = selection || tab.pendingClipboardText;
      if (!text) {
        showClipboardNotice('Select terminal text or copy text in tmux first.');
        return false;
      }
      void writeClipboardText(text, true).then(() => {
        if (tab.pendingClipboardText === text) tab.pendingClipboardText = null;
        showClipboardNotice('Copied to clipboard.', { timeout: 1800 });
      }).catch(() => {
        showClipboardNotice('Clipboard access was blocked. Use Copy to retry.', {
          text,
          tabId: tab.id,
        });
      });
      return false;
    }
    const modifier = event.ctrlKey || event.metaKey;
    if (modifier && event.shiftKey && event.code === 'KeyV') {
      // The browser pastes on this shortcut as well, which would insert the text twice.
      event.preventDefault();
      if (event.repeat) return false;
      navigator.clipboard?.readText().then(text => terminal.paste(text)).catch(() => {
        showClipboardNotice('Clipboard access was blocked. Check the browser clipboard permission.');
      });
      return false;
    }
    if (modifier && event.shiftKey && event.code === 'KeyF') {
      event.preventDefault();
      if (event.repeat) return false;
      toggleFullscreen();
      return false;
    }
    return true;
  });
  const resizeObserver = new ResizeObserver(() => fitTab(tab));
  resizeObserver.observe(pane);

  terminal.onData(data => {
    for (const piece of splitInput(data)) enqueueSend(tab, e2ee => e2ee.encryptInput(piece));
  });
  terminal.onResize(({ cols, rows }) => enqueueSend(tab, e2ee => e2ee.encryptResize(cols, rows)));

  tab.pane = pane;
  tab.terminal = terminal;
  tab.fitAddon = fitAddon;
  tab.resizeObserver = resizeObserver;
}

function enqueueSend(tab, produceEncrypted) {
  const { socket, e2ee } = tab;
  if (!tab.ready || socket?.readyState !== WebSocket.OPEN || !e2ee) return;
  tab.sendQueue = tab.sendQueue
    .then(async () => {
      if (tab.socket !== socket || socket.readyState !== WebSocket.OPEN) return;
      const encrypted = await produceEncrypted(e2ee);
      if (tab.socket === socket && socket.readyState === WebSocket.OPEN) {
        socket.send(encrypted);
      }
    })
    .catch(() => {});
}

function isMacPlatform() {
  return /Mac|iPhone|iPad|iPod/i.test(`${navigator.platform || ''} ${navigator.userAgent || ''}`);
}

function decodeOsc52Text(encoded) {
  if (!encoded || encoded.length > Math.ceil(MAX_OSC52_BYTES * 4 / 3) + 4 || encoded === '?') {
    return null;
  }
  const normalized = encoded.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const binary = atob(padded);
  if (binary.length > MAX_OSC52_BYTES) return null;
  const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

function handleOscClipboard(tab, payload) {
  const separator = payload.indexOf(';');
  if (separator < 0) return false;
  const selections = payload.slice(0, separator);
  if (selections && !selections.includes('c')) return false;

  let text;
  try {
    text = decodeOsc52Text(payload.slice(separator + 1));
  } catch {
    return true;
  }
  if (text === null) return true;

  tab.pendingClipboardText = text;
  void writeClipboardText(text, false).then(() => {
    if (tab.pendingClipboardText === text) tab.pendingClipboardText = null;
    if (tab.id === activeTabId) {
      showClipboardNotice(`Copied tmux selection from ${tab.hostName}.`, { timeout: 1800 });
    }
  }).catch(() => {
    if (tab.pendingClipboardText === text && tab.id === activeTabId) {
      showClipboardNotice(`tmux copied the text, but the browser blocked clipboard access. Press ${isMacPlatform() ? '⌘+C' : 'Ctrl+Shift+C'} or click Copy.`, {
        text,
        tabId: tab.id,
      });
    }
  });
  return true;
}

function writeClipboardText(text, allowLegacyFallback) {
  let writePromise;
  try {
    writePromise = navigator.clipboard?.writeText?.(text);
  } catch (error) {
    writePromise = Promise.reject(error);
  }

  if (!writePromise) {
    if (allowLegacyFallback && copyWithExecCommand(text)) return Promise.resolve();
    return Promise.reject(new Error('Clipboard API is unavailable.'));
  }
  return Promise.resolve(writePromise).catch(error => {
    if (allowLegacyFallback && copyWithExecCommand(text)) return;
    throw error;
  });
}

function copyWithExecCommand(text) {
  const textarea = document.createElement('textarea');
  const previousFocus = document.activeElement;
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '0';
  textarea.style.left = '-10000px';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.focus({ preventScroll: true });
  textarea.select();
  let copied = false;
  try {
    copied = document.execCommand('copy');
  } catch {
    copied = false;
  }
  textarea.remove();
  if (previousFocus instanceof HTMLElement) previousFocus.focus({ preventScroll: true });
  return copied;
}

function showClipboardNotice(message, { text = null, tabId = null, timeout = 0 } = {}) {
  window.clearTimeout(clipboardNoticeTimer);
  clipboardNoticeText = text;
  clipboardNoticeTabId = tabId;
  clipboardNoticeMessage.textContent = message;
  clipboardCopyButton.hidden = text === null;
  clipboardCopyButton.disabled = false;
  clipboardNotice.hidden = false;
  clipboardNoticeTimer = timeout
    ? window.setTimeout(hideClipboardNotice, timeout)
    : undefined;
}

function hideClipboardNotice() {
  window.clearTimeout(clipboardNoticeTimer);
  clipboardNoticeTimer = undefined;
  clipboardNotice.hidden = true;
  clipboardNoticeText = null;
  clipboardNoticeTabId = null;
}

function openHostTab(host) {
  tabCounter += 1;
  const tabId = `tab-${tabCounter}`;
  const tab = {
    id: tabId,
    hostId: host.id,
    hostName: host.name,
    fingerprint: host.fingerprint || '',
    requirePasskey: Boolean(host.requirePasskey),
    status: 'connecting',
    ready: false,
    hasOpenedPty: false,
    connecting: false,
    socket: null,
    e2ee: null,
    sessionId: null,
    reconnectTimer: undefined,
    reconnectDelayMs: RECONNECT_INITIAL_DELAY_MS,
    sendQueue: Promise.resolve(),
    recvQueue: Promise.resolve(),
    urlNoticeTimestamps: [],
  };
  createTabTerminal(tab);
  tabs.set(tabId, tab);
  activateTab(tabId);
  void connectTab(tab);
}

function activateTab(tabId) {
  activeTabId = tabId;
  for (const [id, tab] of tabs.entries()) {
    const isActive = id === tabId;
    tab.pane.hidden = !isActive;
    if (isActive) {
      requestAnimationFrame(() => {
        fitTab(tab);
        tab.terminal.focus();
      });
    }
  }
  renderTabsBar();
  updateToolbarStatus();
}

function closeTab(tabId) {
  const tab = tabs.get(tabId);
  if (!tab) return;
  clearTabReconnect(tab);
  tab.ready = false;
  const sock = tab.socket;
  tab.socket = null;
  sock?.close(1000, 'Tab closed');
  disposeTabTerminal(tab);
  tabs.delete(tabId);

  if (activeTabId === tabId) {
    const next = tabs.keys().next().value || null;
    if (next) {
      activateTab(next);
    } else {
      activeTabId = null;
      renderTabsBar();
      updateToolbarStatus();
    }
  } else {
    renderTabsBar();
  }
}

function disposeTabTerminal(tab) {
  tab.resizeObserver.disconnect();
  tab.terminal.dispose();
  tab.pane.remove();
}

function renderTabsBar() {
  tabsBar.replaceChildren();
  for (const tab of tabs.values()) {
    const pill = document.createElement('div');
    pill.className = `tab-pill${tab.id === activeTabId ? ' active' : ''}`;
    pill.setAttribute('role', 'tab');
    pill.setAttribute('aria-selected', tab.id === activeTabId ? 'true' : 'false');

    const dot = document.createElement('span');
    dot.className = `status-dot${tab.status === 'connected' ? '' : tab.status === 'connecting' ? ' connecting' : ' offline'}`;

    const labelBtn = document.createElement('button');
    labelBtn.className = 'tab-close';
    labelBtn.style.color = 'inherit';
    labelBtn.style.fontSize = '11px';
    labelBtn.textContent = tab.hostName;
    labelBtn.addEventListener('click', () => activateTab(tab.id));

    const closeBtn = document.createElement('button');
    closeBtn.className = 'tab-close';
    closeBtn.title = `Close ${tab.hostName}`;
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', event => {
      event.stopPropagation();
      closeTab(tab.id);
    });

    pill.append(dot, labelBtn, closeBtn);
    tabsBar.appendChild(pill);
  }
}

function updateToolbarStatus() {
  const tab = activeTabId ? tabs.get(activeTabId) : null;
  if (!tab) {
    toolbarDot.className = 'status-dot offline';
    toolbarHostLabel.textContent = 'No active session';
    terminalStatus.hidden = true;
    return;
  }
  toolbarDot.className = `status-dot${tab.status === 'connected' ? '' : tab.status === 'connecting' ? ' connecting' : ' offline'}`;
  const fp = tab.fingerprint ? ` · fp ${tab.fingerprint}` : '';
  const gate = tab.requirePasskey ? ' · passkey-gated' : '';
  toolbarHostLabel.textContent = `${tab.hostName} · E2EE${fp}${gate}`;
  if (tab.statusMessage && tab.id === activeTabId) {
    terminalStatus.textContent = tab.statusMessage;
    terminalStatus.hidden = false;
  } else {
    terminalStatus.hidden = true;
  }
}

function setTabStatus(tab, status, message = '') {
  tab.status = status;
  tab.statusMessage = message;
  renderTabsBar();
  if (tab.id === activeTabId) updateToolbarStatus();
}

function fitTab(tab) {
  if (!tab || tab.pane.hidden || terminalShell.hidden) return;
  try {
    const size = tab.fitAddon.proposeDimensions();
    if (size && (size.cols > MAX_COLS || size.rows > MAX_ROWS)) {
      tab.terminal.resize(Math.min(size.cols, MAX_COLS), Math.min(size.rows, MAX_ROWS));
    } else {
      tab.fitAddon.fit();
    }
  } catch {
    // Fit addon can run before layout is computed.
  }
}

function clearTabReconnect(tab) {
  if (tab.reconnectTimer !== undefined) {
    window.clearTimeout(tab.reconnectTimer);
    tab.reconnectTimer = undefined;
  }
}

async function connectTab(tab) {
  if (!tabs.has(tab.id) || terminalShell.hidden || returningToLogin) return;
  if (tab.connecting || (tab.socket && tab.socket.readyState < WebSocket.CLOSING)) return;
  clearTabReconnect(tab);
  setTabStatus(tab, 'connecting', `Connecting to ${tab.hostName}…`);

  tab.connecting = true;
  let clientEph;
  let connection;
  try {
    await withFreshAuthRetry(() => api(`/api/hosts/${encodeURIComponent(tab.hostId)}/preflight`, { method: 'POST' }));
    if (!tabs.has(tab.id) || terminalShell.hidden || returningToLogin) return;
    fitTab(tab);
    clientEph = await createEphemeralClientKey();
    if (!tabs.has(tab.id) || terminalShell.hidden || returningToLogin) return;

    const wsUrl = new URL(`/api/hosts/${encodeURIComponent(tab.hostId)}/terminal`, location.href);
    wsUrl.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    connection = new WebSocket(wsUrl);
  } catch (error) {
    if (!tabs.has(tab.id)) return;
    if (error.status === 401) {
      await returnToLogin();
      return;
    }
    scheduleTabReconnect(tab);
    return;
  } finally {
    tab.connecting = false;
  }

  connection.binaryType = 'arraybuffer';
  tab.socket = connection;
  tab.ready = false;
  tab.e2ee = null;
  tab.sessionId = null;
  tab.sendQueue = Promise.resolve();
  tab.recvQueue = Promise.resolve();

  connection.addEventListener('open', () => {
    if (tab.socket !== connection || !tabs.has(tab.id)) {
      connection.close();
      return;
    }
    connection.send(JSON.stringify({
      clientEphemeralPubkey: clientEph.publicKeyB64,
      cols: tab.terminal.cols || 80,
      rows: tab.terminal.rows || 24,
    }));
  });

  connection.addEventListener('message', event => {
    if (tab.socket !== connection || !tabs.has(tab.id)) return;
    tab.recvQueue = tab.recvQueue
      .then(() => handleTabWsMessage(tab, connection, clientEph, event.data))
      .catch(error => {
        if (tab.socket !== connection) return;
        setTabStatus(tab, 'disconnected', `E2EE error on ${tab.hostName}: ${error.message}`);
        connection.close(1008, 'E2EE verification failed');
      });
  });

  connection.addEventListener('close', () => {
    if (tab.socket !== connection) return;
    tab.socket = null;
    tab.ready = false;
    tab.e2ee = null;
    tab.sessionId = null;
    if (tabs.has(tab.id) && !terminalShell.hidden && !returningToLogin) {
      void reconnectTabAfterDisconnect(tab);
    }
  });

  connection.addEventListener('error', () => {
    if (tab.socket !== connection || !tabs.has(tab.id)) return;
    setTabStatus(tab, 'disconnected', `Connection lost to ${tab.hostName} — checking session…`);
  });
}

async function handleTabWsMessage(tab, connection, clientEph, data) {
  if (tab.socket !== connection) return;
  if (typeof data === 'string') {
    if (tab.e2ee) throw new Error('Unexpected unencrypted frame after E2EE handshake.');
    const challenge = JSON.parse(data);
    if (challenge.type !== 'e2ee-challenge') {
      throw new Error('Unexpected handshake message.');
    }
    const previousKey = seenHostKeys.get(tab.hostId);
    if (previousKey && previousKey !== challenge.agentPublicKey) {
      throw new Error('SECURITY WARNING: host identity key changed unexpectedly!');
    }
    const e2ee = await establishClientE2eeSession(clientEph, challenge);
    if (tab.socket !== connection) return;
    seenHostKeys.set(tab.hostId, challenge.agentPublicKey);

    tab.e2ee = e2ee;
    tab.sessionId = challenge.sessionId;
    tab.fingerprint = e2ee.fingerprint;
    tab.requirePasskey = Boolean(challenge.requirePasskey);
    updateToolbarStatus();

    if (challenge.requirePasskey) {
      setTabStatus(tab, 'connecting', `Tap passkey to authorize ${tab.hostName}…`);
      const assertion = await navigator.credentials.get({
        publicKey: decodeRequestOptions(challenge.webauthnOptions),
      });
      if (!assertion) throw new Error('Passkey verification cancelled.');
      const encrypted = await e2ee.encryptWebAuthnAssertion(credentialToJSON(assertion));
      if (tab.socket !== connection || connection.readyState !== WebSocket.OPEN) return;
      connection.send(encrypted);
    }
    return;
  }

  if (!tab.e2ee) throw new Error('Received binary frame before E2EE handshake.');
  const plain = await tab.e2ee.decryptFrame(data);
  if (tab.socket !== connection) return;
  if (!plain.byteLength) throw new Error('Empty decrypted E2EE frame.');
  const kind = plain[0];
  const body = plain.subarray(1);

  if (kind === PTY_PLAIN_READY) {
    if (tab.hasOpenedPty) {
      // Reconnect starts a new PTY. Discard the old emulator's modes and pending writes.
      const wasFocused = tab.pane.contains(document.activeElement);
      disposeTabTerminal(tab);
      createTabTerminal(tab);
      tab.pane.hidden = tab.id !== activeTabId;
      if (wasFocused && !tab.pane.hidden) tab.terminal.focus();
    }
    tab.hasOpenedPty = true;
    tab.ready = true;
    tab.reconnectDelayMs = RECONNECT_INITIAL_DELAY_MS;
    setTabStatus(tab, 'connected', '');
    fitTab(tab);
    enqueueSend(tab, e2ee => e2ee.encryptResize(tab.terminal.cols, tab.terminal.rows));
    tab.terminal.write(
      `\r\n\x1b[90mConnected to ${tab.hostName} (E2EE verified · ${tab.fingerprint}). Run tmux as usual on the host.\x1b[0m\r\n\r\n`,
    );
  } else if (kind === PTY_PLAIN_OUTPUT) {
    tab.terminal.write(body);
  } else if (kind === PTY_PLAIN_OPEN_URL) {
    showBrowserOpenNotice(tab, decoder.decode(body));
  } else if (kind === PTY_PLAIN_ERROR) {
    const err = JSON.parse(decoder.decode(body));
    setTabStatus(tab, 'disconnected', `${tab.hostName}: ${err.error || 'session error'}`);
  } else {
    throw new Error(`Unknown plaintext frame kind ${kind}.`);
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

async function reconnectTabAfterDisconnect(tab) {
  if (reconnectingPaused) return;
  if (!tabs.has(tab.id) || terminalShell.hidden || returningToLogin) return;
  const active = await checkSession();
  if (active === false || !tabs.has(tab.id) || tab.socket || tab.connecting) return;
  scheduleTabReconnect(tab);
}

function scheduleTabReconnect(tab) {
  if (tab.reconnectTimer !== undefined || !tabs.has(tab.id) || terminalShell.hidden || returningToLogin) {
    return;
  }
  const delay = tab.reconnectDelayMs;
  tab.reconnectDelayMs = Math.min(tab.reconnectDelayMs * 2, RECONNECT_MAX_DELAY_MS);
  setTabStatus(
    tab,
    'disconnected',
    `${tab.hostName} disconnected — retrying in ${Math.ceil(delay / 1000)}s (click to retry)`,
  );
  tab.reconnectTimer = window.setTimeout(async () => {
    tab.reconnectTimer = undefined;
    if (!tabs.has(tab.id) || terminalShell.hidden || returningToLogin) return;
    const active = await checkSession();
    if (active === false || !tabs.has(tab.id)) return;
    void connectTab(tab);
  }, delay);
}

function handleOscBrowserOpen(tab, payload) {
  const separator = payload.indexOf(';');
  if (separator < 0 || payload.slice(0, separator) !== 'open-url') return false;
  showBrowserOpenNotice(tab, payload.slice(separator + 1));
  return true;
}

function showBrowserOpenNotice(tab, rawUrl) {
  let destination;
  try {
    destination = new URL(rawUrl);
  } catch {
    return;
  }
  if (!['http:', 'https:'].includes(destination.protocol) || !destination.hostname) return;

  const now = Date.now();
  tab.urlNoticeTimestamps = tab.urlNoticeTimestamps.filter(ts => now - ts < 10_000);
  if (tab.urlNoticeTimestamps.length >= MAX_URL_NOTICES_PER_WINDOW) {
    return;
  }
  tab.urlNoticeTimestamps.push(now);

  window.clearTimeout(browserOpenNoticeTimer);
  const link = document.createElement('a');
  link.href = destination.href;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.textContent = 'Open in new tab';
  link.addEventListener('click', () => {
    browserOpenNotice.hidden = true;
  });

  const dismiss = document.createElement('button');
  dismiss.className = 'toolbar-button';
  dismiss.textContent = 'Dismiss';
  dismiss.addEventListener('click', () => {
    browserOpenNotice.hidden = true;
  });

  browserOpenNotice.replaceChildren(
    document.createTextNode(`[${tab.hostName}] requested to open ${destination.href} `),
    link,
    dismiss,
  );
  browserOpenNotice.hidden = false;
  browserOpenNoticeTimer = window.setTimeout(() => {
    browserOpenNotice.hidden = true;
  }, 20_000);
}

// Drag-and-drop chunked E2EE uploads to the active tab's host.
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

  const tab = activeTabId ? tabs.get(activeTabId) : null;
  uploadStatus.hidden = false;
  if (!tab || !tab.ready || !tab.e2ee || !tab.sessionId || tab.socket?.readyState !== WebSocket.OPEN) {
    uploadStatus.textContent = 'Connect a host terminal before uploading files.';
    return;
  }

  const targetSessionId = tab.sessionId;
  const targetHostId = tab.hostId;
  const targetE2ee = tab.e2ee;
  uploading = true;

  try {
    if (files.some(file => file.size > 50 * 1024 * 1024)) {
      throw new Error('Files must be 50 MiB or smaller.');
    }
    const quotedPaths = [];
    for (const [index, file] of files.entries()) {
      const uploadId = crypto.randomUUID();
      const uploadCipher = await targetE2ee.createUploadCipher(uploadId);
      const metaBytes = utf8Bytes(JSON.stringify({ name: file.name, size: file.size }));
      const encryptedMeta = Array.from(await uploadCipher.sealClientRecord(0, metaBytes));

      uploadStatus.textContent = `Encrypting & uploading ${index + 1}/${files.length} to ${tab.hostName}: ${file.name}…`;
      await api(`/api/hosts/${encodeURIComponent(targetHostId)}/upload/start`, {
        method: 'POST',
        body: {
          sessionId: targetSessionId,
          uploadId,
          totalBytes: file.size,
          encryptedMeta,
        },
      });

      let offset = 0;
      let seq = 1;
      while (offset < file.size) {
        const slice = file.slice(offset, offset + UPLOAD_CHUNK_PLAIN_BYTES);
        const plainChunk = new Uint8Array(await slice.arrayBuffer());
        const encryptedChunk = await uploadCipher.sealClientRecord(seq, plainChunk);
        await api(
          `/api/hosts/${encodeURIComponent(targetHostId)}/upload/chunk?sessionId=${encodeURIComponent(targetSessionId)}&uploadId=${encodeURIComponent(uploadId)}&seq=${seq}`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/octet-stream' },
            rawBody: encryptedChunk,
          },
        );
        offset += plainChunk.byteLength;
        seq += 1;
        const pct = Math.min(100, Math.round((offset / file.size) * 100));
        uploadStatus.textContent = `Uploading ${index + 1}/${files.length} to ${tab.hostName}: ${file.name} (${pct}%)`;
      }

      const finish = await api(`/api/hosts/${encodeURIComponent(targetHostId)}/upload/finish`, {
        method: 'POST',
        body: {
          sessionId: targetSessionId,
          uploadId,
        },
      });
      const result = await uploadCipher.openAgentResult(new Uint8Array(finish.encryptedResult));
      quotedPaths.push(validateAndQuoteUploadPath(result.path));
    }

    if (!tabs.has(tab.id) || tab.sessionId !== targetSessionId || !tab.ready) {
      throw new Error('Files uploaded, but the target terminal disconnected.');
    }
    tab.terminal.paste(`${quotedPaths.join(' ')} `);
    tab.terminal.focus();
    uploadStatus.textContent = `Uploaded ${files.length} E2EE file(s) to ${tab.hostName}. Paths pasted into terminal.`;
  } catch (error) {
    if (error.status === 401) await returnToLogin();
    uploadStatus.textContent = error.message || 'Upload failed.';
  } finally {
    uploading = false;
  }
});

// Host Management Modal
function renderHostsModal() {
  hostsList.replaceChildren();
  if (!hosts.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No hosts available.';
    hostsList.appendChild(empty);
    return;
  }

  for (const host of hosts) {
    const row = document.createElement('div');
    row.className = 'host-row';

    const meta = document.createElement('div');
    meta.className = 'host-meta';

    const title = document.createElement('div');
    title.className = 'host-title';
    const dot = document.createElement('span');
    dot.className = `status-dot${host.online ? '' : ' offline'}`;
    const nameSpan = document.createElement('span');
    nameSpan.textContent = host.name;
    title.append(dot, nameSpan);
    if (host.isLocal) {
      const b = document.createElement('span');
      b.className = 'badge';
      b.textContent = 'local';
      title.appendChild(b);
    }
    if (host.requirePasskey) {
      const b = document.createElement('span');
      b.className = 'badge';
      b.textContent = 'agent passkey';
      title.appendChild(b);
    }
    if (host.requireFreshAuth) {
      const b = document.createElement('span');
      b.className = 'badge';
      b.textContent = 'fresh auth';
      title.appendChild(b);
    }

    const sub = document.createElement('div');
    sub.className = 'host-sub';
    sub.textContent = `${host.id} · fp ${host.fingerprint}${host.os ? ` · ${host.os}/${host.arch}` : ''}`;
    meta.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'host-actions';

    const connectBtn = document.createElement('button');
    connectBtn.className = 'toolbar-button';
    connectBtn.textContent = 'Open tab';
    connectBtn.disabled = !host.online;
    connectBtn.addEventListener('click', () => {
      hostsModal.hidden = true;
      openHostTab(host);
    });
    actions.appendChild(connectBtn);

    if (!host.isLocal) {
      const freshBtn = document.createElement('button');
      freshBtn.className = 'toolbar-button';
      freshBtn.textContent = host.requireFreshAuth ? 'Disable fresh-auth' : 'Require fresh-auth';
      freshBtn.addEventListener('click', async () => {
        hostsModalAlert.hidden = true;
        try {
          await withFreshAuthRetry(() => api(`/api/hosts/${encodeURIComponent(host.id)}/policy`, {
            method: 'POST',
            body: { requireFreshAuth: !host.requireFreshAuth },
          }));
          await refreshHosts();
        } catch (err) {
          showError(err, hostsModalAlert);
        }
      });
      actions.appendChild(freshBtn);

      const syncBtn = document.createElement('button');
      syncBtn.className = 'toolbar-button';
      syncBtn.textContent = 'Sync passkeys';
      syncBtn.disabled = !host.online;
      syncBtn.addEventListener('click', async () => {
        hostsModalAlert.hidden = true;
        try {
          const start = await withFreshAuthRetry(() =>
            api(`/api/hosts/${encodeURIComponent(host.id)}/sync-passkeys/start`, { method: 'POST' }),
          );
          const assertion = await navigator.credentials.get({
            publicKey: decodeRequestOptions(start.options),
          });
          if (!assertion) throw new Error('Passkey approval cancelled.');
          await api(`/api/hosts/${encodeURIComponent(host.id)}/sync-passkeys/finish`, {
            method: 'POST',
            body: {
              requestId: start.requestId,
              credential: credentialToJSON(assertion),
            },
          });
          hostsModalAlert.textContent = `Passkeys synced to ${host.name}.`;
          hostsModalAlert.hidden = false;
        } catch (err) {
          showError(err, hostsModalAlert);
        }
      });
      actions.appendChild(syncBtn);

      const revokeBtn = document.createElement('button');
      revokeBtn.className = 'toolbar-button danger-button';
      revokeBtn.textContent = 'Revoke';
      revokeBtn.addEventListener('click', async () => {
        hostsModalAlert.hidden = true;
        try {
          await withFreshAuthRetry(() =>
            api(`/api/hosts/${encodeURIComponent(host.id)}`, { method: 'DELETE' }),
          );
          for (const [tid, t] of tabs.entries()) {
            if (t.hostId === host.id) closeTab(tid);
          }
          await refreshHosts();
        } catch (err) {
          showError(err, hostsModalAlert);
        }
      });
      actions.appendChild(revokeBtn);
    }

    row.append(meta, actions);
    hostsList.appendChild(row);
  }
}

enrollForm.addEventListener('submit', async event => {
  event.preventDefault();
  hostsModalAlert.hidden = true;
  enrollOutput.hidden = true;
  const name = document.querySelector('#enroll-name').value.trim();
  const requirePasskey = document.querySelector('#enroll-require-passkey').checked;
  const requireFreshAuth = document.querySelector('#enroll-require-fresh').checked;
  if (!name) {
    showError(new Error('Enter a host name.'), hostsModalAlert);
    return;
  }
  try {
    const res = await withFreshAuthRetry(() =>
      api('/api/hosts/enrollment', {
        method: 'POST',
        body: { name, requirePasskey, requireFreshAuth },
      }),
    );
    const cmd = [
      `printf '%s\\n' '${res.token}' | shellgate agent join`,
      `  --hub '${res.hubOrigin}'`,
      `  --name '${res.name}'`,
      `  --hub-pubkey '${res.hubPublicKey}'`,
      requirePasskey ? '  --require-passkey' : null,
      '  --token-stdin',
    ].filter(Boolean).join(' \\\n');
    enrollOutput.textContent = `Token expires in ${Math.round(res.expiresInSeconds / 60)}m (Hub key fp: ${res.hubKeyFingerprint}):\n\n${cmd}\n\nThen run: shellgate agent run`;
    enrollOutput.hidden = false;
  } catch (err) {
    showError(err, hostsModalAlert);
  }
});

async function openWorkspace() {
  authView.hidden = true;
  terminalShell.hidden = false;
  if (document.fonts?.load) {
    await Promise.all([
      document.fonts.load('15px "Hack Nerd Font Mono"'),
      document.fonts.load('bold 15px "Hack Nerd Font Mono"'),
    ]).catch(() => {});
  }
  await refreshHosts();
  if (tabs.size === 0) {
    const initial = hosts.find(h => h.online);
    if (initial) openHostTab(initial);
  }
}

function closeAllLocalTabs() {
  for (const id of Array.from(tabs.keys())) {
    closeTab(id);
  }
}

async function returnToLogin() {
  if (returningToLogin) return;
  returningToLogin = true;
  hostsModal.hidden = true;
  passkeysModal.hidden = true;
  terminalShell.hidden = true;
  authView.hidden = false;
  closeAllLocalTabs();
  try {
    await api('/api/logout', { method: 'POST', body: {} });
  } catch {
    // Session may already be expired.
  }
  authError.textContent = 'Your session expired. Sign in again.';
  authError.hidden = false;
  await refreshAuthView();
  returningToLogin = false;
}

async function toggleFullscreen() {
  try {
    if (document.fullscreenElement) await document.exitFullscreen();
    else await terminalShell.requestFullscreen();
    requestAnimationFrame(() => {
      if (activeTabId) fitTab(tabs.get(activeTabId));
    });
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
    await openWorkspace();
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

document.querySelector('#new-tab-button').addEventListener('click', () => {
  const host = hosts.find(h => h.id === hostSelect.value && h.online);
  if (host) openHostTab(host);
});

async function refreshForwards() {
  const { ports } = await api('/api/ports');
  forwardList.replaceChildren();
  if (ports.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'modal-subtitle';
    empty.textContent = 'No ports forwarded.';
    forwardList.appendChild(empty);
    return;
  }
  for (const port of ports) {
    const row = document.createElement('div');
    row.className = 'host-row';
    const link = document.createElement('a');
    link.href = `/port/${port}/`;
    link.textContent = `/port/${port}/`;
    link.target = '_blank';
    link.rel = 'noopener';
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'toolbar-button danger-button';
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label', `Remove port ${port} forward`);
    remove.addEventListener('click', async () => {
      forwardAlert.hidden = true;
      remove.disabled = true;
      try {
        await api(`/api/ports/${port}`, { method: 'DELETE' });
        await refreshForwards();
      } catch (error) {
        showError(error, forwardAlert);
      } finally {
        remove.disabled = false;
      }
    });
    row.append(link, remove);
    forwardList.appendChild(row);
  }
}

forwardForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const port = forwardPort.valueAsNumber;
  const submit = forwardForm.querySelector('button');
  forwardAlert.hidden = true;
  forwardPort.disabled = submit.disabled = true;
  try {
    await withFreshAuthRetry(() => api(`/api/ports/${port}`, { method: 'PUT' }));
    forwardForm.reset();
    await refreshForwards();
  } catch (error) {
    showError(error, forwardAlert);
  } finally {
    forwardPort.disabled = submit.disabled = false;
  }
});

document.querySelector('#hosts-button').addEventListener('click', async () => {
  hostsModalAlert.hidden = true;
  forwardAlert.hidden = true;
  forwardList.replaceChildren();
  enrollOutput.hidden = true;
  hostsModal.hidden = false;
  await Promise.all([
    refreshHosts().catch((error) => showError(error, hostsModalAlert)),
    refreshForwards().catch((error) => showError(error, forwardAlert)),
  ]);
});

document.querySelector('#hosts-refresh-button').addEventListener('click', async () => {
  hostsModalAlert.hidden = true;
  try {
    await refreshHosts();
  } catch (err) {
    showError(err, hostsModalAlert);
  }
});

document.querySelector('#hosts-close-button').addEventListener('click', () => {
  hostsModal.hidden = true;
});

const PASSKEY_ERRORS = {
  last_passkey: 'This is the only passkey, so it cannot be removed.',
  passkey_not_registered: 'This passkey is no longer registered.',
  registration_unavailable: 'No more passkeys can be added right now.',
};

function formatDate(epochSeconds) {
  return new Date(epochSeconds * 1000).toLocaleDateString(undefined, { dateStyle: 'medium' });
}

function passkeyRow(passkey, isLast) {
  const title = document.createElement('div');
  title.className = 'host-title';
  const name = document.createElement('span');
  name.textContent = passkey.name ?? 'Unnamed passkey';
  title.append(name);
  if (passkey.current) {
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = 'this session';
    title.append(badge);
  }

  const sub = document.createElement('div');
  sub.className = 'host-sub';
  sub.textContent = [
    passkey.createdAt && `Added ${formatDate(passkey.createdAt)}`,
    passkey.lastUsedAt && `Last sign-in ${formatDate(passkey.lastUsedAt)}`,
  ].filter(Boolean).join(' · ');

  const meta = document.createElement('div');
  meta.className = 'host-meta';
  meta.append(title, sub);

  const remove = document.createElement('button');
  remove.className = 'toolbar-button danger-button';
  remove.textContent = 'Remove';
  remove.disabled = isLast;
  if (isLast) remove.title = PASSKEY_ERRORS.last_passkey;
  let confirmed = false;
  remove.addEventListener('click', () => {
    if (confirmed) {
      void removePasskey(passkey.id);
      return;
    }
    confirmed = true;
    remove.textContent = passkey.current ? 'Remove and sign out?' : 'Really remove?';
  });

  const row = document.createElement('div');
  row.className = 'host-row';
  row.append(meta, remove);
  return row;
}

async function refreshPasskeys() {
  const { passkeys } = await api('/api/passkeys');
  passkeysList.replaceChildren(...passkeys.map(passkey => passkeyRow(passkey, passkeys.length === 1)));
}

/** Runs a passkey action and reports a failure in the dialog. */
async function runPasskeyAction(action) {
  passkeysModalAlert.hidden = true;
  try {
    await action();
  } catch (error) {
    if (error.code === 'sign_in_required') {
      await returnToLogin();
      return;
    }
    if (PASSKEY_ERRORS[error.code]) error.message = PASSKEY_ERRORS[error.code];
    showError(error, passkeysModalAlert);
  }
}

function removePasskey(id) {
  return runPasskeyAction(async () => {
    try {
      const signedOut = await withoutReconnecting(async () => {
        const result = await withFreshAuthRetry(
          () => api('/api/passkeys/remove', { method: 'POST', body: { id } }),
        );
        if (result.signedOut) {
          await showSignIn('You removed the passkey for this session. Sign in with another one.');
        }
        return result.signedOut;
      });
      if (signedOut) return;
    } catch (error) {
      await refreshPasskeys();
      throw error;
    }
    await refreshPasskeys();
  });
}

document.querySelector('#passkeys-button').addEventListener('click', () => {
  passkeysModal.hidden = false;
  void runPasskeyAction(refreshPasskeys);
});
document.querySelector('#passkeys-close-button').addEventListener('click', () => {
  passkeysModal.hidden = true;
});
document.querySelector('#passkey-form').addEventListener('submit', event => {
  event.preventDefault();
  const name = passkeyName.value.trim();
  void runPasskeyAction(async () => {
    await withFreshAuthRetry(() => registerPasskey(
      '/api/passkeys/register/start',
      '/api/passkeys/register/finish',
      name ? { name } : {},
    ));
    passkeyName.value = '';
    await refreshPasskeys();
  });
});

document.querySelector('#fullscreen-button').addEventListener('click', toggleFullscreen);
clipboardCopyButton.addEventListener('click', async () => {
  const text = clipboardNoticeText;
  if (text === null) return;
  clipboardCopyButton.disabled = true;
  try {
    await writeClipboardText(text, true);
    const tab = clipboardNoticeTabId ? tabs.get(clipboardNoticeTabId) : null;
    if (tab?.pendingClipboardText === text) tab.pendingClipboardText = null;
    showClipboardNotice('Copied to clipboard.', { timeout: 1800 });
  } catch {
    clipboardNoticeMessage.textContent = 'Copy was blocked. Check the browser clipboard permission and try again.';
    clipboardCopyButton.disabled = false;
  }
});
clipboardDismissButton.addEventListener('click', hideClipboardNotice);
document.querySelector('#terminal-status').addEventListener('click', () => {
  const tab = activeTabId ? tabs.get(activeTabId) : null;
  if (tab && tab.status !== 'connected') {
    clearTabReconnect(tab);
    tab.reconnectDelayMs = RECONNECT_INITIAL_DELAY_MS;
    void connectTab(tab);
  }
});

/**
 * Runs an action that may make the server close tabs. They must not report an
 * expired session meanwhile; if the action fails, they reconnect afterwards.
 */
async function withoutReconnecting(action) {
  reconnectingPaused = true;
  try {
    return await action();
  } finally {
    reconnectingPaused = false;
    for (const tab of tabs.values()) {
      if (!tab.socket && tab.status === 'connected') void reconnectTabAfterDisconnect(tab);
    }
  }
}

/** Leaves the workspace and closes all tabs along with their scrollback. */
async function showSignIn(message) {
  hostsModal.hidden = true;
  passkeysModal.hidden = true;
  terminalShell.hidden = true;
  authView.hidden = false;
  authError.hidden = true;
  closeAllLocalTabs();
  await refreshAuthView();
  if (message && authError.hidden) showError(new Error(message));
}

async function signOut(path) {
  try {
    await withoutReconnecting(async () => {
      await api(path, { method: 'POST', body: {} });
      await showSignIn();
    });
  } catch (error) {
    if (error.status === 401) {
      await returnToLogin();
      return;
    }
    // Pretending to be signed out would hide that the session still works.
    terminalStatus.textContent = 'Sign-out failed, you are still signed in. Try again.';
    terminalStatus.hidden = false;
  }
}

document.querySelector('#logout-button').addEventListener('click', () => signOut('/api/logout'));
document.querySelector('#logout-all-button').addEventListener('click', () => signOut('/api/logout/all'));

window.addEventListener('resize', () => {
  if (activeTabId) fitTab(tabs.get(activeTabId));
});
document.addEventListener('fullscreenchange', () => {
  requestAnimationFrame(() => {
    if (activeTabId) fitTab(tabs.get(activeTabId));
  });
});
window.addEventListener('beforeunload', () => {
  closeAllLocalTabs();
});

if (!window.isSecureContext) {
  showError(new Error('Passkeys and E2EE require HTTPS, or localhost for local access.'));
} else if (!window.PublicKeyCredential) {
  showError(new Error('This browser does not support passkeys.'));
} else if (!window.crypto?.subtle) {
  showError(new Error('This browser does not support Web Crypto E2EE.'));
} else {
  await refreshAuthView({ resumeSession: true });
}
