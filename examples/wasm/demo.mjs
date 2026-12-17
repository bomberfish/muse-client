// demo.mjs - page logic of the libmuse WASM demo.
// Loads libcurl.js (copied by the user into ./vendor, not part of this
// repo), then the Emscripten build of muse_demo.c (./muse_demo.mjs).
// Answers to login prompts go straight into the WASM module (which wipes
// them after use); this file never stores, logs or forwards them.
import { libcurl } from './vendor/libcurl.mjs';
import createMuse from './muse_demo.mjs';

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const PROMPTS = ['Email or phone number', 'Login code',
                 'Two-factor code', 'Password'];
const SECRET = [false, true, true, true];
const CHOICES = ['Cookie consent', 'Two-factor method', 'Account'];
let M = null;
let busy = false;
let replyEl = null;

function log(text, cls) {
  const d = document.createElement('div');
  d.textContent = text;
  if (cls) d.className = cls;
  $('log').append(d);
  $('log').scrollTop = $('log').scrollHeight;
}

function chat(who, text, cls) {
  const d = document.createElement('div');
  d.className = cls;
  d.textContent = who + ': ' + text;
  $('chat').append(d);
  return d;
}

// one prompt at a time; resolves with the typed string or null (cancel)
function prompt(kind, hint) {
  return new Promise((resolve) => {
    const form = $('ask'), input = $('ask-input');
    $('ask-label').textContent = (PROMPTS[kind] || 'Input') +
        (hint ? ' (' + hint + ')' : '');
    input.type = SECRET[kind] ? 'password' : 'text';
    input.autocomplete = kind === 3 ? 'current-password' :
                         kind === 0 ? 'username' : 'one-time-code';
    input.value = '';
    form.hidden = false;
    input.focus();
    const done = (v) => {
      form.hidden = true;
      form.onsubmit = null;
      $('ask-cancel').onclick = null;
      input.value = '';
      resolve(v);
    };
    form.onsubmit = (e) => { e.preventDefault(); done(input.value); };
    $('ask-cancel').onclick = () => done(null);
  });
}

function choose(kind, items) {
  return new Promise((resolve) => {
    const form = $('pick'), box = $('pick-items');
    $('pick-label').textContent = CHOICES[kind] || 'Choose';
    box.replaceChildren();
    const done = (i) => { form.hidden = true; resolve(i); };
    items.forEach((t, i) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = t;
      b.dataset.index = String(i);
      b.onclick = () => done(i);
      box.append(b, document.createElement('br'));
    });
    $('pick-cancel').onclick = () => done(-1);
    form.hidden = false;
  });
}

function event(type, a, b) {
  switch (type) {
  case 'error': log(a, 'err'); break;
  case 'logged_in': log('Logged in' + (a ? '' : ' (no refresh token)')); break;
  case 'vm': log('VM ' + a + ' [' + b + ']'); break;
  case 'state': log('gateway: ' + a); break;
  case 'ready': log('connected (' + a + ' VM)'); break;
  case 'subscribed':
    log('chat subscribed');
    $('chatbox').hidden = false;
    $('text').focus();
    break;
  case 'ack': break;
  case 'reply_start': replyEl = chat('muse', '', 'muse'); break;
  case 'text': if (replyEl) replyEl.textContent += b; break;
  case 'reply_done':
    if (b !== 'completed') log('reply ' + b);
    replyEl = null;
    break;
  case 'unsubscribed': log('chat subscription ended: ' + a); break;
  case 'closed': log('gateway connection closed: ' + a); break;
  default: log(type + ' ' + (a || '') + ' ' + (b || ''));
  }
}

function deviceId() {
  let id = localStorage.getItem('muse-demo-device-id');
  if (!id) {
    id = crypto.randomUUID();
    localStorage.setItem('muse-demo-device-id', id);
  }
  return id;
}

async function start() {
  const wisp = $('wisp').value.trim();
  if (!/^wss?:\/\//.test(wisp)) {
    log('Enter the Wisp proxy URL (ws:// or wss://, ending in /)', 'err');
    return;
  }
  busy = true;
  $('login').disabled = true;
  try {
    if (!libcurl.ready) {
      log('loading libcurl.js');
      await libcurl.load_wasm(new URL('./vendor/libcurl.wasm',
                                      import.meta.url).href);
    }
    libcurl.set_websocket(wisp.endsWith('/') ? wisp : wisp + '/');
    if (!M) {
      M = await createMuse({
        libcurl,
        demoUI: { prompt, choose, event,
                  notice: (kind, text) => log(kind === 1
                      ? 'Open this URL in a browser, then log in again: ' +
                        text : text) },
        onLog: (level, text) => log('[' + level + '] ' + text),
      });
      M.ccall('demo_init', 'number', ['number'],
              [params.has('debug') ? 3 : 1]);
    }
    log('logging in');
    let rc = await M.ccall('demo_login', 'number',
                           ['string', 'string', 'string'],
                           [$('api').value.trim(), $('proton').value.trim(),
                            deviceId()], { async: true });
    if (rc !== 0) return;
    rc = await M.ccall('demo_fetch_vms', 'number', [], [], { async: true });
    if (rc !== 0) return;
    M.ccall('demo_connect', 'number', ['string'], [$('gw').value.trim()]);
  } catch (e) {
    log('error: ' + e, 'err');
  } finally {
    busy = false;
    $('login').disabled = false;
  }
}

$('login').onclick = () => { if (!busy) start(); };
$('send').onsubmit = (e) => {
  e.preventDefault();
  const text = $('text').value;
  if (!text || !M) return;
  if (M.ccall('demo_send', 'number', ['string'], [text]) === 0) {
    chat('you', text, 'you');
    $('text').value = '';
  } else {
    log('not ready to send', 'err');
  }
};
$('logout').onclick = () => {
  if (M) M.ccall('demo_forget', null, [], []);
  $('chatbox').hidden = true;
  log('session forgotten (tokens wiped from memory)');
};
addEventListener('pagehide', () => { if (M) M.ccall('demo_forget', null, [], []); });

// prefill non-secret settings from the query string (handy for local tests)
for (const k of ['wisp', 'api', 'proton', 'gw'])
  if (params.has(k)) $(k).value = params.get(k);
if (!$('wisp').value)
  $('wisp').value = (location.protocol === 'https:' ? 'wss://' : 'ws://') +
                    location.host + '/';
window.museDemo = { get ready() { return !!M; } };
