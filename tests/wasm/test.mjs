// test.mjs - backend checks of backends/wasm in the browser (test.html).
// Ports and options come from the query string; results go to
// window.results as [{name, ok, info}], then window.done = true.
import { libcurl } from './vendor/libcurl.mjs';
import createTest from './test_wasm.mjs';

const q = new URLSearchParams(location.search);
const results = [];
window.results = results;
const check = (name, ok, info) => results.push({ name, ok: !!ok, info: String(info) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function gw(M, url, ms) {
  let rc = M.ccall('t_gw', 'number', ['string'], [url]);
  if (rc !== 0) return { rc, up: 0, err: '' };
  const end = Date.now() + ms;
  while ((rc = M._t_gw_result()) === -100 && Date.now() < end) await sleep(20);
  return { rc, up: M._t_gw_upgrade_status(),
           err: M.ccall('t_gw_error', 'string', [], []) };
}

async function main() {
  await libcurl.load_wasm(new URL('./vendor/libcurl.wasm', import.meta.url).href);
  libcurl.set_websocket(q.get('wisp'));
  const M = await createTest({ libcurl });
  const get = (u) => M.ccall('t_get', 'number', ['string'], [u], { async: true });
  const err = () => M.ccall('t_error', 'string', [], []);

  check('platform: random, clocks', M._t_platform() === 0, M._t_platform());

  let rc = await get('http://127.0.0.1:' + q.get('auth'));
  check('pull socket, plain TCP via Wisp: GET fetch_vms -> 200', rc === 200, rc);

  rc = await get('http://127.0.0.1:' + q.get('auth'));
  check('pull socket reused for a second request', rc === 200, rc);

  rc = await get('http://127.0.0.1:' + q.get('closed'));
  check('refused port -> MUSE_EIO with the Wisp close reason', rc === -4 &&
        /0x44|0x42|0x3/.test(err()), rc + ' ' + err());

  rc = await get('https://127.0.0.1:' + q.get('auth'));
  check('TLS to a plain-HTTP port fails cleanly (MUSE_EIO, curl error)',
        rc === -4 && /TLS connection/.test(err()), rc + ' ' + err());

  let g = await gw(M, 'ws://127.0.0.1:' + q.get('gw') + '/v1/noise', 10000);
  check('push socket: upgrade + Noise XX with the mock gateway -> READY',
        g.rc === 0 && g.up === 101, JSON.stringify(g));

  if (q.has('net')) {
    // opt-in: real hosts, placeholder credentials, read-only
    rc = await get('https://hatch-api.meta.ai');
    check('net: TLS via libcurl.js to hatch-api.meta.ai, dummy bearer -> 4xx',
          rc >= 400 && rc < 500, rc + ' ' + err());
    g = await gw(M, 'wss://hatch.metaaivm.com/v1/noise', 20000);
    // the gateway answers an unknown VM id with 502 (native curl gets the
    // same); any HTTP answer proves TLS + upgrade request through WASM
    check('net: TLS WebSocket upgrade to the gateway, placeholder VM -> HTTP error',
          g.rc < 0 && g.up >= 400 && g.up < 600, JSON.stringify(g));
  }
}

main().catch((e) => check('exception', false, e && e.stack || e))
      .finally(() => { window.done = true; });
