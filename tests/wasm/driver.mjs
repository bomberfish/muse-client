// driver.mjs - runs the WASM tests in headless Chrome (playwright-core).
//   node driver.mjs BASE_URL WISP_URL AUTH_PORT GW_PORT GW2_PORT CLOSED_PORT [net]
// 1. test.html: backend checks (tests/wasm/test.mjs)
// 2. index.html: the demo, end to end against mock_auth.py (password +
//    two-factor flow, fixture credentials only) and mock_gw_server.
// PLAYWRIGHT_CORE: path of the playwright-core package; CHROME: browser.
const [base, wisp, authPort, gwPort, gw2Port, closedPort, net] =
  process.argv.slice(2);
const pw = await import(process.env.PLAYWRIGHT_CORE + '/index.mjs');
const browser = await pw.chromium.launch({
  executablePath: process.env.CHROME, headless: true });
let fail = 0;
const report = (ok, name, info) => {
  console.log((ok ? 'ok   ' : 'FAIL ') + name + (ok || !info ? '' : ': ' + info));
  if (!ok) fail = 1;
};

try {
  // ---- backend checks ----
  let page = await browser.newPage();
  const consoleLines = [];
  page.on('console', (m) => consoleLines.push(m.text()));
  page.on('pageerror', (e) => consoleLines.push('pageerror: ' + e));
  const tq = new URLSearchParams({ wisp, auth: authPort, gw: gwPort,
                                   closed: closedPort });
  if (net) tq.set('net', '1');
  await page.goto(base + '/test.html?' + tq);
  await page.waitForFunction(() => window.done === true, null,
                             { timeout: 90000 });
  for (const r of await page.evaluate(() => window.results))
    report(r.ok, r.name, r.info);
  await page.close();

  // ---- demo page, end to end ----
  page = await browser.newPage();
  const seen = [];
  page.on('console', (m) => seen.push(m.text()));
  page.on('pageerror', (e) => seen.push('pageerror: ' + e));
  const api = 'http://127.0.0.1:' + authPort;
  // debug=1 selects the most verbose log level, so the no-secrets check
  // below covers everything the demo can log
  const dq = new URLSearchParams({ wisp, api, proton: api + '/proton/login',
                                   gw: 'ws://127.0.0.1:' + gw2Port + '/v1/noise',
                                   debug: '1' });
  await page.goto(base + '/index.html?' + dq);
  await page.click('#login');
  const answers = { 'Email or phone number': 'user@example.invalid',
                    'Password': 'fixture pass', 'Two-factor code': '123456' };
  const asked = [];
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    if (await page.isVisible('#chatbox')) break;
    if (await page.isVisible('#ask')) {
      const label = (await page.textContent('#ask-label')).replace(/ \(.*$/, '');
      const type = await page.getAttribute('#ask-input', 'type');
      asked.push(label + ':' + type);
      if (!(label in answers)) throw new Error('unexpected prompt ' + label);
      await page.fill('#ask-input', answers[label]);
      await page.click('#ask button[type=submit]');
    } else if (await page.isVisible('#pick')) {
      asked.push('choose:' + await page.textContent('#pick-label'));
      await page.click('#pick-items button[data-index="0"]');
    }
    await page.waitForTimeout(50);
  }
  report(await page.isVisible('#chatbox'), 'demo: login, VM lookup, connect, subscribe',
         await page.textContent('#log'));
  report(asked.join(',') === 'choose:Cookie consent,Email or phone number:text,' +
         'Password:password,Two-factor code:password',
         'demo: prompts were consent, contact, password (masked), 2FA',
         asked.join(','));
  if (await page.isVisible('#chatbox')) {
    await page.fill('#text', 'hello from the browser');
    await page.click('#send button');
    let ok = false;
    try {
      await page.waitForFunction(() => document.querySelector('#chat .muse') &&
        document.querySelector('#chat .muse').textContent === 'muse: Hello from the mock.',
        null, { timeout: 20000 });
      ok = true;
    } catch (e) { /* reported below */ }
    report(ok, 'demo: send a message, receive the streamed reply',
           await page.textContent('#chat'));
  }
  const all = (await page.textContent('body')) + '\n' + seen.join('\n') +
              '\n' + consoleLines.join('\n');
  report(!/ABRA-T|REF-T|FRL-T|GW-T|NOT-T|FLOW-T|fixture pass|123456/.test(all),
         'demo: no tokens or credentials in the page, log or console');
  if (await page.isVisible('#logout')) {
    await page.click('#logout');
    report(/tokens wiped/.test(await page.textContent('#log')),
           'demo: forget session');
  }
  if (fail) console.log('--- page log ---\n' + await page.textContent('#log') +
                        '\n--- console ---\n' + seen.join('\n'));
} catch (e) {
  report(false, 'driver', e && e.stack || e);
} finally {
  await browser.close();
}
process.exit(fail);
