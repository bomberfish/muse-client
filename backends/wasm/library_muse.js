/* library_muse.js - browser side of backends/wasm (Emscripten JS library).
 *
 * Link with: emcc ... --js-library backends/wasm/library_muse.js -sASYNCIFY
 * and pass the loaded libcurl.js object (load_wasm() done, set_websocket()
 * called with the Wisp proxy URL) to the module factory as "libcurl".
 *
 * TLS sockets are libcurl.js TLSSocket objects (TLS inside libcurl.js's
 * WASM, Mozilla CA bundle, host name verified); plain TCP sockets are raw
 * Wisp streams (libcurl.wisp.WispWebSocket). Both reach the network through
 * the Wisp proxy. Nothing here logs payloads.
 */
addToLibrary({
  $MUSE__deps: ['$stringToUTF8', 'malloc', 'free', 'muse_wasm_on_data',
                'muse_wasm_on_eof', 'muse_wasm_on_tick'],
  $MUSE: {
    socks: {},
    next: 1,
    CONNECT_TIMEOUT_MS: 20000,
    TICK_MS: 100,
    /* state: 0 idle, 1 connecting, 2 open, 3 ended (EOF or failure) */

    setErr(s, msg) {
      if (s.errPtr && s.errCap) stringToUTF8(msg || '', s.errPtr, s.errCap);
    },

    wake(s) {
      const w = s.waiters;
      s.waiters = [];
      for (const f of w) f();
    },

    stopTick(s) {
      if (s.tick) clearInterval(s.tick);
      s.tick = null;
    },

    open(s, host, port, tls) {
      const lc = Module['libcurl'];
      MUSE.close(s);
      MUSE.setErr(s, '');
      if (!lc || !lc.ready) {
        MUSE.setErr(s, 'libcurl.js is not loaded');
        return -1;
      }
      if (!lc.websocket_url) {
        MUSE.setErr(s, 'no Wisp proxy URL (libcurl.set_websocket)');
        return -1;
      }
      const gen = ++s.gen;
      const live = () => s.gen === gen;
      const where = host + ':' + port;
      s.state = 1;
      s.rx = [];
      s.sendq = [];
      try {
        if (tls) {
          const c = new lc.TLSSocket(host, port, {});
          c.onopen = () => { if (live()) MUSE.opened(s); };
          c.onmessage = (d) => { if (live()) MUSE.data(s, d); };
          c.onerror = (code) => {
            if (live())
              MUSE.fail(s, 'TLS connection to ' + where + ' failed: ' +
                        lc.get_error_string(code) + ' (curl ' + code + ')');
          };
          c.onclose = () => { if (live()) MUSE.fail(s, null); };
          s.conn = c;
        } else {
          const w = new lc.wisp.WispWebSocket(lc.websocket_url + where);
          w.binaryType = 'arraybuffer';
          w.onopen = () => { if (live()) MUSE.opened(s); };
          w.onmessage = (e) => {
            if (live()) MUSE.data(s, new Uint8Array(e.data));
          };
          w.onclose = (e) => {
            if (!live()) return;
            /* Wisp close reasons: 0x02 voluntary, 0x42 unreachable,
             * 0x44 refused, 0x48 blocked by the proxy's filter, ... */
            const code = e && e.code ? e.code : 0;
            MUSE.fail(s, code && code !== 2
                      ? 'Wisp stream to ' + where + ' closed (reason 0x' +
                        code.toString(16) + ')'
                      : null);
          };
          s.conn = w;
          /* on an already connected Wisp session the constructor opens the
           * stream synchronously, before onopen could be assigned */
          if (w.stream && w.stream.open) MUSE.opened(s);
        }
      } catch (e) {
        s.gen++;
        s.state = 3;
        s.conn = null;
        MUSE.setErr(s, 'cannot connect to ' + where + ': ' + e);
        return -1;
      }
      /* push mode: timers (handshake timeout, heartbeat) run from now on */
      if (s.mode === 1)
        s.tick = setInterval(() => _muse_wasm_on_tick(s.ptr), MUSE.TICK_MS);
      return 0;
    },

    opened(s) {
      s.state = 2;
      const q = s.sendq;
      s.sendq = [];
      for (const b of q) s.conn.send(b);
      MUSE.wake(s);
    },

    data(s, d) {
      if (!d || !d.length) return;
      if (s.mode === 1) {
        const p = _malloc(d.length);
        if (!p) {
          MUSE.fail(s, 'out of memory');
          return;
        }
        HEAPU8.set(d, p);
        _muse_wasm_on_data(s.ptr, p, d.length);
        HEAPU8.fill(0, p, p + d.length);
        _free(p);
      } else {
        s.rx.push(d);
        MUSE.wake(s);
      }
    },

    fail(s, msg) {
      if (s.state === 3 || s.state === 0) return;
      s.state = 3;
      s.conn = null;
      s.sendq = [];
      if (msg) MUSE.setErr(s, msg);
      MUSE.stopTick(s);
      MUSE.wake(s);
      if (s.mode === 1) _muse_wasm_on_eof(s.ptr);
    },

    close(s) {
      const c = s.conn;
      s.gen++;
      s.conn = null;
      s.state = 0;
      s.rx = [];
      s.sendq = [];
      MUSE.stopTick(s);
      MUSE.wake(s);
      if (c) {
        try { c.close(); } catch (e) { /* not open yet */ }
      }
    },
  },

  muse_js_random__sig: 'ipp',
  muse_js_random: (buf, n) => {
    try {
      for (let o = 0; o < n; o += 65536)
        crypto.getRandomValues(HEAPU8.subarray(buf + o,
                                               buf + Math.min(n, o + 65536)));
      return 0;
    } catch (e) {
      return -1;
    }
  },

  muse_js_now_ms__sig: 'i',
  muse_js_now_ms: () => Math.floor(performance.now()) >>> 0,

  muse_js_unix_time__sig: 'i',
  muse_js_unix_time: () => Math.floor(Date.now() / 1000) >>> 0,

  muse_js_log__deps: ['$UTF8ToString'],
  muse_js_log__sig: 'vip',
  muse_js_log: (level, msg) => {
    const text = UTF8ToString(msg);
    if (Module['onLog']) Module['onLog'](level, text);
    else if (level <= 0) console.error('muse: ' + text);
    else if (level === 1) console.warn('muse: ' + text);
    else console.log('muse: ' + text);
  },

  muse_js_sock_new__deps: ['$MUSE'],
  muse_js_sock_new__sig: 'ppipp',
  muse_js_sock_new: (ptr, mode, err, cap) => {
    const id = MUSE.next++;
    MUSE.socks[id] = {
      id, ptr, mode, errPtr: err, errCap: cap, gen: 0, state: 0,
      conn: null, rx: [], sendq: [], waiters: [], tick: null,
    };
    return id;
  },

  muse_js_sock_free__deps: ['$MUSE'],
  muse_js_sock_free__sig: 'vi',
  muse_js_sock_free: (id) => {
    const s = MUSE.socks[id];
    if (!s) return;
    MUSE.close(s);
    s.errPtr = 0;
    delete MUSE.socks[id];
  },

  muse_js_sock_open__deps: ['$MUSE', '$UTF8ToString'],
  muse_js_sock_open__sig: 'iipii',
  muse_js_sock_open: (id, host, port, tls) => {
    const s = MUSE.socks[id];
    return s ? MUSE.open(s, UTF8ToString(host), port >>> 0, tls) : -1;
  },

  muse_js_sock_connect_wait__deps: ['$MUSE', '$UTF8ToString'],
  muse_js_sock_connect_wait__sig: 'iipii',
  muse_js_sock_connect_wait__async: 'auto',
  muse_js_sock_connect_wait: async (id, host, port, tls) => {
    const s = MUSE.socks[id];
    if (!s || MUSE.open(s, UTF8ToString(host), port >>> 0, tls) !== 0)
      return -1;
    const gen = s.gen;
    if (s.state === 1) await new Promise((resolve) => {
      const t = setTimeout(resolve, MUSE.CONNECT_TIMEOUT_MS);
      s.waiters.push(() => { clearTimeout(t); resolve(); });
    });
    if (s.gen === gen && s.state === 2) return 0;
    if (s.gen === gen && s.state === 1) {
      MUSE.close(s);
      MUSE.setErr(s, 'connect timed out');
    }
    return -1;
  },

  muse_js_sock_send__deps: ['$MUSE'],
  muse_js_sock_send__sig: 'iipp',
  muse_js_sock_send: (id, buf, n) => {
    const s = MUSE.socks[id];
    if (!s) return -1;
    const b = HEAPU8.slice(buf, buf + n);
    if (s.state === 2) {
      try {
        s.conn.send(b);
      } catch (e) {
        MUSE.setErr(s, 'send failed: ' + e);
        return -1;
      }
      return n;
    }
    if (s.state === 1) {
      s.sendq.push(b);
      return n;
    }
    return -1;
  },

  muse_js_sock_take__deps: ['$MUSE'],
  muse_js_sock_take__sig: 'iipp',
  muse_js_sock_take: (id, buf, cap) => {
    const s = MUSE.socks[id];
    if (!s) return -1;
    let got = 0;
    while (got < cap && s.rx.length) {
      const d = s.rx[0];
      const k = Math.min(cap - got, d.length);
      HEAPU8.set(d.subarray(0, k), buf + got);
      got += k;
      if (k === d.length) s.rx.shift();
      else s.rx[0] = d.subarray(k);
    }
    if (got) return got;
    return s.state === 3 || s.state === 0 ? -1 : 0;
  },

  muse_js_sock_wait__deps: ['$MUSE'],
  muse_js_sock_wait__sig: 'iii',
  muse_js_sock_wait__async: 'auto',
  muse_js_sock_wait: async (id, timeout) => {
    const s = MUSE.socks[id];
    if (!s) return -1;
    if (s.rx.length || s.state === 3 || s.state === 0) return 1;
    return await new Promise((resolve) => {
      const t = timeout >= 0 ? setTimeout(() => resolve(0), timeout) : null;
      s.waiters.push(() => { if (t) clearTimeout(t); resolve(1); });
    });
  },

  muse_js_sock_close__deps: ['$MUSE'],
  muse_js_sock_close__sig: 'vi',
  muse_js_sock_close: (id) => {
    const s = MUSE.socks[id];
    if (s) MUSE.close(s);
  },
});
