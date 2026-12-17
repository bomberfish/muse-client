/* library_demo.js - UI imports of muse_demo.c. The page supplies
 * Module.demoUI = { prompt(kind, hint) -> Promise<string|null>,
 *                   choose(kind, items) -> Promise<int>,
 *                   notice(kind, text), event(type, a, b) }.
 * Answers go straight into the library's buffer (which it wipes); nothing
 * here keeps or logs them. */
addToLibrary({
  demo_js_prompt__deps: ['$UTF8ToString', '$stringToUTF8'],
  demo_js_prompt__sig: 'iippp',
  demo_js_prompt__async: 'auto',
  demo_js_prompt: async (kind, hint, buf, cap) => {
    let answer = await Module['demoUI'].prompt(kind, hint ? UTF8ToString(hint)
                                                          : null);
    if (answer === null || answer === undefined) return 1;
    stringToUTF8(answer, buf, cap);
    answer = null;
    return 0;
  },

  demo_js_choose__deps: ['$UTF8ToString'],
  demo_js_choose__sig: 'iipp',
  demo_js_choose__async: 'auto',
  demo_js_choose: async (kind, items, n) => {
    const list = [];
    for (let i = 0; i < n; i++)
      list.push(UTF8ToString(HEAPU32[(items >> 2) + i]));
    const r = await Module['demoUI'].choose(kind, list);
    return typeof r === 'number' ? r : -1;
  },

  demo_js_notice__deps: ['$UTF8ToString'],
  demo_js_notice__sig: 'vip',
  demo_js_notice: (kind, text) => {
    Module['demoUI'].notice(kind, UTF8ToString(text));
  },

  demo_js_event__deps: ['$UTF8ToString'],
  demo_js_event__sig: 'vppp',
  demo_js_event: (type, a, b) => {
    Module['demoUI'].event(UTF8ToString(type), a ? UTF8ToString(a) : null,
                           b ? UTF8ToString(b) : null);
  },
});
