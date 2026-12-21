/* Runs bulkhead.js on the rendered tabs (tests/.work/pages.html) in jsdom with a stub jQuery: tables are filled,
 * hostile values stay text, Save posts the expected action, choosing enforce asks first. */
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');
const here = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(here, 'tests/.work/pages.html'), 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
const js = fs.readFileSync(path.join(here, 'src/usr/local/emhttp/plugins/unraid-bulkhead/assets/bulkhead.js'), 'utf8');
let fail = 0, n = 0;
function ok(c, what) { n++; if (c) console.log('ok   ' + what); else { console.log('FAIL ' + what); fail++; } }
const dom = new JSDOM('<!DOCTYPE html><body>' + html + '</body>', { runScripts: 'outside-only' });
const w = dom.window;
const posts = [];
let confirms = 0;
w.confirm = () => { confirms++; return false; };
w.$ = { post: (url, params, cb) => { posts.push(params); cb({ ok: true, message: 'Saved.' }); return { fail: () => {} }; } };
w.eval(js);
w.eval(js);   // the script is included once per tab: the second run must not add a second set of rows
const d = w.document;
ok(d.querySelectorAll('#bh-status-assess li').length > 0, 'status: assessments listed');
ok(d.querySelectorAll('#bh-status-modes tbody tr').length === 5, 'status: 5 features, once');
ok(d.querySelectorAll('#bh-status-protect tbody tr').length >= 1, 'status: protected set listed');
const wgRows = Array.from(d.querySelectorAll('#bh-status-webgui tbody tr'));
const wgLabels = wgRows.map(r => r.querySelector('th[scope=row]').textContent);
ok(['Limit', 'Workers now', 'Most workers seen', 'Limit reached, lines in the system log', 'Requests waiting now', 'Memory per worker', 'Highest limit the memory allows', 'Burst or held', 'What Bulkhead does'].every(l => wgLabels.filter(x => x === l).length === 1), 'status: Web GUI workers block has each fact once: ' + wgLabels.join(' | '));
ok(wgRows.every(r => r.cells.length === 3 && r.cells[1].textContent.trim() !== '' && r.cells[2].textContent.trim() !== '' && r.cells[2].className === 'bh-source'), 'status: every Web GUI workers row has a value and a source');
ok(d.querySelector('#bh-status-webgui caption') !== null && d.querySelectorAll('#bh-status-webgui thead th[scope=col]').length === 3, 'status: the Web GUI workers table has a caption and column headers');
ok(d.querySelectorAll('#bh-caps-containers tbody tr').length === 2, 'caps: 2 containers, once');
ok(d.querySelector('#bh-caps-containers input[disabled]') !== null, 'caps: the own-limit container has no cap field');
const kt = d.querySelector('#bh-kills-table tbody');
ok(kt.querySelectorAll('img').length === 0 && kt.textContent.includes('<img src=x'), 'kill log: a hostile name stays text');
d.getElementById('bh-caps-use-all').click();
ok(Array.from(d.querySelectorAll('#bh-caps-containers input')).some(i => i.value !== ''), 'caps: Fill in suggestions fills a field');
d.getElementById('bh-caps-save').click();
ok(posts.length === 1 && posts[0].action === 'saveCaps' && JSON.parse(posts[0].caps).containers.web, 'caps: Save posts saveCaps with the caps');
const sel = d.getElementById('bh-cfg-OOM_MODE');
sel.value = 'enforce';
sel.dispatchEvent(new w.Event('change'));
ok(confirms === 1 && sel.value === 'observe', 'settings: enforce asks first; No keeps observe');
d.getElementById('bh-settings-save').click();
const cp = posts[posts.length - 1];
ok(cp.action === 'saveConfig' && JSON.parse(cp.config).OOM_MODE === 'observe' && Object.keys(JSON.parse(cp.config)).length === 21, 'settings: Apply posts all 21 settings');
ok(d.querySelectorAll('#bh-settings label[title]').length === 21, 'settings: every setting has a tooltip');
ok(Array.from(d.querySelectorAll('#bh-settings td.bh-hint')).filter(t => /ex\. /.test(t.textContent)).length === 21, 'settings: every setting has an ex. value');
console.log(n + ' checks, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
