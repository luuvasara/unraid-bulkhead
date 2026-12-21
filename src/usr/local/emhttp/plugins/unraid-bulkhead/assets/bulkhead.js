/* Bulkhead pages. Data comes embedded as JSON; every value is put in with textContent, never as HTML. */
(function () {
  'use strict';
  var AJAX = '/plugins/unraid-bulkhead/include/ajax.php';
  function el(id) { return document.getElementById(id); }
  function data(id) { var s = el(id); if (!s) return null; try { return JSON.parse(s.textContent); } catch (e) { return null; } }
  function once(id) { var p = el(id); if (!p || p.getAttribute('data-started')) return null; p.setAttribute('data-started', '1'); return p; }
  function fmt(b) {
    if (b === null || b === undefined || b === '' || isNaN(b)) return '-';
    b = Number(b);
    if (b < 0) return '-' + fmt(-b);
    if (b >= 1073741824) return (b / 1073741824).toFixed(1) + ' GiB';
    if (b >= 1048576) return Math.round(b / 1048576) + ' MiB';
    if (b >= 1024) return Math.round(b / 1024) + ' KiB';
    return b + ' B';
  }
  function cfgSize(b) { return b % 1073741824 === 0 ? (b / 1073741824) + 'G' : Math.ceil(b / 1048576) + 'M'; }
  function span(s) { if (!s) return '-'; if (s >= 86400) return (s / 86400).toFixed(1) + ' days'; if (s >= 3600) return (s / 3600).toFixed(1) + ' h'; return Math.round(s / 60) + ' min'; }
  function node(tag, text, cls) { var n = document.createElement(tag); if (text !== undefined && text !== null) n.textContent = String(text); if (cls) n.className = cls; return n; }
  function cell(tr, text, small, cls) {
    var td = node('td', null, cls);
    td.appendChild(document.createTextNode(text === undefined || text === null || text === '' ? '-' : String(text)));
    if (small) td.appendChild(node('span', small, 'bh-small'));
    tr.appendChild(td); return td;
  }
  function modeSpan(m) { return node('span', m, 'bh-mode bh-mode-' + m); }
  function post(params, note, done) {
    note.textContent = 'Working...';
    $.post(AJAX, params, function (d) {
      if (!d || typeof d !== 'object') { note.textContent = 'Error: the answer was not the expected one (the session may have ended: reload the page).'; return; }
      note.textContent = d.ok ? (d.message || 'Done.') : 'Error: ' + (d.error || 'unknown');
      if (done) done(d);
    }).fail(function (x) { note.textContent = 'Error: ' + (x.status ? 'the server answered HTTP ' + x.status : 'no answer from the server') + '.'; });
  }
  function stateText(r) {
    var s = r.state;
    var t = { applied: 'applied', held: 'held', error: 'error', observe: 'would apply', off: 'off', none: 'no cap', 'own-limit': 'own limit', enforce: 'enforce', 'no-docker': 'Docker not running' }[s] || s;
    return t;
  }

  /* ---------- Status ---------- */
  if (once('bh-status')) {
    var d = data('bh-data-status') || {};
    var bar = el('bh-status-bar'), os = d.oomd || {}, cfg = d.cfg || {};
    function item(label, value, cls) { var s = node('span'); s.appendChild(node('b', label + ': ')); s.appendChild(node('span', value, cls)); bar.appendChild(s); }
    item('Daemon', d.running ? 'running' : 'not running', d.running ? 'bh-lvl-ok' : 'bh-lvl-act');
    var age = os.epoch ? Math.round(Date.now() / 1000 - Number(os.epoch)) : null;
    item('Early OOM killer', cfg.OOM_MODE === 'off' ? 'off' : (age !== null && age < 30 ? os.mode + ' (status ' + age + ' s old)' : 'not running'), cfg.OOM_MODE === 'off' ? '' : (age !== null && age < 30 ? 'bh-lvl-ok' : 'bh-lvl-act'));
    item('Last scan', d.plan_age === null || d.plan_age === undefined ? 'none yet' : d.plan_age + ' s ago');
    if (os.version) item('Killer version', os.version);
    var m = d.mem || {}, cards = el('bh-status-mem');
    function card(v, l, s) { var c = node('div', null, 'bh-card'); c.appendChild(node('div', v, 'bh-card-v')); c.appendChild(node('div', l, 'bh-card-l')); if (s) c.appendChild(node('div', s, 'bh-card-s')); cards.appendChild(c); }
    card(fmt(m.MemTotal), 'RAM', '/proc/meminfo MemTotal');
    card(fmt(m.available), 'Available', 'MemAvailable ' + fmt(m.MemAvailable) + ' + reclaimable ZFS ARC ' + fmt(m.ARC_reclaimable));
    card(os.threshold_kB ? fmt(os.threshold_kB * 1024) : '-', 'Kill threshold', 'smaller of ' + cfg.OOM_MIN_PCT + '% of RAM and ' + cfg.OOM_MIN_MB + ' MiB, for ' + cfg.OOM_SUSTAIN + ' s');
    card(fmt(m.ARC), 'ZFS ARC', '/proc/spl/kstat/zfs/arcstats size');
    card(fmt(m.Shmem), 'Shmem', 'shared memory and RAM disks (tmpfs): a kill cannot free it');
    card(m.SwapTotal ? fmt(m.SwapTotal - m.SwapFree) + ' / ' + fmt(m.SwapTotal) : 'none', 'Swap used', '/proc/meminfo');
    var p = d.plan || {}, tb = el('bh-status-modes').tBodies[0];
    function mrow(name, mode, what) { var tr = node('tr'); cell(tr, name); var td = node('td'); td.appendChild(modeSpan(mode)); tr.appendChild(td); cell(tr, what); tb.appendChild(tr); }
    var dk = p.docker || {};
    mrow('Docker cap', cfg.DOCKER_CAP_MODE, !dk.stats || !dk.stats.exists ? 'Docker is not running.' : (cfg.DOCKER_CAP_MODE === 'off' ? 'Nothing.' : (dk.state === 'applied' ? 'Cap ' + fmt(dk.target) + ' in force; Docker uses ' + fmt(dk.stats.current) + '.' : (dk.state === 'held' ? dk.why : 'Would cap Docker at ' + fmt(dk.target) + ' (' + cfg.DOCKER_CAP + '); it uses ' + fmt(dk.stats.current) + '.' + (dk.why ? ' ' + dk.why : '')))));
    mrow('Container caps', cfg.CONTAINER_CAP_MODE, p.containers + ' containers; see the Caps tab' + (p.held ? ' (' + p.held + ' held)' : '') + '.');
    mrow('Plugin caps', cfg.PLUGIN_CAP_MODE, p.plugins + ' plugins with processes; see the Caps tab.');
    var pr = p.protect || {};
    mrow('Protection', cfg.PROTECT_MODE, (pr.procs ? pr.procs.length : 0) + ' processes, ' + fmt(pr.rss) + ' RSS, reserve ' + fmt(pr.reserve) + '.');
    mrow('Early OOM killer', cfg.OOM_MODE, cfg.OOM_MODE === 'enforce' ? 'Ends the largest process outside the protected set when available memory stays under the threshold.' : (cfg.OOM_MODE === 'observe' ? 'Logs what it would end (Kill log tab); ends nothing.' : 'Nothing.'));
    var ul = el('bh-status-assess');
    (d.assess || []).forEach(function (a) {
      var li = node('li', null, 'bh-lvl-' + a.lvl);
      li.appendChild(node('span', { act: 'Act', watch: 'Watch', info: 'Info', ok: 'OK' }[a.lvl] || a.lvl, 'bh-badge'));
      li.appendChild(document.createTextNode(' ' + a.text));
      li.appendChild(node('span', 'Why: ' + a.cause + ' Source: ' + a.source, 'bh-small'));
      ul.appendChild(li);
    });
    var wg = d.webgui || {}, wt = el('bh-status-webgui').tBodies[0];
    (wg.rows || []).forEach(function (r) {
      var tr = node('tr');
      var th = node('th', r[0]); th.setAttribute('scope', 'row'); tr.appendChild(th);
      cell(tr, r[1], null, r[0] === 'Burst or held' && wg.state === 'held' ? 'bh-lvl-watch-text' : null);
      cell(tr, r[2], null, 'bh-source');
      wt.appendChild(tr);
    });
    var pt = el('bh-status-protect').tBodies[0];
    (pr.procs || []).forEach(function (r) {
      var tr = node('tr');
      cell(tr, r.comm, r.role !== r.comm ? r.role : null); cell(tr, r.pid, null, 'bh-num'); cell(tr, fmt(r.rss), null, 'bh-num'); cell(tr, r.cg);
      cell(tr, r.adj, r.adj_target !== r.adj ? 'enforce: ' + r.adj_target : null);
      cell(tr, { protected: 'protected', observe: 'would protect', off: 'off', error: 'error', 'other-group': 'in another group, left there',
        'killer-only': 'not moved (the workers it starts would be born in the group); the OOM killer never takes it' }[r.state] || r.state);
      pt.appendChild(tr);
    });
    Array.prototype.forEach.call(document.querySelectorAll('#bh-status [data-bh-control]'), function (b) {
      b.addEventListener('click', function () { post({ action: 'control', cmd: b.getAttribute('data-bh-control') }, el('bh-status-note')); });
    });
  }

  /* ---------- Caps ---------- */
  if (once('bh-caps')) {
    var c = data('bh-data-caps') || {}, rec = c.rec || {}, ccfg = c.cfg || {};
    el('bh-caps-factor').textContent = rec.factor;
    el('bh-caps-cdef').textContent = ccfg.CONTAINER_DEFAULT_CAP || 'none';
    var dr = rec.docker, dt = el('bh-caps-docker').tBodies[0], dtr = node('tr');
    if (dr) {
      cell(dtr, fmt(dr.current), null, 'bh-num');
      cell(dtr, fmt(dr.peak), 'over ' + span(dr.observed_s), 'bh-num');
      cell(dtr, fmt(dr.peak_since_start), 'memory.peak', 'bh-num');
      cell(dtr, c.docker && c.docker.stats && typeof c.docker.stats.max === 'number' ? fmt(c.docker.stats.max) : 'none', null, 'bh-num');
      cell(dtr, ccfg.DOCKER_CAP + ' = ' + fmt(dr.target), 'mode ' + ccfg.DOCKER_CAP_MODE);
      cell(dtr, stateText(dr), c.docker && c.docker.why ? c.docker.why : null);
      cell(dtr, dr.suggest ? cfgSize(dr.suggest) : '-', dr.suggest ? (dr.enough ? dr.reason : 'too little data; ' + dr.reason) : 'no samples yet');
    } else { cell(dtr, 'Docker is not running.'); }
    dt.appendChild(dtr);
    var inputs = [];
    function capRows(tableId, rows, kind) {
      var tb = el(tableId).tBodies[0];
      if (!rows || !rows.length) { var tr0 = node('tr'); var td0 = cell(tr0, kind === 'containers' ? 'No containers.' : 'No plugin processes found.'); td0.colSpan = 8; tb.appendChild(tr0); return; }
      rows.forEach(function (r) {
        var tr = node('tr');
        cell(tr, r.name, kind === 'plugins' ? (r.comms || []).join(', ') : null);
        if (kind === 'plugins') cell(tr, r.procs, null, 'bh-num');
        cell(tr, fmt(r.current), null, 'bh-num');
        cell(tr, fmt(r.peak), r.peak ? 'over ' + span(r.observed_s) : null, 'bh-num');
        if (kind === 'containers') cell(tr, fmt(r.peak_since_start), null, 'bh-num');
        cell(tr, r.own_limit ? fmt(r.own_limit) : (r.target ? fmt(r.target) : '-'), r.own_limit ? 'own template limit' : (r.source || null), 'bh-num');
        cell(tr, stateText(r), r.why || null);
        cell(tr, r.suggest && !r.own_limit ? cfgSize(r.suggest) : '-', r.suggest && !r.own_limit ? (r.enough ? r.reason : 'too little data; ' + r.reason) : null);
        var td = node('td'), inp = document.createElement('input');
        inp.type = 'text'; inp.placeholder = r.own_limit ? 'own limit' : 'default';
        inp.value = (c.caps && c.caps[kind] && c.caps[kind][r.name]) || '';
        inp.disabled = !!r.own_limit;
        inp.setAttribute('aria-label', 'Cap for ' + r.name);
        inp.title = 'A size such as 512M or 4G. Empty = the default.';
        inputs.push({ kind: kind, name: r.name, input: inp, suggest: r.own_limit ? null : r.suggest });
        td.appendChild(inp); tr.appendChild(td); tb.appendChild(tr);
      });
    }
    capRows('bh-caps-containers', rec.containers, 'containers');
    capRows('bh-caps-plugins', rec.plugins, 'plugins');
    el('bh-caps-use-all').addEventListener('click', function () {
      var n = 0;
      inputs.forEach(function (i) { if (!i.input.disabled && i.input.value === '' && i.suggest) { i.input.value = cfgSize(i.suggest); n++; } });
      el('bh-caps-note').textContent = n + ' fields filled in; press Save caps to keep them.';
    });
    el('bh-caps-save').addEventListener('click', function () {
      var out = { containers: {}, plugins: {} };
      inputs.forEach(function (i) { if (i.input.value.trim() !== '') out[i.kind][i.name] = i.input.value.trim(); });
      post({ action: 'saveCaps', caps: JSON.stringify(out) }, el('bh-caps-note'));
    });
  }

  /* ---------- Kill log ---------- */
  if (once('bh-kills')) {
    var k = data('bh-data-kills') || {}, ko = k.oomd || {}, kcfg = k.cfg || {};
    el('bh-kills-thr').textContent = 'Now: mode ' + kcfg.OOM_MODE + (ko.threshold_kB ? ', threshold ' + fmt(ko.threshold_kB * 1024) + ', available ' + fmt(ko.available_kB * 1024) + ', ' + (ko.kills || 0) + ' kills and ' + (ko.would_kills || 0) + ' would-kills since the killer started.' : '.');
    var kt = el('bh-kills-table').tBodies[0];
    if (!(k.kills || []).length) { var tr0 = node('tr'); var td0 = cell(tr0, 'No entries: memory has not stayed under the threshold since Bulkhead was installed.'); td0.colSpan = 8; kt.appendChild(tr0); }
    (k.kills || []).forEach(function (r) {
      var tr = node('tr');
      cell(tr, r.time); cell(tr, r.action, null, r.action === 'kill' ? 'bh-lvl-act' : null);
      cell(tr, r.comm, r.exe && r.exe !== '-' ? r.exe + ' (pid ' + r.pid + ')' : null); cell(tr, r.where);
      cell(tr, fmt(r.rss_kB * 1024), null, 'bh-num');
      cell(tr, fmt(r.available_kB * 1024) + ' / ' + fmt(r.threshold_kB * 1024), r.note || null, 'bh-num');
      cell(tr, fmt(r.Shmem_kB * 1024), null, 'bh-num');
      var td = node('td');
      if (r.snapshot) {
        var b = node('button', 'Show', 'bh-btn'); b.type = 'button';
        b.addEventListener('click', function () {
          post({ action: 'snapshot', name: r.snapshot }, el('bh-kills-note'), function (d) { if (d.ok) { var pre = el('bh-kills-snap'); pre.textContent = d.text; pre.hidden = false; el('bh-kills-note').textContent = r.snapshot; } });
        });
        td.appendChild(b);
      } else td.textContent = '-';
      tr.appendChild(td); kt.appendChild(tr);
    });
  }

  /* ---------- Settings ---------- */
  if (once('bh-settings')) {
    var fields = document.querySelectorAll('#bh-settings [data-key]');
    Array.prototype.forEach.call(fields, function (f) {
      if (!f.getAttribute('data-mode')) return;
      f.addEventListener('change', function () {
        if (f.value === 'enforce' && f.getAttribute('data-was') !== 'enforce') {
          var label = document.querySelector('label[for="' + f.id + '"]');
          var ok = window.confirm((label ? label.textContent.replace(/:$/, '') : 'This feature') + ': enforce changes the system (caps, cgroups, kills). Check its numbers on the Status, Caps and Kill log tabs first. Switch to enforce?');
          if (!ok) f.value = f.getAttribute('data-was');
        }
      });
    });
    /* Web GUI request limits: a preset fills the two numbers, a changed number makes the preset Custom, Off greys them */
    var wlSel = el('bh-cfg-WEBGUI_LIMITS'), wlS = el('bh-cfg-WEBGUI_STREAMS'), wlW = el('bh-cfg-WEBGUI_WORKERS'), wlTimers = [], wlGen = 0;
    function wlOpt() { return wlSel.options[wlSel.selectedIndex]; }
    function wlSync(fill) {
      var o = wlOpt(), off = wlSel.value === 'off';
      if (fill && o && o.getAttribute('data-streams')) { wlS.value = o.getAttribute('data-streams'); wlW.value = o.getAttribute('data-workers'); }
      if (fill && off) { wlS.value = wlS.getAttribute('placeholder'); wlW.value = wlW.getAttribute('placeholder'); }
      wlS.disabled = off; wlW.disabled = off;
      Array.prototype.forEach.call(document.querySelectorAll('#bh-settings .bh-presets tr[data-preset]'), function (tr) {
        if (tr.getAttribute('data-preset') === wlSel.value) tr.className = 'bh-preset-on'; else tr.removeAttribute('class');
      });
    }
    if (wlSel && wlS && wlW) {
      wlSel.addEventListener('change', function () {
        if (wlSel.getAttribute('data-was') === 'off' && wlSel.value !== 'off') {
          var ok = window.confirm('Web GUI request limits: Bulkhead will change Unraid\'s web server settings (in RAM) and reload nginx, and php-fpm too when the worker number differs from Unraid\'s. A reload of php-fpm makes web GUI requests under way at that moment fail once. Off puts Unraid\'s own values back. Turn it on?');
          if (!ok) wlSel.value = 'off';
        }
        wlSync(true);
      });
      [wlS, wlW].forEach(function (f) {
        f.addEventListener('input', function () {
          var o = wlOpt();
          if (wlSel.value === 'off' || wlSel.value === 'custom' || !o) return;
          if (wlS.value !== o.getAttribute('data-streams') || wlW.value !== o.getAttribute('data-workers')) { wlSel.value = 'custom'; wlSync(false); }
        });
      });
      wlSync(false);
    }
    /* the daemon applies the limits a moment after the save: ask what holds, a few times, until it has an outcome */
    function wlPoll() {
      wlTimers.forEach(function (t) { clearTimeout(t); }); wlTimers = [];
      var now = el('bh-wl-now'), settled = false, gen = ++wlGen;
      if (!now) return;
      now.textContent = 'Now: being applied...';
      [3000, 7000, 12000, 20000, 30000].forEach(function (ms) {
        wlTimers.push(setTimeout(function () {
          if (settled) return;
          /* a request can fail while php-fpm reloads: the next one asks again */
          $.post(AJAX, { action: 'limitsState' }, function (d) { if (gen === wlGen && d && d.ok && !settled) { now.textContent = 'Now: ' + d.text; settled = !!d.settled; } });
        }, ms));
      });
    }
    el('bh-settings-save').addEventListener('click', function () {
      var cfg = {};
      Array.prototype.forEach.call(fields, function (f) { cfg[f.getAttribute('data-key')] = f.value; });
      post({ action: 'saveConfig', config: JSON.stringify(cfg) }, el('bh-settings-note'), function (d) {
        if (!d.ok) return;
        Array.prototype.forEach.call(fields, function (f) { if (f.getAttribute('data-mode')) f.setAttribute('data-was', f.value); });
        if (wlSel && d.preset) { wlSel.value = d.preset; wlSel.setAttribute('data-was', d.preset); wlSync(false); }
        if (d.limits) wlPoll();
      });
    });
  }
})();
