/* About tab of the plugin kit: draws the version and the changes from the root's data-changes, as text and links, never as HTML.
 * All tabs of an Unraid page share one DOM, so every About root is found and started once. */
(function () {
  'use strict';
  document.querySelectorAll('div.kit-about[data-changes]').forEach(function (root) {
    if (root.getAttribute('data-started')) return;
    root.setAttribute('data-started', '1');
    var changes = [];
    try { changes = JSON.parse(root.getAttribute('data-changes') || '[]'); } catch (e) { changes = []; }
    if (!Array.isArray(changes)) changes = [];
    function part(name) { return root.querySelector('[data-kit="' + name + '"]'); }
    // Credits: an https address in a note is a link (a GitHub issue or pull request shows as "issue 1", "pull request 1"),
    // and in a note that has such a GitHub link, @name is that person's GitHub profile ("@hourly" elsewhere stays text).
    function text(el, s) {
      var gh = /https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/(?:issues|pull)\/\d+/.test(s);
      var re = /https:\/\/[^\s<>"'()]*[^\s<>"'().,;:!?]|@[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?![\w\/])/g, at = 0, m;
      function plain(t) { if (t) el.appendChild(document.createTextNode(t)); }
      while ((m = re.exec(s))) {
        var w = m[0], who = w.charAt(0) === '@';
        if (who && (!gh || /[\w.@\/-]/.test(s.charAt(m.index - 1)))) continue;
        plain(s.slice(at, m.index));
        var a = document.createElement('a'), n = w.match(/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/(issues|pull)\/(\d+)$/);
        a.href = who ? 'https://github.com/' + w.slice(1) : w;
        a.target = '_blank';
        a.rel = 'noopener';
        a.textContent = n ? (n[1] === 'pull' ? 'pull request ' : 'issue ') + n[2] : w;
        el.appendChild(a);
        at = m.index + w.length;
      }
      plain(s.slice(at));
    }
    function items(ul, list) {   // `text` in the notes becomes <code>; the rest is text and links, never HTML
      (Array.isArray(list) ? list : []).forEach(function (t) {
        var li = document.createElement('li');
        String(t).split('`').forEach(function (p, i) {
          var n = document.createElement(i % 2 ? 'code' : 'span');
          if (i % 2) n.textContent = p; else text(n, p);
          li.appendChild(n);
        });
        ul.appendChild(li);
      });
    }
    var top = changes[0];
    part('ver').textContent = top ? 'Version ' + String(top.version) : 'Version not known';
    if (top) items(part('latest'), top.items);
    else {
      var li = document.createElement('li');
      li.textContent = 'The release notes are not available. Reinstall the plugin to restore them.';
      part('latest').appendChild(li);
    }
    if (changes.length > 1) {
      var box = part('oldbody');
      changes.slice(1).forEach(function (r) {
        var h = document.createElement('h4');
        h.className = 'kit-about-rel';
        h.textContent = String(r.version);
        var ul = document.createElement('ul');
        ul.className = 'kit-about-list';
        items(ul, r.items);
        box.appendChild(h);
        box.appendChild(ul);
      });
      part('old').hidden = false;
    }
  });
})();
