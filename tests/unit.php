<?php
/* Unit tests on a fake server tree (BH_ROOT): settings, the plan in observe and enforce, the journal and restore,
 * plugin attribution, sampling, notifications, the flash copy. Nothing here touches the real /sys or /proc. */
$HERE = dirname(__DIR__);
$R = "$HERE/tests/.work/unit-root";
exec('rm -rf ' . escapeshellarg($R));
putenv("BH_ROOT=$R");
require "$HERE/src/usr/local/emhttp/plugins/unraid-bulkhead/include/bulkhead.php";
$fail = 0; $n = 0;
function ok($c, string $what) { global $fail, $n; $n++; if ($c) echo "ok   $what\n"; else { echo "FAIL $what\n"; $fail++; } }
function put(string $rel, string $data) { global $R; @mkdir(dirname("$R$rel"), 0755, true); file_put_contents("$R$rel", $data); }
function get(string $rel) { global $R; return trim((string)@file_get_contents("$R$rel")); }

/* ---- settings ---- */
put('/boot/config/plugins/unraid-bulkhead/bulkhead.cfg', "# c\nOOM_MODE=\"enforce\"\nDOCKER_CAP=\"20G\"\nOOM_MIN_PCT=\"99\"\nFOO=\"1\"\nPLUGIN_PATTERNS=\"x=a\"b\"\nNOTIFY=\"no\"\n\$(touch /x)\nPROTECT_RESERVE=\"1g\"\n");
[$c, $e] = bh_config();
ok($c['OOM_MODE'] === 'enforce', 'a valid mode is read');
ok($c['DOCKER_CAP'] === '20G', 'a size is read and normalised');
ok($c['OOM_MIN_PCT'] === '5', 'an out-of-range number falls back to the default');
ok($c['PLUGIN_PATTERNS'] === '', 'a value with a quote is refused');
ok($c['PROTECT_RESERVE'] === '1G', 'lower-case unit accepted, normalised');
ok($c['DOCKER_CAP_MODE'] === 'observe' && $c['PROTECT_MODE'] === 'observe' && $c['CONTAINER_CAP_MODE'] === 'observe' && $c['PLUGIN_CAP_MODE'] === 'observe', 'defaults: every enforcing feature in observe');
ok(count($e) === 4, 'four errors reported (range, unknown key, quote in a value, not KEY="value"): ' . count($e));
ok(bh_validate('DOCKER_CAP', '75%') === '75%' && bh_validate('DOCKER_CAP', '5%') === null && bh_validate('DOCKER_CAP', '96%') === null, 'docker cap percent range 10-95');
ok(bh_validate('DOCKER_CAP', '100M') === null && bh_validate('DOCKER_CAP', '1.5G') === '1536M', 'docker cap size: at least 128M, fractional G');
ok(bh_validate('PLUGIN_PATTERNS', 'a=[') === null && bh_validate('PLUGIN_PATTERNS', 'a=^/opt/a/;b=bd') === 'a=^/opt/a/;b=bd', 'patterns: bad regex refused, pairs kept');
ok(bh_config_write(['PLUGIN_PATTERNS' => 'backup=^backup\\.php$', 'OOM_MODE' => 'observe']) && bh_config()[0]['PLUGIN_PATTERNS'] === 'backup=^backup\\.php$' && bh_config()[1] === [], 'a pattern with \\ and $ survives the write and the read');
ok(bh_validate('PLUGIN_PATTERNS', 'a=x"y') === null, 'patterns: a quote is refused (it would end the value in the file)');
ok(bh_validate('OOM_PROTECT_EXTRA', 'plex, postgres') === 'plex,postgres' && bh_validate('OOM_PROTECT_EXTRA', 'a b') === null, 'comm list');
ok(bh_validate('OOM_MODE', 'kill') === null, 'unknown mode refused');
ok(bh_config_write(['OOM_MODE' => 'observe']) && bh_config()[0]['OOM_MODE'] === 'observe' && bh_config()[1] === [], 'config write round-trips with no errors');
ok(!bh_config_write(['OOM_MODE' => 'bogus']), 'config write refuses an invalid value');
ok(bh_parse_size('512M') === 536870912 && bh_parse_size('2G') === 2147483648 && bh_parse_size('x') === null && bh_parse_size('0') === null, 'parse sizes');
ok(bh_recommend(1000 * BH_MiB, 1.5) === 1536 * BH_MiB && bh_recommend(10 * BH_MiB, 1.5) === 128 * BH_MiB && bh_recommend(1001 * BH_MiB, 1.5) === 1536 * BH_MiB, 'recommendation: x factor, up to 64 MiB, at least 128 MiB');

/* ---- a fake server ---- */
$G = BH_GiB; $M = BH_MiB;
put('/proc/meminfo', "MemTotal:        4194304 kB\nMemFree:          100000 kB\nMemAvailable:    2097152 kB\nCached: 500000 kB\nShmem:            102400 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n");
put('/proc/spl/kstat/zfs/arcstats', "13 1 0x01\nname type data\nc_min 4 104857600\nsize 4 524288000\n");
put('/proc/uptime', "100000.00 1.00\n");
put('/sys/fs/cgroup/cgroup.controllers', "cpuset cpu io memory pids\n");
put('/sys/fs/cgroup/cgroup.procs', "");
put('/sys/devices/system/cpu/isolated', "\n");
$ID = str_repeat('a', 64); $ID2 = str_repeat('b', 64);
foreach (['docker' => [$G, 'max', 2 * $G], "docker/$ID" => [200 * $M, 'max', 300 * $M], "docker/$ID2" => [100 * $M, (string)(512 * $M), 120 * $M]] as $g => [$cur, $max, $pk]) {
  put("/sys/fs/cgroup/$g/memory.current", "$cur\n"); put("/sys/fs/cgroup/$g/memory.max", "$max\n"); put("/sys/fs/cgroup/$g/memory.peak", "$pk\n");
  put("/sys/fs/cgroup/$g/memory.events", "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n"); put("/sys/fs/cgroup/$g/memory.swap.max", "max\n");
}
put("/var/lib/docker/containers/$ID/config.v2.json", '{"Name":"/web"}');
put("/var/lib/docker/containers/$ID/hostconfig.json", '{"Memory":0}');
put("/var/lib/docker/containers/$ID2/config.v2.json", '{"Name":"/db"}');
put("/var/lib/docker/containers/$ID2/hostconfig.json", '{"Memory":536870912}');
foreach (['bulkhead-protected' => ['memory.min' => '0', 'memory.low' => '0'], 'bulkhead-plugins' => ['cgroup.subtree_control' => ''], 'bulkhead-plugins/foo' => ['memory.max' => 'max'], 'bulkhead-plugins/bar' => ['memory.max' => 'max']] as $g => $files) {
  put("/sys/fs/cgroup/$g/cgroup.procs", '');
  foreach ($files as $f => $v) put("/sys/fs/cgroup/$g/$f", "$v\n");
}
/* the fake tree cannot create control files on mkdir as the kernel does: these groups are on record as made by Bulkhead */
put('/var/lib/unraid-bulkhead/originals.json', json_encode(['files' => [], 'adj' => [], 'moved' => [], 'groups' => ['bulkhead-protected' => 'x', 'bulkhead-plugins' => 'x', 'bulkhead-plugins/foo' => 'x', 'bulkhead-plugins/bar' => 'x']]));
/* pid => [comm, ppid, rss pages, cgroup, argv, exe, adj] */
$procs = [
  1 => ['init', 0, 100, '/', ['init'], '/sbin/init', 0],
  100 => ['sshd', 1, 2000, '/', ['/usr/sbin/sshd'], '/usr/sbin/sshd', -1000],
  101 => ['sshd', 100, 2000, '/c1', ['sshd: root@pts/0'], '/usr/sbin/sshd', 0],
  200 => ['emhttpd', 1, 5000, '/', ['/usr/local/sbin/emhttpd'], '/usr/local/sbin/emhttpd', 0],
  300 => ['nginx', 1, 3000, '/', ['nginx: master process'], '/usr/sbin/nginx', 0],
  400 => ['php-fpm', 1, 9000, '/', ['php-fpm: pool www'], '/usr/sbin/php-fpm', 0],
  401 => ['php-fpm', 400, 30000, '/', ['php-fpm: pool www'], '/usr/sbin/php-fpm', 0],   // a worker
  301 => ['nginx', 300, 3000, '/', ['nginx: worker process'], '/usr/sbin/nginx', 0],      // a worker
  303 => ['nginx', 600, 3000, '/', ['nginx', '-c', '/tmp/x.conf'], '/usr/sbin/nginx', 0],   // a host nginx a plugin started
  /* born in the protected group (13h sweep): 5 s old (start 9999500 ticks, uptime 100000 s) unless said otherwise */
  302 => ['nginx', 300, 3000, '/bulkhead-protected', ['nginx: worker process'], '/usr/sbin/nginx', 0, 0, null, 9999500],
  102 => ['sshd', 100, 2000, '/bulkhead-protected', ['sshd: root@pts/1'], '/usr/sbin/sshd', 0, 0, null, 9999500],
  402 => ['dockerd', 200, 5000, '/bulkhead-protected', ['/usr/bin/dockerd'], '/usr/bin/dockerd', 0, 0, null, 9999500],
  403 => ['php-fpm', 400, 8000, '/bulkhead-protected', ['php-fpm: pool www'], '/usr/sbin/php-fpm', 0, 0, null, 9999500],
  500 => ['node', 1, 30000, '/', ['node', '/usr/local/unraid-api/dist/main.js'], '/usr/local/bin/node', 0],
  600 => ['php', 1, 4000, '/', ['/usr/bin/php', '/usr/local/emhttp/plugins/foo/scripts/daemon', '--secret-arg'], '/usr/bin/php', 0],
  700 => ['bard', 1, 1000, '/', ['/usr/local/sbin/bard'], '/usr/local/sbin/bard', 0],
  800 => ['nodeapp', 1, 50000, "/docker/$ID", ['nodeapp'], '/app/nodeapp', 0],
  900 => ['shfs', 1, 7000, '/', ['/usr/libexec/unraid/shfs'], '/usr/libexec/unraid/shfs', 0],
  510 => ['node /usr/local', 1, 100, '/', ['node /usr/local/unraid-api/dist/main.js'], '/usr/local/bin/node', 0],
  950 => ['python3', 1, 6000, '/', ['python3', '/opt/mydaemon/run.py'], '/usr/bin/python3.12', 0],
  960 => ['bash', 1, 500, '/', ['mover', '/usr/local/emhttp/plugins/ca.mover.tuning/age_mover'], '/bin/bash', 0],
  961 => ['php', 960, 800, '/', ['/usr/bin/php', '/usr/local/emhttp/plugins/foo/mover.php'], '/usr/bin/php', 0],
  962 => ['python3', 961, 900, '/', ['python3', '/opt/mydaemon/copy.py'], '/usr/bin/python3.12', 0],
  /* look-alikes: none of them may be protected or count as the mover */
  970 => ['nginx', 1, 3000, "/docker/$ID", ['nginx: worker process'], '/usr/sbin/nginx', 0, 0, 'mnt:[2]'],
  971 => ['sshd', 1, 2000, '/', ['/usr/sbin/sshd'], '/tmp/sshd', 0],
  972 => ['nginx', 1, 3000, '/', ['nginx: worker process'], '/usr/sbin/nginx', 0, 1000],
  973 => ['bash', 1, 500, "/docker/$ID", ['mover', '/usr/local/emhttp/plugins/ca.mover.tuning/age_mover'], '/bin/bash', 0, 0, 'mnt:[2]'],
  974 => ['bash', 1, 500, '/', ['bash', '/root/age_mover.sh'], '/bin/bash', 0],
  975 => ['node', 1, 500, '/', ['node', 'x.js', '/usr/local/unraid-api/dist/main.js'], '/usr/local/bin/node', 0],
  976 => ['emhttpd', 1, 500, "/docker/$ID", ['/usr/libexec/unraid/emhttpd'], '/usr/libexec/unraid/emhttpd', 0, 0, 'mnt:[1]'],
  977 => ['nginx', 1, 500, '/', ['nginx: worker process'], '/usr/sbin/nginx', 0, 0, 'mnt:[3]'],
  978 => ['rsync', 960, 900, "/docker/$ID", ['rsync'], '/usr/bin/rsync', 0],
];
foreach ($procs as $pid => $row) {
  [$comm, $ppid, $rss, $cg, $argv, $exe, $adj] = $row; $uid = $row[7] ?? 0; $mnt = $row[8] ?? (strpos($cg, '/docker/') === 0 ? 'mnt:[2]' : 'mnt:[1]');
  $f = array_fill(0, 40, '0'); $f[0] = 'S'; $f[1] = (string)$ppid; $f[19] = (string)($row[9] ?? 1000 + $pid); $f[21] = (string)$rss;
  put("/proc/$pid/stat", "$pid ($comm) " . implode(' ', $f) . "\n");
  put("/proc/$pid/cgroup", "0::$cg\n");
  put("/proc/$pid/cmdline", implode("\0", $argv) . "\0");
  put("/proc/$pid/oom_score_adj", "$adj\n");
  @symlink($exe, "$R/proc/$pid/exe");
  put("/proc/$pid/status", "Name:\t$comm\nUid:\t$uid\t$uid\t$uid\t$uid\n");
  @mkdir("$R/proc/$pid/ns", 0755, true); @symlink($mnt, "$R/proc/$pid/ns/mnt");
}
put('/proc/2/stat', '2 (kthreadd) S 0 0 0 0 -1 2129984 ' . implode(' ', array_fill(0, 32, '0')) . "\n");   // PF_KTHREAD
foreach (['foo', 'bar', 'dynamix.x', 'unRAIDServer', 'unraid-bulkhead', 'mydaemon'] as $p) put("/var/log/plugins/$p.plg", '<PLUGIN/>');
put('/boot/config/plugins/bar/bar-1.0-x86_64-1.txz', 'x');
put('/var/log/packages/bar-1.0-x86_64-1', "PACKAGE NAME: bar\nFILE LIST:\n./\nusr/\nusr/local/sbin/\nusr/local/sbin/bard\ninstall/doinst.sh\n");

/* command lines are read through the shipped reader (bulkhead-procread) */
@mkdir("$R/usr/local/sbin", 0755, true);
ok(@symlink("$HERE/src/usr/local/sbin/bulkhead-procread", "$R/usr/local/sbin/bulkhead-procread"), 'the reader program is in the test tree');
$P = bh_procs();
ok($P[600]['noargv'] === '' && ($P[600]['argv'][2] ?? '') === '--secret-arg' && $P[1]['argv'] === ['init'], 'procs: command lines arrive through the timed reader, whole');
ok(!isset($P[2]), 'kernel threads are skipped');
ok($P[600]['rss'] === 4000 * 4096 && $P[100]['ppid'] === 1 && $P[800]['cg'] === "/docker/$ID", 'procs: rss, ppid and cgroup read');
ok(bh_protect_role($P[970]) === null && bh_protect_role($P[971]) === null && bh_protect_role($P[972]) === null && bh_protect_role($P[975]) === null && bh_protect_role($P[976]) === null && bh_protect_role($P[977]) === null, 'look-alikes are not protected: container nginx, sshd from /tmp, non-root nginx, API path as argv[2], emhttpd in a container cgroup, nginx in another mount namespace');
ok(!bh_never_tree($P[973], $P) && !bh_never_tree($P[974], $P) && !bh_never_tree($P[978], $P) && bh_never_tree($P[960], $P) && bh_never_tree($P[962], $P), 'the mover: a container with Mover Tuning\'s exact argv, a host script named age_mover and a container child of the host mover are not it; the host one and its host child are');
ok(bh_protect_role($P[400]) === 'php-fpm' && bh_protect_role($P[300]) === 'nginx' && bh_protect_role($P[401]) === null && bh_protect_role($P[301]) === null, 'pool: the php-fpm and nginx masters (ppid 1) are protected by identity, their workers are not');
put('/etc/php-fpm.d/www.conf', "[www]\n;             pm.max_children      - the maximum number of children\npm = ondemand\npm.max_children = 50\n");
$fp = bh_php_fpm_pool($P);
ok($fp !== null && $fp['workers'] === 2 && $fp['max'] === 50 && $fp['rss'] === ($P[401]['rss'] + $P[403]['rss']), 'pool: php-fpm pool = children of the host master running php-fpm (2 here), max_children from the uncommented line: ' . json_encode($fp));
ok(bh_php_fpm_pool(array_diff_key($P, [400 => 1])) === null, 'pool: no host php-fpm master, no pool line');
ok(bh_protect_role($P[301], $P) === 'nginx' && bh_protect_role($P[401], $P) === null && bh_protect_role($P[970], $P) === null && bh_protect_role($P[303], $P) === null, 'with the process table: the nginx worker of the host master joins it, a php-fpm worker, a container nginx and a host nginx a plugin started do not');
ok(bh_ident_match($P[401], [['/usr/sbin/php-fpm', []]]) && !bh_ident_match($P[401], [['/usr/sbin/php-fpm', [], 1]]), 'identity parent condition: the worker matches the program alone, not with ppid 1 (control and test)');
ok(bh_protect_role($P[100]) === 'sshd' && bh_protect_role($P[101]) === null && bh_protect_role($P[500]) === 'unraid-api' && bh_protect_role($P[510]) === 'unraid-api' && bh_protect_role($P[400]) === 'php-fpm', 'protect roles: sshd listener only, the API by its path, php-fpm');
$map = bh_plugin_map();
ok(array_keys($map) === ['bar', 'foo', 'mydaemon'], 'plugin map leaves out Unraid, dynamix and Bulkhead: ' . implode(',', array_keys($map)));
ok(bh_plugin_of($P[600], $map, []) === 'foo' && bh_plugin_of($P[700], $map, []) === 'bar', 'attribution by emhttp path and by package file');
ok(bh_plugin_of($P[800], $map, []) === null && bh_plugin_of($P[900], $map, []) === null && bh_plugin_of($P[200], $map, []) === null, 'containers, shfs and the protected set are never attributed');
ok(bh_plugin_of($P[950], $map, bh_patterns('mydaemon=^python3 /opt/mydaemon/')) === 'mydaemon', 'attribution by pattern');
ok(bh_plugin_of($P[961], $map, [], $P) === null && bh_plugin_of($P[962], $map, bh_patterns('mydaemon=^python3 /opt/mydaemon/'), $P) === null && bh_plugin_of($P[961], $map, []) === 'foo', 'the mover and everything it starts are never attributed (the same process without its parent would be)');
ok(bh_meminfo()['available'] === 2097152 * 1024 + 524288000 - 104857600, 'available = MemAvailable + ARC above c_min');

/* ---- observe: the plan, nothing written ---- */
[$cfg] = bh_config();
$cfg['DOCKER_CAP'] = '75%';   // these tests were written for the fixed share; auto has its own below
bh_caps_write(['containers' => ['web' => '512M', 'bad name!' => '1G'], 'plugins' => ['foo' => '1G']]);
$caps = bh_caps();
ok($caps['containers'] === ['web' => '512M'] && $caps['plugins'] === ['foo' => '1G'], 'caps.json: invalid names dropped');
$plan = bh_apply($cfg, $caps);
ok($plan['docker']['state'] === 'observe' && $plan['docker']['target'] === (int)(4194304 * 1024 * 0.75), 'observe: docker would-be cap 75% of RAM');
ok(get('/sys/fs/cgroup/docker/memory.max') === 'max', 'observe: docker memory.max untouched');
$web = array_values(array_filter($plan['containers'], fn($r) => $r['name'] === 'web'))[0];
$db = array_values(array_filter($plan['containers'], fn($r) => $r['name'] === 'db'))[0];
ok($web['state'] === 'observe' && $web['target'] === 512 * $M && $web['source'] === 'Caps tab', 'observe: container cap from the Caps tab');
ok($db['state'] === 'own-limit', 'a container with its own limit is left');
ok(get("/sys/fs/cgroup/docker/$ID/memory.max") === 'max', 'observe: container memory.max untouched');
ok(count($plan['protect']['procs']) === 8 && $plan['protect']['procs'][0]['state'] === 'observe', 'observe: 8 protected candidates (2 of them nginx workers of the host master, 13h): ' . implode(',', array_column($plan['protect']['procs'], 'comm')));
ok(get('/proc/200/oom_score_adj') === '0' && get('/sys/fs/cgroup/bulkhead-protected/cgroup.procs') === '', 'observe: no adj, no move');
ok(array_column($plan['plugins'], 'name') === ['bar', 'foo'] && $plan['plugins'][1]['target'] === $G && $plan['plugins'][0]['target'] === 2 * $G, 'observe: plugins with caps (foo from Caps tab, bar default)');
ok(bh_journal()['files'] === [] && bh_journal()['adj'] === [], 'observe: journal empty');

/* ---- enforce ---- */
foreach (['DOCKER_CAP_MODE', 'CONTAINER_CAP_MODE', 'PLUGIN_CAP_MODE', 'PROTECT_MODE'] as $k) $cfg[$k] = 'enforce';
$plan = bh_apply($cfg, $caps);
ok($plan['docker']['state'] === 'applied' && get('/sys/fs/cgroup/docker/memory.max') === (string)(int)(4194304 * 1024 * 0.75), 'enforce: docker cap written');
ok(get("/sys/fs/cgroup/docker/$ID/memory.max") === (string)(512 * $M), 'enforce: container cap written');
ok(get("/sys/fs/cgroup/docker/$ID2/memory.max") === (string)(512 * $M), 'enforce: own-limit container untouched');
$j = bh_journal();
ok(($j['files']['docker/memory.max']['orig'] ?? '') === 'max' && ($j['files']["docker/$ID/memory.max"]['orig'] ?? '') === 'max', 'journal keeps the replaced values');
ok(get('/proc/200/oom_score_adj') === '0' && get('/proc/300/oom_score_adj') === '0' && get('/proc/400/oom_score_adj') === '0' && $j['adj'] === [], 'enforce (13h): no oom_score_adj written, none journalled (emhttpd\'s value is inherited by all it starts)');
$log = (string)get('/var/log/bulkhead.log');
ok(strpos($log, 'moved dockerd (pid 402) back to /') !== false && strpos($log, 'moved php-fpm (pid 403) back to /') !== false, 'sweep: a 5-second-old child of emhttpd and a php-fpm worker born in the group go back at the first scan');
ok(strpos($log, '(pid 102) back') === false && strpos($log, '(pid 302) back') === false, 'sweep: a young SSH session (elogind moves it) and the nginx worker stay');
$w301 = array_values(array_filter($plan['protect']['procs'], fn($r) => $r['pid'] === 301));
ok(count($w301) === 1 && $w301[0]['role'] === 'nginx' && $w301[0]['state'] === 'protected', 'the nginx worker outside the group is a protected member, moved in with its master');
$pf = array_values(array_filter($plan['protect']['procs'], fn($r) => $r['role'] === 'php-fpm'));
ok(count($pf) === 1 && $pf[0]['pid'] === 400 && $pf[0]['state'] === 'killer-only' && !in_array('400', explode("\n", (string)get('/sys/fs/cgroup/bulkhead-protected/cgroup.procs')), true), 'the php-fpm master is not moved into the group (killer-only)');
ok(get('/sys/fs/cgroup/bulkhead-protected/memory.min') === (string)(intdiv((int)floor(4194304 * 1024 * 0.10), 4096) * 4096) && $plan['protect']['why'] !== '', 'enforce: reserve written, 512M clamped to 10% of a 4G server, with the reason');
$jx = bh_journal();   // bh_set_file saves the journal it is given: use the real one
put('/sys/fs/cgroup/bulkhead-protected/memory.low', '0');
bh_set_file($jx, 'bulkhead-protected/memory.low', '411341619');
ok(get('/sys/fs/cgroup/bulkhead-protected/memory.low') === '411340800' && bh_set_file($jx, 'bulkhead-protected/memory.low', '411341619')[1] === 'unchanged', 'values are written in whole pages, so the next scan sees no change (VM: 411341619 read back as 411340800)');
ok(get('/sys/fs/cgroup/bulkhead-plugins/foo/memory.max') === (string)$G && get('/sys/fs/cgroup/bulkhead-plugins/foo/cgroup.procs') === '600', 'enforce: plugin group cap and move');
ok(get('/sys/fs/cgroup/bulkhead-plugins/bar/cgroup.procs') === '700', 'enforce: package-file plugin moved');
ok(get('/sys/fs/cgroup/bulkhead-plugins/cgroup.subtree_control') === '+memory', 'enforce: memory controller enabled for the plugin groups');
/* held: never below current use */
put('/sys/fs/cgroup/docker/memory.max', "max\n");
put('/sys/fs/cgroup/docker/memory.current', (string)(int)(3.5 * $G) . "\n");
$plan = bh_apply($cfg, $caps);
ok($plan['docker']['state'] === 'held' && get('/sys/fs/cgroup/docker/memory.max') === 'max', 'held: a cap below current use is not written');
put('/sys/fs/cgroup/docker/memory.current', (string)$G . "\n");
$caps2 = $caps; $caps2['plugins']['foo'] = '128M';
put('/proc/600/stat', str_replace(' 4000 ', ' 40000 ', get('/proc/600/stat')) . "\n");
$plan = bh_apply($cfg, $caps2);
$foo = array_values(array_filter($plan['plugins'], fn($r) => $r['name'] === 'foo'))[0];
ok($foo['state'] === 'held' && get('/sys/fs/cgroup/bulkhead-plugins/foo/memory.max') === (string)$G, 'held: plugin cap below its RSS is not written');
$plan = bh_apply($cfg, $caps);

/* ---- back to observe puts things back ---- */
$cfg['DOCKER_CAP_MODE'] = 'observe';
bh_apply($cfg, $caps);
ok(get('/sys/fs/cgroup/docker/memory.max') === 'max', 'switching docker to observe restores memory.max');
ok(get("/sys/fs/cgroup/docker/$ID/memory.max") === (string)(512 * $M), 'the container cap (still enforce) stays');
/* restore leaves a value someone else changed */
put("/sys/fs/cgroup/docker/$ID/memory.max", "999999999\n");
$done = bh_restore_all();
ok(get("/sys/fs/cgroup/docker/$ID/memory.max") === '999999999', 'restore leaves a value changed by someone else');
ok(get('/proc/200/oom_score_adj') === '0' && get('/proc/300/oom_score_adj') === '0', 'restore puts adj back');
ok(get('/sys/fs/cgroup/cgroup.procs') !== '', 'restore moves processes back to the root group');
ok(bh_journal()['files'] === [] && bh_journal()['adj'] === [], 'journal empty after restore');
/* adj of a process that was replaced (pid reused: other start time) is not touched */
$cfg['PROTECT_MODE'] = 'enforce';
bh_apply($cfg, $caps);
put('/proc/200/stat', str_replace(' 1200 ', ' 5555 ', get('/proc/200/stat')) . "\n");
put('/proc/200/oom_score_adj', "-1000\n");
bh_restore_all();
ok(get('/proc/200/oom_score_adj') === '-1000', 'restore does not touch a reused pid');
put('/proc/200/stat', str_replace(' 5555 ', ' 1200 ', get('/proc/200/stat')) . "\n");
/* upgrade from 13g in enforce: the -1000 it set on emhttpd is put back by the first 13h scan, protection staying on */
put('/proc/200/oom_score_adj', "-1000\n");
$jj = bh_journal(); $jj['adj']['200:1200'] = ['orig' => 0, 'set' => -1000, 'comm' => 'emhttpd']; bh_journal_save($jj);
bh_apply($cfg, $caps);
ok(get('/proc/200/oom_score_adj') === '0' && bh_journal()['adj'] === [], 'upgrade from 13g: the adj it set is put back at the first enforce scan');
bh_restore_all();

/* isolated cpus */
put('/sys/devices/system/cpu/online', "0-7\n"); put('/sys/devices/system/cpu/isolated', "2-3,6\n");
ok(bh_housekeeping_cpus() === '0,1,4,5,7', 'housekeeping cpus = online minus isolated');
put('/sys/devices/system/cpu/isolated', "\n");

/* ---- sampling ---- */
[$cfg] = bh_config();
$cfg['DOCKER_CAP'] = '75%';
$plan = bh_apply($cfg, $caps);
bh_sample($cfg, $plan);
ok(is_file(bh_state('timeline.csv')) && count(file(bh_state('timeline.csv'))) === 2, 'timeline: header + 1 row');
$pk = bh_read_json(bh_state('peaks.json'));
ok(($pk['container:web']['peak'] ?? 0) === 200 * $M && isset($pk['docker:docker']) && isset($pk['plugin:foo']), 'peaks per container, docker and plugin');
$pc = (string)file_get_contents(bh_state('procs.csv'));
ok(strpos($pc, 'secret-arg') === false && strpos($pc, '/usr/local/emhttp') === false && strpos($pc, 'container web') !== false, 'procs.csv: no arguments, containers by name');
$rec = bh_recommendations($cfg, $plan);
$rw = array_values(array_filter($rec['containers'], fn($r) => $r['name'] === 'web'))[0];
ok($rw['suggest'] === 512 * $M && $rw['enough'] === false, 'suggestion: memory.peak 300M x 1.5 = 450M, rounded up to 512M, too little data: ' . bh_fmt($rw['suggest']));
$as = bh_assessments($cfg, $plan, []);
ok((bool)array_filter($as, fn($a) => strpos($a['text'], 'PSI') !== false) && (bool)array_filter($as, fn($a) => strpos($a['text'], 'Observe mode') !== false), 'assessments: PSI note and observe note');
ok(!array_filter($as, fn($a) => !isset($a['lvl'], $a['text'], $a['cause'], $a['source'])), 'every assessment has level, text, cause and source');
$fpA = array_values(array_filter($as, fn($a) => strpos($a['text'], 'Web GUI PHP workers') !== false));
ok(strpos($fpA[0]['text'] ?? '', 'RSS') === false && strpos($fpA[0]['text'] ?? '', 'memory not measured in the last 3 min') !== false, 'assessments: the PHP worker line no longer sums RSS; without a measurement it says so');
ok(count($fpA) === 1 && strpos($fpA[0]['text'], ' of 50 (pm.max_children)') !== false && $fpA[0]['lvl'] === 'info', 'assessments: the PHP worker line, info while far from max_children: ' . ($fpA[0]['text'] ?? ''));
$planF = $plan; $planF['protect']['php_fpm'] = ['workers' => 45, 'max' => 50, 'rss' => 2 << 30];
$fpB = array_values(array_filter(bh_assessments($cfg, $planF, []), fn($a) => strpos($a['text'], 'Web GUI PHP workers') !== false));
ok(count($fpB) === 1 && $fpB[0]['lvl'] === 'watch' && strpos($fpB[0]['text'], 'Near the limit') !== false, 'assessments: 45 of 50 PHP workers is a watch line');

/* ---- notifications ---- */
put('/usr/local/emhttp/webGui/scripts/notify', "#!/bin/sh\nprintf '%s|' \"\$@\" >> \"\$(dirname \"\$0\")/notify.log\"; echo >> \"\$(dirname \"\$0\")/notify.log\"\n");
chmod("$R/usr/local/emhttp/webGui/scripts/notify", 0755);
$head = "time,action,pid,comm,exe,rss_kB,oom_score,cgroup,container_id,available_kB,threshold_kB,MemAvailable_kB,Shmem_kB,snapshot,note\n";
put('/var/lib/unraid-bulkhead/kills.csv', $head . "2026-12-13 10:00:00,would-kill,5,old,/x,1,1,/,,1,2,1,1,,\n");
$cfg['NOTIFY'] = 'yes';
ok(bh_notify_kills($cfg) === [], 'first run: lines from before are not notified');
file_put_contents(bh_state('kills.csv'), "2026-12-13 10:01:00,kill,800,nodeapp,/app/nodeapp,204800,900,/docker/$ID,$ID,100,200,90,10,20261213-100100-kill-800.txt,\n", FILE_APPEND);
$s = bh_notify_kills($cfg);
ok(count($s) === 1 && $s[0][2] === 'alert' && strpos($s[0][0], 'nodeapp (container web, 200 MiB)') !== false, 'a kill is one alert naming the container: ' . ($s[0][0] ?? ''));
ok(strpos((string)@file_get_contents("$R/usr/local/emhttp/webGui/scripts/notify.log"), '-i|alert|') !== false, 'the notify script was called');
file_put_contents(bh_state('kills.csv'), "2026-12-13 10:02:00,would-kill,9,a,/a,1,1,/,,1,2,1,1,,\n2026-12-13 10:02:01,would-kill,9,a,/a,1,1,/,,1,2,1,1,,\n", FILE_APPEND);
$s = bh_notify_kills($cfg);
ok(count($s) === 1 && $s[0][2] === 'warning', 'two would-kills: one warning');
file_put_contents(bh_state('kills.csv'), "2026-12-13 10:03:00,no-victim,9,a,/a,1,1,/,,1,2,1,1,,\n", FILE_APPEND);
ok(bh_notify_kills($cfg) === [], 'a warning within 10 minutes of the last is not sent');
$lines = file(bh_state('kills.csv'));
file_put_contents(bh_state('kills.csv'), $lines[0] . implode('', array_slice($lines, -2)));
ok(bh_notify_kills($cfg) === [], 'a trimmed kills.csv sends nothing again');
/* a notification the notify script did not take is tried again, not lost */
$good = get('/usr/local/emhttp/webGui/scripts/notify');
put('/usr/local/emhttp/webGui/scripts/notify', "#!/bin/sh\nexit 1\n");
file_put_contents(bh_state('kills.csv'), "2026-12-13 10:09:00,kill,801,leaky,/x/leaky,204800,900,/,,100,200,90,10,,\n", FILE_APPEND);
bh_notify_kills($cfg);
ok(count(bh_read_json(bh_state('notified.json'))['pending'] ?? []) === 1, 'a failed notification is kept for the next poll');
put('/usr/local/emhttp/webGui/scripts/notify', $good . "\n");
bh_notify_kills($cfg);
ok((bh_read_json(bh_state('notified.json'))['pending'] ?? null) === [] && strpos((string)@file_get_contents("$R/usr/local/emhttp/webGui/scripts/notify.log"), 'Bulkhead killed leaky') !== false, 'the next poll delivers it');

/* ---- flash copy ---- */
[$okf, $msg] = bh_flush();
ok($okf && is_file(bh_flash('diag/bulkhead-diag.tar.gz')), "flush writes one archive: $msg");
ok(bh_flush()[0] === false, 'a second flush with no change writes nothing');
exec('rm -rf ' . escapeshellarg(bh_state()));
ok(strpos(bh_seed(), 'restored') !== false && is_file(bh_state('timeline.csv')) && is_file(bh_state('peaks.json')), 'seed restores the history from the flash copy');
ok(bh_kill_snapshot('../../etc/passwd') === null && bh_kill_snapshot('20261213-100100-kill-800.txt') === null, 'snapshot names are checked; a missing one is null');

/* trim: old rows go, the header stays, kills.csv keeps its last 1000 lines */
$f = bh_state('groups.csv');
file_put_contents($f, "time,kind\n" . (time() - 3 * 86400) . ",old\n" . time() . ",new\n");
$k = bh_state('kills.csv');
$kl = "time,action\n"; for ($i = 0; $i < 1005; $i++) $kl .= "2026-12-13T10:00:00+0000,would-kill$i\n";
file_put_contents($k, $kl);
bh_trim();
ok(file($f, FILE_IGNORE_NEW_LINES) === ['time,kind', (string)time() . ',new'] || count(file($f)) === 2, 'trim drops rows older than 2 days, keeps the header');
$kk = file($k, FILE_IGNORE_NEW_LINES);
ok(count($kk) === 1001 && $kk[0] === 'time,action' && substr($kk[1000], -14) === 'would-kill1004', 'kills.csv keeps the header and its last 1000 lines');

/* ---- the kinds CodeRabbit found (2026-12-13) ---- */
$jx = bh_journal();
put('/sys/fs/cgroup/bulkhead-protected/cpuset.cpus', "0-3\n");
bh_set_file($jx, 'bulkhead-protected/cpuset.cpus', '3');
ok(get('/sys/fs/cgroup/bulkhead-protected/cpuset.cpus') === '3', 'a CPU number is written as it is (only memory values go in whole pages)');
bh_restore_all();
/* a group of our name that Bulkhead did not create is left alone */
put('/var/lib/unraid-bulkhead/originals.json', json_encode(['files' => [], 'adj' => [], 'moved' => [], 'groups' => []]));
put('/sys/fs/cgroup/bulkhead-protected/cgroup.procs', "999\n"); put('/sys/fs/cgroup/bulkhead-protected/memory.min', "0\n");
put('/sys/fs/cgroup/cgroup.procs', '');
$cfgP = $cfg; $cfgP['PROTECT_MODE'] = 'enforce';
$planP = bh_apply($cfgP, $caps);
bh_restore_all();
ok(get('/sys/fs/cgroup/bulkhead-protected/cgroup.procs') === '999' && get('/sys/fs/cgroup/cgroup.procs') === '' && get('/sys/fs/cgroup/bulkhead-protected/memory.min') === '0', 'a foreign group of the same name: not used, not emptied, not removed');
ok($planP['protect']['state'] === 'error' && strpos($planP['protect']['why'], 'not made by Bulkhead') !== false && !array_filter($planP['protect']['procs'], fn($r) => $r['state'] !== 'error' && $r['state'] !== 'other-group' && $r['state'] !== 'killer-only'), 'protection that cannot use its group says error, not enforce');
@unlink("$R/sys/fs/cgroup/bulkhead-protected/cgroup.procs"); @unlink("$R/sys/fs/cgroup/bulkhead-protected/memory.min"); @rmdir("$R/sys/fs/cgroup/bulkhead-protected");
/* a child someone else made inside our plugin group is left alone */
put('/sys/fs/cgroup/bulkhead-plugins/cgroup.procs', ''); put('/sys/fs/cgroup/bulkhead-plugins/theirs/cgroup.procs', "4242\n");
put('/sys/fs/cgroup/bulkhead-plugins/memory.max', "1073741824\n");
put('/var/lib/unraid-bulkhead/originals.json', json_encode(['files' => ['bulkhead-plugins/memory.max' => ['orig' => 'max', 'set' => '1073741824', 'at' => 'x']], 'adj' => [], 'moved' => [], 'groups' => ['bulkhead-plugins' => 'x']]));
put('/sys/fs/cgroup/cgroup.procs', '');
bh_restore_all();
ok(get('/sys/fs/cgroup/bulkhead-plugins/theirs/cgroup.procs') === '4242' && get('/sys/fs/cgroup/cgroup.procs') === '' && is_dir("$R/sys/fs/cgroup/bulkhead-plugins/theirs"), 'a foreign child group inside ours: processes stay, group stays');
ok(get('/sys/fs/cgroup/bulkhead-plugins/memory.max') === 'max', 'our group kept alive by a foreign child gets its values back');
/* an unconfirmed earlier write is promoted to set before a new pending value */
put('/sys/fs/cgroup/docker/memory.max', "2147483648\n");
$jp = ['files' => ['docker/memory.max' => ['orig' => 'max', 'set' => 'max', 'pending' => '2147483648', 'at' => 'x']], 'adj' => [], 'moved' => [], 'groups' => []];
bh_set_file($jp, 'docker/memory.max', '3221225472');
ok($jp['files']['docker/memory.max']['orig'] === 'max' && $jp['files']['docker/memory.max']['set'] === '3221225472' && !isset($jp['files']['docker/memory.max']['pending']), 'a landed but unconfirmed write is kept as set before the next write');
/* same, with the journal unwritable: the record still recognises the kernel value */
put('/sys/fs/cgroup/docker/memory.max', "2147483648\n");
$jp = ['files' => ['docker/memory.max' => ['orig' => 'max', 'set' => 'max', 'pending' => '2147483648', 'at' => 'x']], 'adj' => [], 'moved' => [], 'groups' => []];
$jf = "$R/var/lib/unraid-bulkhead/originals.json"; @unlink($jf); mkdir($jf);
$r = bh_set_file($jp, 'docker/memory.max', '3221225472'); rmdir($jf);
ok($r[0] === false && get('/sys/fs/cgroup/docker/memory.max') === '2147483648' && $jp['files']['docker/memory.max']['set'] === '2147483648' && $jp['files']['docker/memory.max']['orig'] === 'max', 'unwritable journal: no write, and the record still knows the value on the kernel');
/* an adj record whose group is gone is still put back */
put('/proc/200/oom_score_adj', "-1000\n");
$st200 = explode(' ', substr(get('/proc/200/stat'), strrpos(get('/proc/200/stat'), ')') + 2));
put('/var/lib/unraid-bulkhead/originals.json', json_encode(['files' => [], 'adj' => ['200:' . $st200[19] => ['orig' => 0, 'set' => -1000, 'comm' => 'emhttpd']], 'moved' => [], 'groups' => []]));
bh_restore_all();
ok(get('/proc/200/oom_score_adj') === '0' && bh_journal()['adj'] === [], 'an adj record is put back even when its group is gone');
/* a write that happened but whose journal save did not: the pending value is recognised */
put('/sys/fs/cgroup/docker/memory.max', "2147483648\n");
put('/var/lib/unraid-bulkhead/originals.json', json_encode(['files' => ['docker/memory.max' => ['orig' => 'max', 'set' => 'max', 'pending' => '2147483648', 'at' => 'x']], 'adj' => [], 'moved' => [], 'groups' => []]));
bh_restore_all();
ok(get('/sys/fs/cgroup/docker/memory.max') === 'max', 'a value written just before the daemon ended (pending in the journal) is put back');
/* a container cap cleared while container caps stay in enforce is put back */
put("/sys/fs/cgroup/docker/$ID/memory.max", "max\n"); put('/sys/fs/cgroup/docker/memory.current', (string)$G . "\n");
$cfgC = $cfg; $cfgC['CONTAINER_CAP_MODE'] = 'enforce'; $cfgC['CONTAINER_DEFAULT_CAP'] = '';
bh_apply($cfgC, ['containers' => ['web' => '768M'], 'plugins' => []]);
$was = get("/sys/fs/cgroup/docker/$ID/memory.max");
bh_apply($cfgC, ['containers' => [], 'plugins' => []]);
ok($was === (string)(768 * $M) && get("/sys/fs/cgroup/docker/$ID/memory.max") === 'max', 'a cap cleared on the Caps tab is put back to what it was');

/* the grower needs 30 minutes of samples and ignores containers with their own limit */
$t0 = time() - 2400; $rows = "time,kind,name,current,max,peak,oom,oom_kill,high,max_events,basis\n";
for ($i = 0; $i <= 40; $i += 5) $rows .= ($t0 + $i * 60) . ",container,web," . (100 * $M + $i * 10 * $M) . ",max,,0,0,0,0,\n" . ($t0 + $i * 60) . ",container,db," . (100 * $M + $i * 20 * $M) . ",max,,0,0,0,0,\n";
put('/var/lib/unraid-bulkhead/groups.csv', $rows);
$planG = bh_apply($cfg, $caps);
$gr = array_values(array_filter(bh_assessments($cfg, $planG), fn($a) => strpos($a['text'], 'is the grower') !== false));
ok(count($gr) === 1 && strpos($gr[0]['text'], 'web is the grower') !== false && strpos($gr[0]['text'], 'last 40 minutes') !== false, 'grower: web (no own limit) named, db (own limit) skipped: ' . ($gr[0]['text'] ?? 'none'));
$rows = "time,kind,name,current,max,peak,oom,oom_kill,high,max_events,basis\n";
for ($i = 0; $i <= 10; $i += 2) $rows .= (time() - 600 + $i * 60) . ",container,web," . (100 * $M + $i * 50 * $M) . ",max,,0,0,0,0,\n";
put('/var/lib/unraid-bulkhead/groups.csv', $rows);
ok(!array_filter(bh_assessments($cfg, $planG), fn($a) => strpos($a['text'], 'is the grower') !== false), 'grower: 10 minutes of samples name nobody');

/* ---- what the forum 201592 replay found missing (2026-12-16) ---- */
$has = fn(string $f) => function_exists($f);
$memWas = get('/proc/meminfo');
$cfgA = $cfg; $cfgA['DOCKER_CAP'] = 'auto';
/* 6: the default Docker cap knows about Shmem */
ok(bh_schema()['DOCKER_CAP'][0] === 'auto' && bh_validate('DOCKER_CAP', 'auto') === 'auto' && bh_validate('DOCKER_CAP', 'AUTO') === 'auto', 'docker cap: auto is the default and a valid value');
put('/proc/meminfo', "MemTotal: 16777216 kB\nMemAvailable: 8388608 kB\nShmem: 4194304 kB\nSUnreclaim: 262144 kB\nKernelStack: 0 kB\nPageTables: 0 kB\nPercpu: 0 kB\nSwapTotal: 0 kB\n");
put('/sys/fs/cgroup/docker/memory.stat', "anon 1000\nshmem 1073741824\nslab_unreclaimable 0\n");
$au = $has('bh_docker_auto') ? bh_docker_auto(16 * $G, null, $cfgA) : null;
ok(($au['target'] ?? 0) === (int)(10.25 * $G) && bh_docker_target($cfgA, 16 * $G) === (int)(10.25 * $G), 'auto: 16G - 3G Shmem outside Docker - 256M kernel - 1.6G reserve - 0.8G kill threshold = 10.35G, in whole 256 MiB 10.25G (75% would be 12G): ' . ($au['why'] ?? 'none'));
ok(strpos($au['why'] ?? '', '3.0 GiB Shmem outside Docker') !== false && strpos($au['why'] ?? '', '1.6 GiB reserve for the host') !== false && strpos($au['why'] ?? '', '819 MiB kill threshold') !== false, 'auto: the reason names each part');
put('/sys/fs/cgroup/docker/memory.stat', "anon 1000\nshmem 0\n");
ok(($has('bh_docker_auto') ? bh_docker_auto(16 * $G, null, $cfgA)['target'] : 0) === (int)(9.25 * $G), 'auto: Shmem charged to Docker is inside its usage already and is not taken off twice (with no Docker shmem 1G less: 9.25G)');
put('/proc/meminfo', "MemTotal: 16777216 kB\nShmem: 102400 kB\n");
ok(($has('bh_docker_auto') ? bh_docker_auto(16 * $G, null, $cfgA)['target'] : 0) === 12 * $G, 'auto: little Shmem, 75% of RAM is the smaller and is used');
put('/proc/meminfo', "MemTotal: 16777216 kB\nShmem: 14680064 kB\n");
ok(($has('bh_docker_auto') ? bh_docker_auto(16 * $G, null, $cfgA)['target'] : 0) === 4 * $G, 'auto: never under a quarter of RAM');
/* review 2026-12-16: the quarter floor is not rounded down under a quarter, and VM memory is taken off once */
put('/proc/meminfo', "MemTotal: 16252928 kB\nShmem: 14680064 kB\n");
ok(($has('bh_docker_auto') ? bh_docker_auto(15.5 * $G, null, $cfgA)['target'] : 0) === 4 * $G, 'auto: 15.5 GiB RAM: the quarter (3.875 GiB) rounds up to 4 GiB, not down to 3.75 GiB');
put('/proc/meminfo', "MemTotal: 16777216 kB\nShmem: 4194304 kB\nSUnreclaim: 262144 kB\n");
put('/sys/fs/cgroup/machine/memory.current', (string)(2 * $G));
put('/sys/fs/cgroup/machine/memory.stat', "anon 0\nshmem " . (2 * $G) . "\nslab_unreclaimable 0\n");
$av = $has('bh_docker_auto') ? bh_docker_auto(16 * $G, null, $cfgA) : [];
ok(($av['target'] ?? 0) === (int)(9.25 * $G) && ($av['vms'] ?? 0) === 2 * $G && ($av['shmem'] ?? 0) === 2 * $G, 'auto: a VM backed by 2 GiB of shared memory is in Shmem and in the VMs, and taken off once (16 - 2 Shmem - 0.25 - 2 VMs - 1.6 - 0.8): ' . ($av['why'] ?? 'none'));
@unlink("$R/sys/fs/cgroup/machine/memory.current"); @unlink("$R/sys/fs/cgroup/machine/memory.stat"); @rmdir("$R/sys/fs/cgroup/machine");
put('/proc/meminfo', $memWas . "\n");
put('/sys/fs/cgroup/docker/memory.stat', "anon 1000\n");
$planA = bh_apply($cfgA, $caps);
ok($planA['docker']['target'] === ($has('bh_docker_auto') ? bh_docker_auto(4 * $G, null, $cfgA)['target'] : -1) && ($planA['docker']['basis'] ?? '') !== '', 'the plan carries the auto cap and its reason');
put('/boot/config/plugins/unraid-bulkhead/bulkhead.cfg', "DOCKER_CAP=\"75%\"\n");
ok(bh_config()[0]['DOCKER_CAP'] === '75%' && bh_docker_target(bh_config()[0], 4 * $G) === (int)(4 * $G * 0.75), 'a saved 75% stays 75%');
bh_config_write(['OOM_MODE' => 'observe']);

/* 7: a peak that came with a kill or a would-kill is left out of the suggestion */
$killsWas = (string)@file_get_contents(bh_state('kills.csv')); $peaksWas = (string)@file_get_contents(bh_state('peaks.json'));
$kt = intdiv(time() - 6 * 3600, 3600) * 3600 + 1560;   // a kill 6 h ago, 26 minutes into the hour
$khead = "time,action,pid,comm,exe,rss_kB,oom_score,cgroup,container_id,available_kB,threshold_kB,MemAvailable_kB,Shmem_kB,snapshot,note\n";
file_put_contents(bh_state('kills.csv'), $khead . date('Y-m-d H:i:s', $kt) . ",would-kill,800,runaway,/x,7000000,900,/docker/$ID,$ID,100,200,90,10,,\n");
$hours = []; for ($h = intdiv($kt, 3600) * 3600 - 20 * 3600; $h <= intdiv($kt, 3600) * 3600 + 3 * 3600; $h += 3600) $hours[$h] = 200 * $M;
$hours[intdiv($kt, 3600) * 3600] = 2 * $G; $hours[intdiv($kt, 3600) * 3600 - 3600] = 1500 * $M;
$dhours = array_map(fn($v) => $v * 2, $hours); $dhours[intdiv($kt, 3600) * 3600] = 3900 * $M;
$peaks = ['container:web' => ['peak' => 2 * $G, 'peak_at' => $kt - 60, 'first' => $kt - 20 * 3600, 'samples' => 1400, 'interval' => 60, 'last' => time(), 'daily' => [], 'hourly' => $hours],
          'docker:docker' => ['peak' => 3900 * $M, 'peak_at' => $kt - 60, 'first' => $kt - 20 * 3600, 'samples' => 1400, 'interval' => 60, 'last' => time(), 'daily' => [], 'hourly' => $dhours]];
bh_write_json(bh_state('peaks.json'), $peaks);
$planR = bh_apply($cfg, $caps);
$recR = bh_recommendations($cfg, $planR);
$rw = array_values(array_filter($recR['containers'], fn($r) => $r['name'] === 'web'))[0];
ok($rw['suggest'] === bh_recommend(200 * $M, 1.5), 'suggestion: the hours around the would-kill (2G, and 1.5G the hour before) are left out, 200M x 1.5: ' . bh_fmt($rw['suggest']));
ok(strpos($rw['reason'], 'left out: the peak 2.0 GiB of ' . date('M j H:i', $kt - 60)) !== false && strpos($rw['reason'], 'would-kill (' . date('M j H:i', $kt) . ')') !== false, 'the reason says what was left out and why: ' . $rw['reason']);
ok(strpos($rw['reason'], 'left out: memory.peak since start 300 MiB') !== false, 'memory.peak since start carries no time: above the clean peak with an incident on record, it is left out too, and said');
ok(($recR['docker']['suggest'] ?? 0) === bh_recommend(400 * $M, 1.5) && strpos($recR['docker']['reason'] ?? '', 'left out: the peak 3.8 GiB') !== false, 'docker suggestion: the same, from the hours without an incident: ' . ($recR['docker']['reason'] ?? ''));
$peaks['container:web']['hourly'] = array_map(fn($v) => 400 * $M, $hours); $peaks['container:web']['hourly'][intdiv($kt, 3600) * 3600] = 2 * $G;
bh_write_json(bh_state('peaks.json'), $peaks);
$rw = array_values(array_filter(bh_recommendations($cfg, $planR)['containers'], fn($r) => $r['name'] === 'web'))[0];
ok($rw['suggest'] === bh_recommend(400 * $M, 1.5) && strpos($rw['reason'], 'memory.peak since start') === false, 'memory.peak since start below the clean peak changes nothing: ' . $rw['reason']);
$peaks['container:web']['hourly'] = []; $peaks['container:web']['daily'] = [date('Y-m-d', $kt - 3 * 86400) => 900 * $M, date('Y-m-d', $kt) => 2 * $G];
bh_write_json(bh_state('peaks.json'), $peaks);
$rw = array_values(array_filter(bh_recommendations($cfg, $planR)['containers'], fn($r) => $r['name'] === 'web'))[0];
ok($rw['suggest'] === bh_recommend(900 * $M, 1.5), 'a record from before the hourly maxima: the days without an incident count: ' . bh_fmt($rw['suggest']));
file_put_contents(bh_state('kills.csv'), $khead . date('Y-m-d H:i:s', $kt - 5 * 3600) . ",would-kill,800,runaway,/x,7000000,900,/,,100,200,90,10,,\n");
$peaks['container:web']['hourly'] = $hours; bh_write_json(bh_state('peaks.json'), $peaks);
$rw = array_values(array_filter(bh_recommendations($cfg, $planR)['containers'], fn($r) => $r['name'] === 'web'))[0];
ok($rw['suggest'] === bh_recommend(2 * $G, 1.5) && strpos($rw['reason'], 'left out') === false, 'control: a would-kill 5 h before the peak leaves the peak in');
/* review 2026-12-16: an incident at 23:50 runs into the next day; that day's maximum is left out too */
$km = strtotime(date('Y-m-d', time() - 5 * 86400) . ' 23:50:00');
$cp = bh_clean_peak(['peak' => 2 * $G, 'peak_at' => $km - 60, 'hourly' => [], 'daily' => [date('Y-m-d', $km - 2 * 86400) => 900 * $M, date('Y-m-d', $km) => 2 * $G, date('Y-m-d', $km + 3600) => 1800 * $M]], [$km]);
ok($cp[0] === 900 * $M, 'a would-kill at 23:50: the next day\'s maximum (its tail after midnight) is left out as well: ' . bh_fmt($cp[0]));
file_put_contents(bh_state('kills.csv'), $killsWas); file_put_contents(bh_state('peaks.json'), $peaksWas);
bh_sample($cfg, $planR);
$pk = bh_read_json(bh_state('peaks.json'));
ok(isset($pk['container:web']['hourly'][intdiv(time(), 3600) * 3600]), 'sampling keeps the highest value of each hour');

/* 5: the last 24 h, not only the last hour */
$gh = "time,kind,name,current,max,peak,oom,oom_kill,high,max_events,basis\n";
$rows = $gh; $t0 = time() - 20 * 3600;
for ($i = 0; $i <= 20 * 60; $i += 2) {
  $t = $t0 + $i * 60;
  $web = $i <= 60 ? 1 * $G + (int)($i / 60 * 4 * $G) : ($i <= 70 ? 5 * $G : 1 * $G);   // 1G to 5G within the first hour, then back down
  $rows .= "$t,container,web,$web,max,,0,0,0,0,\n$t,container,db," . (100 * $M + $i * 20 * $M) . ",max,,0,0,0,0,\n$t,docker,docker," . ($web + 200 * $M) . ",max,,0,0,0,0,\n";
}
put('/var/lib/unraid-bulkhead/groups.csv', $rows);
$as = bh_assessments($cfg, $planR);
$d24 = array_values(array_filter($as, fn($a) => strpos($a['text'], 'In the last 24 h web grew fastest') !== false));
ok(count($d24) === 1 && strpos($d24[0]['text'], '+4.0 GiB/h from ' . date('M j H:i', $t0) . ' to ' . date('H:i', $t0 + 3600)) !== false && strpos($d24[0]['text'], 'at ' . date('M j H:i', $t0 + 3600)) !== false && strpos($d24[0]['text'], 'its highest was 5.0 GiB') !== false, 'the 24 h view names the night\'s grower with its hour and its peak; db (own limit) is skipped: ' . ($d24[0]['text'] ?? 'none'));
ok(!array_filter($as, fn($a) => strpos($a['text'], 'is the grower') !== false), 'the last hour alone names nobody (the control the 24 h view is for)');
$dd = array_values(array_filter($as, fn($a) => strpos($a['text'], 'In the last 24 h Docker used at most 5.2 GiB') !== false));
ok(count($dd) === 1 && strpos($dd[0]['text'], 'fastest growth +4.0 GiB/h') !== false, 'the 24 h view gives Docker\'s highest use and its fastest hour: ' . ($dd[0]['text'] ?? 'none'));
/* review 2026-12-16 (declined: windows shorter than the hour): a step, such as a transcode starting, must not outrank an hour-long climb */
$pts = []; $tb = time() - 8 * 3600;
for ($i = 0; $i <= 420; $i += 2) $pts[] = [$tb + $i * 60, $i < 60 ? (int)(0.4 * $G) : ($i < 180 ? (int)(3.6 * $G) : ($i < 360 ? (int)(0.4 * $G) : (int)(0.4 * $G + ($i - 360) / 60 * 6.6 * $G)))];
$sp = bh_steepest($pts);
ok($sp !== null && $sp[2] === $tb + 420 * 60 && abs($sp[0] - 6.6 * $G) < 0.05 * 6.6 * $G, 'steepest: the hour-long climb of 6.6 GiB is named, not the 3.2 GiB step: ' . ($sp ? bh_fmt((int)$sp[0]) . '/h to ' . date('H:i', $sp[2]) : 'none'));
/* review 2026-12-16: the % names the cap it is compared with */
ok(count($dd) === 1 && strpos($dd[0]['text'], 'cap as it is now') !== false, 'the 24 h percentage says it is of the cap as it is now');
/* review 2026-12-16: a day at 10 s with 50 containers is read in one pass, not held as rows */
$big = fopen("$R/var/lib/unraid-bulkhead/groups.csv", 'w'); fwrite($big, $gh); $tb = time() - 86400 + 60;
for ($t = $tb; $t < time(); $t += 10) { $o = ''; for ($c = 0; $c < 50; $c++) $o .= "$t,container,c$c," . (100 * $M + $c * $M) . ",max,,0,0,0,0,\n"; fwrite($big, $o . "$t,docker,docker," . (6 * $G) . ",max,,0,0,0,0,\n"); }
fclose($big);
if (function_exists('memory_reset_peak_usage')) memory_reset_peak_usage();
$m0 = memory_get_usage(); $as = bh_assessments($cfg, $planR); $mp = memory_get_peak_usage() - $m0;
ok($mp < 96 * $M && array_filter($as, fn($a) => strpos($a['text'], 'In the last 24 h Docker used at most 6.0 GiB') !== false), 'a day of samples at 10 s for 50 containers (' . round(filesize("$R/var/lib/unraid-bulkhead/groups.csv") / $M) . ' MiB) is assessed in ' . round($mp / $M) . ' MiB of PHP memory');
$t0 = time() - 2400; $rows = $gh;
for ($i = 0; $i <= 40; $i += 5) $rows .= ($t0 + $i * 60) . ",container,web," . (100 * $M + $i * 10 * $M) . ",max,,0,0,0,0,\n";
put('/var/lib/unraid-bulkhead/groups.csv', $rows);
$as = bh_assessments($cfg, $planR);
ok(count(array_filter($as, fn($a) => strpos($a['text'], 'is the grower') !== false)) === 1 && !array_filter($as, fn($a) => strpos($a['text'], 'grew fastest') !== false), 'growth still going on is said once, by the last-hour line');

/* 8: a stall: a gap in the samples with memory pressure next to it */
$th = "time,MemTotal,MemAvailable,available,Shmem,Cached,SwapTotal,SwapFree,ARC,psi_some10,psi_full10,oomd_mode\n";
$tl = function (array $parts) use ($th) { $o = $th; foreach ($parts as [$from, $to, $psi]) for ($t = $from; $t <= $to; $t += 60) $o .= "$t,1,1,1,1,1,0,0,0," . ($psi * 2) . ",$psi,observe\n"; return $o; };
$g0 = time() - 4 * 3600; $g1 = time() - 2 * 3600;
put('/var/lib/unraid-bulkhead/timeline.csv', $tl([[time() - 6 * 3600, $g0, 45], [$g1, time() - 30, 0]]));
$st = array_values(array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'Stall: No samples from ' . date('M j H:i', $g0) . ' to ' . date('M j H:i', $g1)) !== false));
ok(count($st) === 1 && $st[0]['lvl'] === 'act' && strpos($st[0]['text'], '(2.0 h)') !== false && strpos($st[0]['text'], 'was 45% before the gap') !== false, 'a 2 h gap after PSI full 45% is a stall, act: ' . ($st[0]['text'] ?? 'none'));
$killsWas = (string)@file_get_contents(bh_state('kills.csv'));
file_put_contents(bh_state('kills.csv'), $khead . date('Y-m-d H:i:s', $g1 - 30) . ",kill,800,runaway,/x,7000000,900,/docker/$ID,$ID,100,200,90,10,,\n");
$st = array_values(array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'Stall:') !== false));
ok(count($st) === 1 && strpos($st[0]['text'], 'a kill of runaway (container web) at ' . date('H:i', $g1 - 30)) !== false, 'the kill that ended it is named');
put('/var/lib/unraid-bulkhead/timeline.csv', $tl([[time() - 6 * 3600, $g0, 1], [$g1, time() - 30, 0]]));
$st = array_values(array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples from') !== false));
ok(count($st) === 1 && $st[0]['lvl'] === 'watch' && strpos($st[0]['text'], 'Possible stall') !== false, 'low pressure, but a kill at its end: a possible stall, watch');
file_put_contents(bh_state('kills.csv'), $killsWas);
$st = array_values(array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples from') !== false));
ok(count($st) === 1 && $st[0]['lvl'] === 'info' && strpos($st[0]['text'], 'Bulkhead was stopped') !== false, 'low pressure and no kill: a stop of the daemon, info');
/* a kernel without PSI (Unraid 7.3: NA in the file): available memory next to the gap is the sign */
$tn = function (array $parts) use ($th) { $o = $th; foreach ($parts as [$from, $to, $av]) for ($t = $from; $t <= $to; $t += 60) $o .= "$t,1,$av,$av,1,1,0,0,0,NA,NA,observe\n"; return $o; };
put('/var/lib/unraid-bulkhead/timeline.csv', $tn([[time() - 6 * 3600, $g0, 100 * $M], [$g1, time() - 30, 2 * $G]]));
$st = array_values(array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples from') !== false));
ok(count($st) === 1 && $st[0]['lvl'] === 'act' && strpos($st[0]['text'], 'available memory was 100 MiB before the gap') !== false && strpos($st[0]['text'], 'no PSI on this kernel') !== false, 'no PSI: 100 MiB available before a 2 h gap is a stall, act: ' . ($st[0]['text'] ?? 'none'));
put('/var/lib/unraid-bulkhead/timeline.csv', $tn([[time() - 6 * 3600, $g0, 2 * $G], [$g1, time() - 30, 2 * $G]]));
$st = array_values(array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples from') !== false));
ok(count($st) === 1 && $st[0]['lvl'] === 'info', 'control: no PSI and 2 GiB available on both sides: a stop of the daemon, info');
/* review 2026-12-16: after SAMPLE_INTERVAL went from 3600 to 60, the older hourly samples are not gaps */
$tv = $th; for ($t = time() - 20 * 3600; $t < time() - 3 * 3600; $t += 3600) $tv .= "$t,1,1,1,1,1,0,0,0,NA,NA,observe\n";
for ($t = time() - 3 * 3600; $t <= time() - 30; $t += 60) $tv .= "$t,1,1,1,1,1,0,0,0,NA,NA,observe\n";
put('/var/lib/unraid-bulkhead/timeline.csv', $tv);
ok(!array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples from') !== false), 'samples an hour apart from before an interval change are not gaps');
/* review 2026-12-16 (second pass): two gaps close together are both gaps; neither is the other's spacing */
$tb = time() - 3 * 3600; $tv = $th;
foreach ([0, 60, 660, 1260, 1320] as $o) $tv .= ($tb + $o) . ",1,1,1,1,1,0,0,0,90,45,observe\n";
put('/var/lib/unraid-bulkhead/timeline.csv', $tv);
$st = array_values(array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples from') !== false));
ok(count($st) === 2 && $st[0]['lvl'] === 'act' && $st[1]['lvl'] === 'act', 'two 10-minute gaps next to each other with PSI full 45% are two stalls: ' . count($st));
/* review 2026-12-16 (third pass): three 600 s spacings in a row were a schedule in force (two settings changes), not gaps */
$tv = $th;
foreach ([0, 60, 660, 1260, 1860, 1920] as $o) $tv .= ($tb + $o) . ",1,1,1,1,1,0,0,0,90,45,observe\n";
put('/var/lib/unraid-bulkhead/timeline.csv', $tv);
ok(!array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples from') !== false), 'three 600 s spacings in a row are a sampling schedule, not three stalls');
put('/var/lib/unraid-bulkhead/timeline.csv', $tn([[time() - 6 * 3600, $g0, 2 * $G], [$g1, time() - 30, 2 * $G]]));   // the 2 h gap again, for the boot check
put('/proc/uptime', (time() - $g0 - 600) . ".00 1.00\n");
ok(!array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples from') !== false), 'a gap across a boot is not a stall');
put('/proc/uptime', "100000.00 1.00\n");
put('/var/lib/unraid-bulkhead/timeline.csv', $tl([[time() - 6 * 3600, time() - 3 * 3600, 0], [time() - 3 * 3600 + 60, time() - 3 * 3600 + 60, 30], [time() - 3 * 3600 + 120, time() - 30, 0]]));
$st = array_values(array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'reached 30%') !== false));
ok(count($st) === 1 && $st[0]['lvl'] === 'watch' && !array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples') !== false), 'pressure without a gap: watch, with its time');
put('/var/lib/unraid-bulkhead/timeline.csv', $tl([[time() - 6 * 3600, time() - 30, 0]]));
ok(!array_filter(bh_assessments($cfg, $planR), fn($a) => strpos($a['text'], 'No samples') !== false || strpos($a['text'], 'reached') !== false), 'control: steady samples, no pressure: nothing said');

/* oomd arguments */
$cfg['OOM_PROTECT_EXTRA'] = 'plex'; $cfg['PROTECT_VMS'] = 'yes';
$a = bh_oomd_args($cfg);
$prot = $a[array_search('--protect', $a, true) + 1];
$idn = explode(';', $a[array_search('--protect-ident', $a, true) + 1]); $tree = explode(';', $a[array_search('--protect-tree', $a, true) + 1]);
ok(in_array('/usr/sbin/sshd', $idn, true) && in_array('/usr/libexec/unraid/shfs', $idn, true) && in_array('/usr/local/bin/node|0=node /usr/local/unraid-api/dist/main.js', $idn, true) && in_array('/bin/bash|0=mover|1=/usr/local/emhttp/plugins/ca.mover.tuning/age_mover', $tree, true), 'oomd gets exact identities: sshd, shfs, the API, the mover tree');
$pool = explode(';', $a[array_search('--pool-ident', $a, true) + 1]);
ok(in_array('/usr/sbin/php-fpm|ppid=1', $idn, true) && in_array('/usr/sbin/nginx|ppid=1', $idn, true) && !in_array('/usr/sbin/php-fpm', $idn, true) && !in_array('/usr/sbin/nginx', $idn, true), 'pool: oomd protects the php-fpm and nginx masters only (ppid=1), never the program alone');
ok($pool === ['/usr/sbin/php-fpm|ppid=1', '/usr/sbin/nginx|ppid=1'], 'pool: oomd judges php-fpm and nginx workers as pools: ' . implode(';', $pool));
ok($prot === 'plex' && in_array('/machine', $a, true) && !in_array('--protect-cmd', $a, true), 'oomd --protect carries only the names the user listed; VMs by cgroup');

/* ---- 2026.12.21a: reads that can hang, and the Web GUI workers block ---- */
/* a FIFO nobody writes to stands in for /proc/PID/cmdline of a process stuck in the kernel: the read never returns */
function stuck(int $pid, string $comm, string $exe, string $cg, int $ppid = 1): void {
  global $R;
  $f = array_fill(0, 40, '0'); $f[0] = 'D'; $f[1] = (string)$ppid; $f[19] = '5000'; $f[21] = '1000';
  put("/proc/$pid/stat", "$pid ($comm) " . implode(' ', $f) . "\n");
  put("/proc/$pid/cgroup", "0::$cg\n"); put("/proc/$pid/oom_score_adj", "0\n");
  @symlink($exe, "$R/proc/$pid/exe");
  put("/proc/$pid/status", "Name:\t$comm\nUid:\t0\t0\t0\t0\n");
  @mkdir("$R/proc/$pid/ns", 0755, true); @symlink('mnt:[1]', "$R/proc/$pid/ns/mnt");
  posix_mkfifo("$R/proc/$pid/cmdline", 0644);
}
$unread = function (int $pid) use ($R): string { $c = get("/proc/$pid/cmdline"); unlink("$R/proc/$pid/cmdline"); posix_mkfifo("$R/proc/$pid/cmdline", 0644); return $c; };
$mem = &bh_scan_memory();
$mem = ['argv' => [], 'skipped' => [], 'unk' => []];
$PW = bh_procs();
ok(count($mem['argv']) === count($PW) && $mem['argv'][500][0] === $PW[500]['start'] && $mem['skipped'] === [], 'control: a scan with every command line readable remembers each one with its start time (' . count($PW) . ' processes)');
/* three processes that were read before stop answering: the API (a role by argv), the mover's bash, a plugin daemon */
$saved = [];
foreach ([500, 960, 600] as $x) $saved[$x] = $unread($x);
/* and five that were never read, plus a readable child of one of them */
stuck(985, 'php', '/usr/bin/php', '/');
stuck(986, 'bash', '/bin/bash', '/');
stuck(987, 'node', '/usr/local/bin/node', '/' . BH_PROTECT_GROUP);
stuck(988, 'sshd', '/usr/sbin/sshd', '/');
stuck(989, 'bard', '/usr/local/sbin/bard', '/');
stuck(984, 'rsync', '/usr/bin/rsync', '/', 986); unlink("$R/proc/984/cmdline"); put('/proc/984/cmdline', "rsync\0");
$scan = function () { $t0 = microtime(true); $r = bh_procs(); return [$r, microtime(true) - $t0]; };
[$S1, $took1] = $scan();
ok($took1 >= 2.5 && $took1 < 4.5, sprintf('worst case: eight command lines never answer, the scan costs %.1f s: it waits for at most %d reads of 1 s and leaves the rest unread', $took1, BH_SCAN_TIMEOUTS));
ok($S1[500]['noargv'] === '' && $S1[500]['argv_kept'] === 'timeout' && bh_protect_role($S1[500], $S1) === 'unraid-api', 'a protected process (the API, known by its arguments) that stops answering keeps its role: the command line read earlier is used');
ok(bh_never_tree($S1[960], $S1) && bh_never_tree($S1[962], $S1) && bh_plugin_of($S1[600], bh_plugin_map(), [], $S1) === 'foo', 'so do the mover with what it started (exemption kept) and a plugin daemon (plugin kept)');
ok($S1[962]['argv_kept'] === 'timeout' && ($S1[962]['argv'][1] ?? '') === '/opt/mydaemon/copy.py' && isset($mem['skipped'][962]), 'a healthy process left unread because the scan had used its waits keeps its command line too, and is noted for the next scan');
ok($S1[984]['noargv'] === 'timeout' && bh_unknown($S1[984]) && isset($mem['skipped'][984], $mem['skipped'][989]), 'a new process left unread for the same reason is unknown in this scan, and noted');
[$S2, $took2] = $scan();
ok($S2[984]['noargv'] === '' && $S2[984]['argv'] === ['rsync'] && $S2[962]['argv_kept'] === '', 'the next scan reads the noted ones first: the new process and the healthy one are read');
ok($took2 >= 2.5 && $took2 < 4.5 && isset($mem['skipped'][988], $mem['skipped'][989]) && !isset($mem['skipped'][985]), sprintf('that scan again waits for 3 reads only (%.1f s) and notes the two it did not get to', $took2));
[$S3, $took3] = $scan();
$mem['unk'] = [];   // the count of unread scans starts over: the checks below are about a process in its first scans
[$PS, $took4] = $scan();
ok($took3 >= 1.5 && $took3 < 3.5 && $took4 < 1.0 && $mem['skipped'] === [], sprintf('third scan: the last two are waited for (%.1f s); from then on the reader refuses the stuck pids at once and a scan costs %.1f s with nothing left unread', $took3, $took4));
ok($PS[985]['noargv'] === 'timeout' && $PS[985]['argv'] === [] && $PS[600]['argv_kept'] === 'timeout' && $PS[100]['noargv'] === '' && $PS[100]['argv_kept'] === '', 'the result marks never-read (noargv), remembered (argv_kept) and read processes apart');
/* never read: nothing is done with them in either direction */
ok(bh_protect_role($PS[985], $PS) === null && bh_protect_role($PS[987], $PS) === null && bh_protect_role($PS[988], $PS) === 'sshd', 'never read: no role that needs an argument (an unread node is not the API); a role by program file and parent alone (sshd) stands');
ok(bh_plugin_of($PS[985], bh_plugin_map(), [], $PS) === null && bh_plugin_of($PS[989], bh_plugin_map(), [], $PS) === null, 'never read: counted to no plugin, so not moved into a plugin group (also a program file a plugin owns)');
/* the mover exemption for a never-read bash needs a second sign, none from the command line */
ok(!bh_never_tree($PS[986], $PS) && !bh_never_tree($PS[984], $PS), 'a never-read bash is not the mover on its program file alone, and its child gets no exemption from it');
put('/var/run/mover.pid', "986\n");
ok(bh_never_tree($PS[986], $PS) && !bh_never_tree($PS[984], $PS), 'second sign: Unraid\'s mover pid file names it: it is exempt while it is unknown; its child inherits nothing from an unknown parent');
put('/var/run/mover.pid', "985\n");
ok(!bh_never_tree($PS[986], $PS), 'control: a pid file naming another process is no sign for this one');
$PM2 = $PS; $PM2[982] = ['pid' => 982, 'ppid' => 986, 'exe' => '/usr/libexec/unraid/move', 'cg' => '/', 'uid' => [0, 0], 'mnt' => $PS[986]['mnt'], 'argv' => [], 'comm' => 'move', 'start' => '1', 'rss' => 0, 'noargv' => '', 'argv_kept' => ''];
unlink("$R/var/run/mover.pid");
ok(bh_never_tree($PM2[986], $PM2) && !bh_never_tree($PM2[984], $PM2), 'second sign: one of its children runs /usr/libexec/unraid/move (again for itself only)');
$PM2[986]['uid'] = [1000, 1000];
ok(!bh_never_tree($PM2[986], $PM2), 'not as another user than root');
put('/var/run/mover.pid', "986\n");
ok(!bh_never_tree($PS[984], $PS) && bh_plugin_of($PS[984], bh_plugin_map(), bh_patterns('r=^rsync'), $PS) === 'r' && !bh_never_tree($PS[989], $PS), 'a readable child of a never-read bash is judged by what can be read: a pattern still counts it to its plugin; a never-read program the mover does not run is no mover');
$cfgS = $cfg; $cfgS['PROTECT_MODE'] = 'enforce';
exec('rm -rf ' . escapeshellarg("$R/sys/fs/cgroup/" . BH_PROTECT_GROUP));   // Bulkhead makes the group itself in this scan, so it owns it
$before = (string)bh_read(bh_p('/var/log/bulkhead.log'));
$planS = bh_apply($cfgS, $caps, $PS);
$logS = substr((string)bh_read(bh_p('/var/log/bulkhead.log')), strlen($before));
ok(strpos($logS, '(pid 402) back to /') !== false, 'control: this scan does move a process with a known command line out of the protected group');
ok(strpos($logS, 'pid 987') === false, 'a never-read process in the protected group is not moved out (and not in)');
$inSet = fn(int $x) => (bool)array_filter($planS['protect']['procs'], fn($r) => $r['pid'] === $x);
ok(!$inSet(985) && !$inSet(986) && !$inSet(987) && !$inSet(989), 'never-read processes are not counted in the protected set');
ok($inSet(500) && $inSet(988), 'the API with its remembered command line is in the protected set, and so is the sshd known by its program file');
ok(!array_filter($planS['plugins'], fn($r) => $r['name'] === 'bar' && $r['procs'] > 1) && (bool)array_filter($planS['plugins'], fn($r) => $r['name'] === 'foo'), 'plugins: the remembered daemon still counts to foo, the never-read bard is not added to bar');
ok(count($planS['protect']['unreadable']) === 8 && $planS['protect']['unreadable_n'] === 8 && $planS['protect']['unreadable_kept'] === 3, 'the plan lists the eight unreadable processes, three of them with a remembered command line');
$asS = array_values(array_filter(bh_assessments($cfgS, $planS, []), fn($a) => strpos($a['text'], 'not answer when the command line is read') !== false));
ok(count($asS) === 1 && $asS[0]['lvl'] === 'watch' && strpos($asS[0]['text'], 'Unreadable (timeout): 8 processes do') === 0 && strpos($asS[0]['text'], 'For 3 Bulkhead uses') !== false && strpos($asS[0]['text'], '5 were never read') !== false && strpos($asS[0]['source'], 'bulkhead-procread') !== false, 'assessments: a watch line with the count and the source: ' . ($asS[0]['text'] ?? ''));
/* the time box: after BH_UNKNOWN_SCANS scans in a row without an answer a never-read process is no longer left alone */
[$A2] = $scan();
[$A3] = $scan();
ok(bh_unknown($A2[985]) && bh_unknown($A2[986]) && empty($A2[985]['noargv_old']), 'second scan in a row without an answer: still unknown, still left alone');
ok(!bh_unknown($A3[985]) && !bh_unknown($A3[987]) && $A3[985]['noargv'] === 'timeout' && !empty($A3[985]['noargv_old']), 'third scan in a row (' . BH_UNKNOWN_SCANS . '): no longer unknown, marked old');
ok(bh_protect_role($A3[987], $A3) === null && bh_protect_role($A3[985], $A3) === null && bh_protect_role($A3[988], $A3) === 'sshd', 'old: still no role that needs an argument; the role by program file and parent stands');
ok(!bh_never_tree($A3[986], $A3) && !bh_never_tree($A3[984], $A3), 'old: the mover exemption has aged out, also with the pid file naming it (' . trim((string)get('/var/run/mover.pid')) . ')');
ok($A3[500]['argv_kept'] === 'timeout' && bh_protect_role($A3[500], $A3) === 'unraid-api' && bh_never_tree($A3[962], $A3), 'control: processes with a remembered command line do not age: the API and the mover tree keep their role');
$before = (string)bh_read(bh_p('/var/log/bulkhead.log'));
$planA = bh_apply($cfgS, $caps, $A3);
$logA = substr((string)bh_read(bh_p('/var/log/bulkhead.log')), strlen($before));
ok(strpos($logA, '(pid 987) back to /') !== false, 'old: the never-read node in the protected group is moved out like any process without a role');
ok(($planA['protect']['unreadable_old'] ?? 0) === 5 && $planA['protect']['unreadable_kept'] === 3 && $planA['protect']['unreadable_n'] === 8, 'the plan counts them apart: 5 old, 3 remembered, 8 in all');
$asA = array_values(array_filter(bh_assessments($cfgS, $planA, []), fn($a) => strpos($a['text'], 'not answer when the command line is read') !== false));
ok(count($asA) === 1 && strpos($asA[0]['text'], '5 have not answered for 3 scans or more') !== false && strpos($asA[0]['text'], 'never read:') === false, 'assessments name the old ones and what follows for them: ' . substr($asA[0]['text'] ?? '', 0, 400));
/* an answer in between starts the count over */
$c989 = "$R/proc/989/cmdline"; unlink($c989); put('/proc/989/cmdline', "bard\0");
bh_slow_read(0, '', true);   // a new reader: the old one refuses the pids it knows as stuck
for ($i = 0; $i < 4; $i++) { [$A4] = $scan(); if ($A4[989]['noargv'] === '') break; }   // a scan waits for 3 stuck reads, then leaves the rest for the next one
unlink($c989); posix_mkfifo($c989, 0644);
[$A5] = $scan();
ok($A4[989]['noargv'] === '' && $A5[989]['argv_kept'] === 'timeout' && !isset($mem['unk'][989]), 'a process that answered once is remembered from then on and is not counted as unread');
unlink("$R/var/run/mover.pid");
/* the pid of the API is taken by another process (other start time) that does not answer: nothing is inherited */
$st500 = get('/proc/500/stat');
put('/proc/500/stat', str_replace(' 1500 ', ' 777777 ', $st500));
[$PR] = $scan();
ok($PR[500]['start'] === '777777' && $PR[500]['noargv'] === 'timeout' && $PR[500]['argv'] === [] && bh_protect_role($PR[500], $PR) === null && !isset($mem['argv'][500]), 'a reused pid (same number, other start time) inherits no command line and no role: it is a never-read process, and the old entry is dropped');
put('/proc/500/stat', $st500);
foreach ($saved as $x => $c) { unlink("$R/proc/$x/cmdline"); put("/proc/$x/cmdline", $c); }
foreach ([984, 985, 986, 987, 988, 989] as $x) exec('rm -rf ' . escapeshellarg("$R/proc/$x"));
bh_slow_read(0, '', true);
$PC = bh_procs();
ok(!isset($mem['argv'][985], $mem['argv'][984]) && count($mem['argv']) === count($PC) && count($PC) <= BH_ARGV_CACHE && $PC[500]['argv_kept'] === '' && bh_protect_role($PC[500], $PC) === 'unraid-api', 'entries of processes that are gone are dropped at the next scan (' . count($mem['argv']) . ' remembered, cap ' . BH_ARGV_CACHE . '); the API is read again');
bh_apply($cfg, $caps);   // the plan on disk is the normal one again
/* no reader program: nothing is read directly; what was read before is remembered, the rest is left alone */
bh_slow_read(0, '', true);
stuck(983, 'node', '/usr/local/bin/node', '/'); unlink("$R/proc/983/cmdline"); put('/proc/983/cmdline', "node /usr/local/unraid-api/dist/main.js\0");
rename("$R/usr/local/sbin/bulkhead-procread", "$R/usr/local/sbin/bulkhead-procread.off");
$PN = bh_procs();
ok($PN[983]['noargv'] === 'nohelper' && $PN[983]['argv'] === [] && bh_protect_role($PN[983], $PN) === null && bh_unknown($PN[983]), 'without the reader program no command line is read at all (never a direct read): a new process with the API\'s readable command line is unknown, not the API');
ok($PN[600]['argv_kept'] === 'nohelper' && bh_plugin_of($PN[600], bh_plugin_map(), [], $PN) === 'foo' && bh_protect_role($PN[500], $PN) === 'unraid-api' && bh_never_tree($PN[962], $PN), 'no reader: processes read before keep role, plugin and the mover exemption from the remembered command line');
ok(bh_protect_role($PN[100], $PN) === 'sshd' && bh_protect_role($PN[970], $PN) === null && bh_protect_role($PN[975], $PN) === null, 'no reader: sshd by program file keeps its role; the look-alikes stay unprotected');
exec('rm -rf ' . escapeshellarg("$R/proc/983"));
ok(bh_slow_read(600, 'cmdline')[0] === 'nohelper', 'and the next try waits 30 s');
rename("$R/usr/local/sbin/bulkhead-procread.off", "$R/usr/local/sbin/bulkhead-procread");
bh_slow_read(0, '', true);   // a close also ends the 30 s wait
ok(bh_slow_read(600, 'cmdline')[0] === 'ok', 'with the program back, reads work again');
ok(bh_slow_read(600, 'nonsense')[0] === 'gone' && bh_slow_read(0, 'cmdline')[0] === 'gone', 'slow read: unknown kind or pid 0 is refused');

/* ---- the Web GUI workers block ---- */
/* the Web GUI workers sampler */
put('/proc/sys/kernel/random/boot_id', "boot-a\n");
put('/var/run/php-fpm.pid', "400\n");
put('/etc/php-fpm.d/www.conf', "[www]\nlisten = /var/run/php-fpm.sock\npm = ondemand\npm.max_children = 4\n");
$ssq = function (string $q) use ($R) {
  put('/usr/sbin/ss', "#!/bin/sh\n[ \"\$1\" = -xl ] || exit 2\necho 'Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port'\necho 'u_str LISTEN 7 4096 /var/run/other.sock 11 * 0'\necho 'u_str LISTEN $q 4096 /var/run/php-fpm.sock 25050 * 0'\n");
  chmod("$R/usr/sbin/ss", 0755);
};
$worker = function (int $pid, int $pssKb) use ($R) {
  $f = array_fill(0, 40, '0'); $f[0] = 'S'; $f[1] = '400'; $f[19] = '5000'; $f[21] = '5000';
  put("/proc/$pid/stat", "$pid (php-fpm) " . implode(' ', $f) . "\n");
  @symlink('/usr/sbin/php-fpm', "$R/proc/$pid/exe");
  put("/proc/$pid/smaps_rollup", "00400000-7ffe [rollup]\nRss:  20000 kB\nPss:  $pssKb kB\nPss_Dirty: 1 kB\n");
};
put('/proc/401/smaps_rollup', "Rss: 19000 kB\nPss: 4000 kB\n"); put('/proc/403/smaps_rollup', "Rss: 19000 kB\nPss: 6000 kB\n");
put('/var/log/syslog.1', "Dec 20 03:00:01 Tower php-fpm[400]: [WARNING] [pool www] server reached max_children setting (4), consider raising it\nDec 20 03:00:02 Tower other: max_children mentioned by something else\n");
put('/var/log/syslog.2.gz', 'x');
put('/var/log/syslog', "Dec 21 04:46:02 Tower php-fpm[400]: [WARNING] [pool www] server reached max_children setting (4), consider raising it\nDec 21 04:47:00 Tower half a li");
@unlink(bh_state('webgui.json'));
$ssq('0');
$T = 1700000000;
ok(bh_webgui_view(null, $T)['state'] === 'nodata', 'web GUI workers: no samples yet is said, not shown as zeros');
$s = bh_webgui_sample($T);
ok($s['master'] === 400 && $s['workers'] === 2 && $s['limit'] === 4 && $s['queue'] === 0 && $s['peak'] === 2, 'sample: master from the pid file, its 2 workers, limit 4, queue 0 (the other socket\'s 7 is not taken)');
ok($s['pss']['n'] === 2 && $s['pss']['avg'] === 5000 * 1024 && $s['pss']['max'] === 6000 * 1024 && $s['pss']['total'] === 10000 * 1024 && $s['pss_max_seen'] === 6000 * 1024, 'sample: PSS per worker (4000 and 6000 kB), not RSS (19000 kB)');
ok($s['log']['count'] === 2 && $s['log']['last'] === 'Dec 21 04:46:02' && $s['log']['skipped'] === 1, 'log: 1 line in the rotated copy + 1 in syslog, the look-alike line and the half-written line not counted, the .gz copy reported as not read');
file_put_contents("$R/var/log/syslog", "ne\nDec 21 04:50:00 Tower php-fpm[400]: [WARNING] [pool www] server reached max_children setting (4), consider raising it\n", FILE_APPEND);
$s = bh_webgui_sample($T + 5, true);
ok($s['log']['count'] === 3 && $s['log']['last'] === 'Dec 21 04:50:00', 'log: the next pass counts only what was added: ' . $s['log']['count']);
/* rotation: the old file keeps its identity under a new name; its unread rest and the new file are both counted */
file_put_contents("$R/var/log/syslog", "Dec 21 04:55:00 Tower php-fpm[400]: [WARNING] [pool www] server reached max_children setting (4), consider raising it\n", FILE_APPEND);
rename("$R/var/log/syslog.1", "$R/var/log/syslog.3"); rename("$R/var/log/syslog", "$R/var/log/syslog.1");
put('/var/log/syslog', "Dec 21 05:00:00 Tower php-fpm[400]: [WARNING] [pool www] server reached max_children setting (4), consider raising it\n");
$s = bh_webgui_sample($T + 10, true);
ok($s['log']['count'] === 5 && $s['log']['last'] === 'Dec 21 05:00:00', 'log: after a rotation the rest of the old file and the new file are counted once each: ' . $s['log']['count']);
/* two rotations between passes (the daemon was stopped for a while): the copy in between is counted too */
file_put_contents("$R/var/log/syslog", "Dec 21 05:01:00 Tower php-fpm[400]: [WARNING] [pool www] server reached max_children setting (4), consider raising it\n", FILE_APPEND);
rename("$R/var/log/syslog.3", "$R/var/log/syslog.5"); rename("$R/var/log/syslog.1", "$R/var/log/syslog.3"); rename("$R/var/log/syslog", "$R/var/log/syslog.2");
put('/var/log/syslog.1', "Dec 21 05:02:00 Tower php-fpm[400]: [WARNING] [pool www] server reached max_children setting (4), consider raising it\n");
put('/var/log/syslog', "Dec 21 05:03:00 Tower php-fpm[400]: [WARNING] [pool www] server reached max_children setting (4), consider raising it\n");
$s = bh_webgui_sample($T + 11, true);
ok($s['log']['count'] === 8 && $s['log']['last'] === 'Dec 21 05:03:00', 'log: after two rotations the rest of the old file, the copy rotated in between and the new file are counted once each: ' . $s['log']['count']);
/* a burst: the limit reached, requests wait for two samples, then it drains */
$worker(410, 9000); $worker(411, 5000);
$ssq('3');
$s = bh_webgui_sample($T + 15);
ok($s['workers'] === 4 && $s['at_limit'] === 1 && $s['ep'] !== null && $s['ep']['reached'] && $s['queue'] === 3 && !$s['held'], 'burst: 4 of 4 workers and 3 waiting opens an episode');
$v = bh_webgui_view(null, $T + 16);
$row = fn(array $v, string $label) => array_values(array_filter($v['rows'], fn($r) => $r[0] === $label))[0] ?? null;
ok($v['state'] === 'burst' && strpos($row($v, 'Burst or held')[1], 'burst: the limit was reached, going on for') === 0, 'view: a burst in progress: ' . $row($v, 'Burst or held')[1]);
$s = bh_webgui_sample($T + 20);
$ssq('0');
$s = bh_webgui_sample($T + 25);
exec('rm -rf ' . escapeshellarg("$R/proc/410") . ' ' . escapeshellarg("$R/proc/411"));
$s = bh_webgui_sample($T + 30, true);
ok($s['ep'] === null && $s['last_ep']['start'] === $T + 15 && $s['last_ep']['end'] === $T + 30 && $s['last_ep']['wait_s'] === 5 && $s['episodes'] === 1 && $s['held_episodes'] === 0, 'burst: closed when the workers are below the limit and nothing waits; requests waited 5 s in a row');
ok($s['peak'] === 4 && $s['peak_t'] === $T + 15 && $s['queue_max'] === 3 && $s['at_limit'] === 3 && $s['pss_max_seen'] === 6000 * 1024, 'peak 4, most waiting 3, 3 samples at the limit; the 9000 kB worker ended before a memory pass, so it is not in "largest seen"');
$v = bh_webgui_view(['max-children-reached' => 2, 'start-time' => $T - 3600, 'listen-queue' => 99], $T + 31);
ok($v['state'] === 'none' && strpos($row($v, 'Burst or held')[1], 'now: neither. Last time: burst: the limit was reached, drained in 15 s') === 0, 'view: afterwards the last episode is told as a burst: ' . $row($v, 'Burst or held')[1]);
ok($row($v, 'Limit')[1] === '4 workers' && strpos($row($v, 'Limit')[2], '/etc/php-fpm.d/www.conf') !== false && strpos($row($v, 'Limit reached, counted by php-fpm')[1], '2 times since php-fpm started') === 0, 'view: limit with its file; php-fpm\'s own count when the page passes it');
ok(strpos(json_encode($v), '99') === false, 'view: php-fpm\'s listen-queue field is never shown (it read 0 with 32 requests waiting)');
ok(!array_filter($v['rows'], fn($r) => count($r) !== 3 || trim((string)$r[2]) === '' || trim((string)$r[1]) === ''), 'view: every row has a value and names its source');
ok(strpos($row($v, 'Memory per worker')[1], '4.9 MiB on average, largest 5.9 MiB (PSS') === 0 && $row($v, 'Memory of all workers')[1] === '9.8 MiB', 'view: memory per worker and in all, as PSS: ' . $row($v, 'Memory per worker')[1]);
$hi = $row($v, 'Highest limit the memory allows');
ok($hi !== null && preg_match('/^about ([\d,]+) workers: 2 now \+ ([\d,]+) more = \(.* available.*\) \/ 5\.9 MiB per worker$/', $hi[1], $mm) === 1 && (int)str_replace(',', '', $mm[1]) === 2 + (int)str_replace(',', '', $mm[2]), 'view: highest limit the memory allows, with both inputs: ' . ($hi[1] ?? ''));
/* held: requests wait on every sample for 60 s, below the limit too (the measured saturation case) */
$ssq('32');
for ($i = 0; $i <= 14; $i++) $s = bh_webgui_sample($T + 100 + 5 * $i);
ok($s['held'] === true && $s['ep']['reached'] === false && $s['ep']['wait_s'] === 70 && $s['queue_max'] === 32, 'held: 32 waiting on 15 samples in a row (70 s) with 2 of 4 workers');
$v = bh_webgui_view(null, $T + 171);
ok($v['state'] === 'held' && strpos($row($v, 'Burst or held')[1], 'held: requests waited below the limit, going on for') === 0, 'view: held is named: ' . $row($v, 'Burst or held')[1]);
$vOld = bh_webgui_view(null, $T + 771);
ok($vOld['state'] === 'nodata' && strpos($row($vOld, 'Burst or held')[1], 'not known now: the last sample is 10 min') === 0 && strpos($row($vOld, 'Burst or held')[1], 'still going on after') !== false, 'view: an episode that was open at the last sample, seen 10 min later, is "not known now", never "neither": ' . $row($vOld, 'Burst or held')[1]);
ok(strpos($row($vOld, 'Highest limit the memory allows')[1], 'not worked out: the worker count is 10 min old') === 0, 'view: no highest-limit estimate from an old worker count and memory read now');
$sD = $s; $sD['held'] = false; $sD['wait_since'] = 0; $sD['queue'] = 0; $sD['pss']['n'] = 1; bh_write_json(bh_state('webgui.json'), $sD);
$vD = bh_webgui_view(null, $T + 171);
ok($vD['state'] === 'burst' && strpos($row($vD, 'Burst or held')[1], 'no request has been waiting that long right now') !== false, 'view: an open episode that was held but has nothing waiting now is not shown as held now');
ok($row($vD, 'Memory of all workers') === null && strpos($row($vD, 'Memory of the measured workers')[1] ?? '', '(1 of 2 workers measured)') !== false, 'view: a total over fewer workers than ran says so');
bh_write_json(bh_state('webgui.json'), $s);
$planH = bh_apply($cfg, $caps);
$asH = array_values(array_filter(bh_assessments($cfg, $planH, []), fn($a) => strpos($a['text'], 'have been waiting for a free PHP worker') !== false));
ok(count($asH) === 0, 'assessments: a held state from an old sample (the clock is far past it) is not reported as now');
$s['t'] = time(); $s['wait_since'] = time() - 90; bh_write_json(bh_state('webgui.json'), $s);
$asH = array_values(array_filter(bh_assessments($cfg, $planH, []), fn($a) => strpos($a['text'], 'have been waiting for a free PHP worker') !== false));
ok(count($asH) === 1 && $asH[0]['lvl'] === 'watch', 'assessments: a held pool is a watch line: ' . ($asH[0]['text'] ?? ''));
$fpP = array_values(array_filter(bh_assessments($cfg, $planH, []), fn($a) => strpos($a['text'], 'Web GUI PHP workers') !== false));
ok(strpos($fpP[0]['text'] ?? '', 'memory not measured in the last 3 min') !== false, 'assessments: a memory measurement older than 3 min is not shown beside the current worker count: ' . ($fpP[0]['text'] ?? ''));
$sF = $s; $sF['pss']['t'] = time() - 20; bh_write_json(bh_state('webgui.json'), $sF);
$fpP = array_values(array_filter(bh_assessments($cfg, $planH, []), fn($a) => strpos($a['text'], 'Web GUI PHP workers') !== false));
ok(preg_match('/memory 9\.8 MiB for the 2 workers running at \d\d:\d\d:\d\d \(PSS/', $fpP[0]['text'] ?? '') === 1, 'assessments: the PHP worker line gives PSS with the number of workers measured and the time: ' . ($fpP[0]['text'] ?? ''));
$sF['pss']['n'] = 1; bh_write_json(bh_state('webgui.json'), $sF);
$fpP = array_values(array_filter(bh_assessments($cfg, $planH, []), fn($a) => strpos($a['text'], 'Web GUI PHP workers') !== false));
ok(strpos($fpP[0]['text'] ?? '', 'for 1 of the 2 workers running at') !== false, 'assessments: a partial measurement is named as one');
$sF['pss']['n'] = 2; $sF['workers'] = 41; bh_write_json(bh_state('webgui.json'), $sF);
$fpP = array_values(array_filter(bh_assessments($cfg, $planH, []), fn($a) => strpos($a['text'], 'Web GUI PHP workers') !== false));
ok(strpos($fpP[0]['text'] ?? '', 'Web GUI PHP workers: 41') === 0, 'assessments: the worker count is the one of the fresh sample, as in the block: ' . ($fpP[0]['text'] ?? ''));
$sO = $sF; $sO['t'] = time() - 60; bh_write_json(bh_state('webgui.json'), $sO);
$fpP = array_values(array_filter(bh_assessments($cfg, $planH, []), fn($a) => strpos($a['text'], 'Web GUI PHP workers') !== false));
ok(count($fpP) === 1 && strpos($fpP[0]['text'], 'Web GUI PHP workers: 41') === false, 'control: a sample a minute old does not give the count: ' . ($fpP[0]['text'] ?? ''));
$sF['boot'] = 'another-boot'; bh_write_json(bh_state('webgui.json'), $sF);
$fpP = array_values(array_filter(bh_assessments($cfg, $planH, []), fn($a) => strpos($a['text'], 'Web GUI PHP workers') !== false));
ok(strpos($fpP[0]['text'] ?? '', 'memory not measured in the last 3 min') !== false, 'assessments: a measurement from another boot is not used');
ok(strpos($fpP[0]['text'] ?? '', 'Web GUI PHP workers: 41') === false, 'nor is its worker count');
bh_write_json(bh_state('webgui.json'), $s);
/* a gap in sampling ends the episode at the last sample; a new boot starts over */
$s['t'] = $T + 170; bh_write_json(bh_state('webgui.json'), $s);
$ssq('0');
$s = bh_webgui_sample($T + 1000);
ok($s['ep'] === null && $s['last_ep']['end'] === $T + 170 && $s['held_episodes'] === 1 && !$s['held'], 'a gap in sampling closes the episode at the last sample before it');
ok(bh_webgui_view(null, $T + 2000)['rows'][0][0] === 'Last sample' && strpos(bh_webgui_view(null, $T + 2000)['rows'][0][1], 'old') !== false, 'view: old samples are called old');
/* ss fails or hangs: not measured, said so, never 0 */
put('/usr/sbin/ss', "#!/bin/sh\nexit 1\n");
$s = bh_webgui_sample($T + 1005);
ok($s['queue'] === null && $s['queue_err'] !== '' && strpos($row(bh_webgui_view(null, $T + 1006), 'Requests waiting now')[1], 'not measured: ') === 0, 'queue: a failing ss gives "not measured", not 0');
put('/usr/sbin/ss', "#!/bin/sh\nexec sleep 30\n");
$t0 = microtime(true); $r = bh_exec_timed([bh_p('/usr/sbin/ss'), '-xl'], 1.0); $took = microtime(true) - $t0;
ok($r === null && $took < 3, sprintf('a program that does not finish is ended at its time limit (%.1f s)', $took));
/* a worker whose smaps_rollup never answers */
unlink("$R/proc/403/smaps_rollup"); posix_mkfifo("$R/proc/403/smaps_rollup", 0644);
$ssq('0');
$s = bh_webgui_sample($T + 1010, true);
ok($s['pss']['n'] === 1 && $s['pss']['unread'] === 1 && $s['pss']['total'] === 4000 * 1024, 'memory: a worker that does not answer is counted as not read, the rest is measured');
unlink("$R/proc/403/smaps_rollup"); put('/proc/403/smaps_rollup', "Rss: 19000 kB\nPss: 6000 kB\n");
put('/proc/sys/kernel/random/boot_id', "boot-b\n");
$s = bh_webgui_sample($T + 2000);
ok($s['samples'] === 1 && $s['episodes'] === 0 && $s['peak'] === 2 && $s['log']['count'] === 8, 'a new boot starts the counters over (the log is read again from its files)');
put('/var/run/php-fpm.pid', "971\n");   // a pid file that names something else: the master is found by program file and parent
ok(bh_webgui_workers()[0] === 400, 'a pid file naming another process is not believed');
put('/var/run/php-fpm.pid', "400\n");
put('/etc/php-fpm.d/www.conf', "[www]\n;             pm.max_children      - the maximum number of children\npm = ondemand\npm.max_children = 50\n");

/* a program that is not waited for after its time limit: later calls look at it without waiting, and with
   BH_EXEC_PARKED still alive no further one is started */
$t0 = microtime(true);
for ($i = 0; $i < 3; $i++) bh_exec_timed(['/bin/sh', '-c', 'trap "" TERM; sleep 2'], 0.1);
ok(microtime(true) - $t0 < 1.5, sprintf('three programs past their limit cost the caller %.1f s, not their run time', microtime(true) - $t0));
ok(bh_exec_timed(['/bin/echo', 'x'], 1.0) === "x\n", 'control: a program that finishes gives its output');

/* ---- Web GUI request limits: the two files, the tests before a reload, putting back ---- */
ok(bh_validate('WEBGUI_LIMITS', 'household') === 'household' && bh_validate('WEBGUI_LIMITS', 'fast') === null && bh_schema()['WEBGUI_LIMITS'][0] === 'off', 'limits: the preset is one of a fixed list, default off');
ok(bh_validate('WEBGUI_STREAMS', '8') === '8' && bh_validate('WEBGUI_STREAMS', '7') === null && bh_validate('WEBGUI_STREAMS', '129') === null && bh_validate('WEBGUI_STREAMS', '16;') === null, 'limits: stream limit 8 to 128, digits only');
ok(bh_validate('WEBGUI_WORKERS', '20') === '20' && bh_validate('WEBGUI_WORKERS', '19') === null && bh_validate('WEBGUI_WORKERS', '201') === null, 'limits: PHP workers 20 to 200');
ok(bh_validate_why('WEBGUI_STREAMS') === 'a whole number from 8 to 128' && bh_validate_why('WEBGUI_WORKERS') === 'a whole number from 20 to 200' && bh_validate_why('PLUGIN_PATTERNS') === '', 'limits: a refused value comes with what it must be');
$wc = fn(string $p, int $s = 128, int $w = 50) => ['WEBGUI_LIMITS' => $p, 'WEBGUI_STREAMS' => (string)$s, 'WEBGUI_WORKERS' => (string)$w] + bh_config()[0];
ok(bh_wl_want($wc('off', 16, 30)) === null && bh_wl_want($wc('one-browser')) === [32, 50] && bh_wl_want($wc('small-server', 99, 99)) === [16, 30] && bh_wl_want($wc('custom', 24, 60)) === [24, 60], 'limits: off asks for nothing, a preset for its own numbers, custom for the fields');
ok(bh_wl_normalise($wc('household', 16, 50))['WEBGUI_LIMITS'] === 'household' && bh_wl_normalise($wc('household', 20, 50))['WEBGUI_LIMITS'] === 'custom' && bh_wl_normalise($wc('off', 20, 50))['WEBGUI_LIMITS'] === 'off', 'limits: a preset with edited numbers is saved as custom');
foreach (bh_wl_presets() as $k => $p) if ($p[1] !== null && (bh_validate('WEBGUI_STREAMS', (string)$p[1]) === null || bh_validate('WEBGUI_WORKERS', (string)$p[2]) === null)) ok(false, "limits: preset $k is inside the allowed ranges");
$NG = "# Unraid\nuser  root;\nevents {\n    worker_connections  1024;\n}\nhttp {\n    server_tokens off;\n    auth_request /auth-request.php;\n    root /usr/local/emhttp;\n\n    include /etc/nginx/conf.d/servers.conf;\n}\n";
$FP = "[www]\nlisten = /var/run/php-fpm.sock          \n;   pm.max_children - the maximum number of children\npm = ondemand\npm.max_children = 50\npm.max_requests = 500\n";
$wlReset = function () use ($R, $NG, $FP) {
  put('/etc/nginx/nginx.conf', $NG); put('/etc/php-fpm.d/www.conf', $FP);
  put('/etc/nginx/conf.d/servers.conf', "server {\n    listen 127.0.0.1:443 ssl; # lo\n    http2 on;\n}\n");
  foreach (['nginx-t-fails', 'nginx-t-fails-all', 'nginx-reload-dead', 'fpm-t-fails', 'fpm-reload-dead', 'calls.log'] as $f) @unlink("$R/$f");
  @unlink(bh_state('webgui-limits.json'));
  put('/var/run/nginx.pid', "300\n"); put('/var/run/php-fpm.pid', "400\n");
};
$stub = function (string $rel, string $body) use ($R) { put($rel, "#!/bin/bash\necho \"\$(basename \"\$0\") \$*\" >>\"\$BH_ROOT/calls.log\"\n$body"); chmod("$R$rel", 0755); };
$newproc = 'newproc() { n=$(cat "$BH_ROOT/next-pid" 2>/dev/null || echo 4000); echo $((n + 1)) >"$BH_ROOT/next-pid"; mkdir -p "$BH_ROOT/proc/$n"; f=$(printf "0 %.0s" $(seq 38)); echo "$n ($1) S $2 $f" >"$BH_ROOT/proc/$n/stat"; ln -s "$3" "$BH_ROOT/proc/$n/exe"; echo "$n"; }' . "\n";
/* as the real one: relative includes are read from the folder of the file it is given (Unraid's servers.conf includes fastcgi_params) */
put('/etc/nginx/fastcgi_params', "\n");
$stub('/usr/sbin/nginx', 'if [ "$1" = -t ] && [ "$2" = -c ]; then [ -e "$(dirname "$3")/fastcgi_params" ] || { echo "nginx: [emerg] open() \"$(dirname "$3")/fastcgi_params\" failed (2: No such file or directory) in /etc/nginx/conf.d/servers.conf:26" >&2; exit 1; }; if [ -e "$BH_ROOT/nginx-t-fails-all" ] || { [ -e "$BH_ROOT/nginx-t-fails" ] && grep -q http2_max_concurrent_streams "$3"; }; then echo "nginx: [warn] a warning first" >&2; echo "nginx: [emerg] refused in $3:7" >&2; echo "nginx: configuration file $3 test failed" >&2; exit 1; fi; echo "nginx: configuration file $3 test is successful" >&2; exit 0; fi; exit 2' . "\n");
$stub('/etc/rc.d/rc.nginx', $newproc . '[ "$1" = reload ] || exit 1; [ -e "$BH_ROOT/nginx-reload-dead" ] && { echo "Invalid configuration, Nginx server daemon not reloaded"; exit 0; }; newproc nginx 300 /usr/sbin/nginx >/dev/null; ( sleep 3 ) & exit 0' . "\n");
$stub('/usr/sbin/php-fpm', 'if [ "$1" = -t ]; then [ -e "$BH_ROOT/fpm-t-fails" ] && { echo "ERROR: [pool www] pm.max_children must be a positive value" >&2; echo "ERROR: FPM initialization failed" >&2; exit 78; }; exit 0; fi; exit 2' . "\n");
$stub('/etc/rc.d/rc.php-fpm', $newproc . '[ "$1" = reload ] || exit 1; [ -e "$BH_ROOT/fpm-reload-dead" ] && exit 0; newproc php-fpm 1 /usr/sbin/php-fpm >"$BH_ROOT/var/run/php-fpm.pid"; exit 0' . "\n");
$calls = fn() => array_values(array_filter(explode("\n", (string)@file_get_contents("$R/calls.log"))));
$nconf = fn() => (string)file_get_contents("$R/etc/nginx/nginx.conf");
$fconf = fn() => (string)file_get_contents("$R/etc/php-fpm.d/www.conf");
bh_wl_confirm_s(0.6);
$wlReset(); $W = 1800000000;
/* the output file, not a pipe: a helper that keeps the output open does not hold the caller */
$t0 = microtime(true);
[$rc, $out] = bh_exec_rc(['/bin/sh', '-c', '( sleep 4 ) & echo out; echo err >&2; exit 3'], 5.0);
ok($rc === 3 && strpos($out, 'out') !== false && strpos($out, 'err') !== false && microtime(true) - $t0 < 2.0, 'exec: exit code and both outputs, without waiting for a helper left in the background');
$t0 = microtime(true);
[$rc] = bh_exec_rc(['/bin/sh', '-c', 'sleep 5'], 0.3);
ok($rc === null && microtime(true) - $t0 < 1.5, 'exec: a command past its time limit gives no exit code and is not waited for');
ok(bh_wl_errline("nginx: [warn] w\nnginx: [emerg] bad \x07thing\nnginx: test failed\n") === 'nginx: [emerg] bad ?thing' && bh_wl_errline('') === 'no output', 'the error line of a command is picked and made plain text');
/* off */
$st = bh_wl_apply($wc('off'), $W, true);
ok($st['status'] === 'off' && $nconf() === $NG && $fconf() === $FP && !is_file(bh_state('webgui-limits.json')) && $calls() === [], 'limits off: neither file is touched, nothing is run, no state is written');
ok(bh_wl_summary($wc('off'))[0] === 'off' && bh_wl_summary($wc('household'))[2] === false, 'limits: the summary says off, and "not applied yet" for a choice the daemon has not dealt with');
/* one browser: only the stream limit */
chmod("$R/etc/nginx/nginx.conf", 0640);
$st = bh_wl_apply($wc('one-browser'), $W, true);
$line = "    http2_max_concurrent_streams 32; # Bulkhead: Web GUI request limits\n";
ok($st['status'] === 'applied' && $nconf() === str_replace("http {\n", "http {\n$line", $NG) && $fconf() === $FP, 'one browser: one marked line right after "http {", www.conf untouched');
ok((fileperms("$R/etc/nginx/nginx.conf") & 0777) === 0640 && glob("$R/etc/nginx/*.tmp.*") === [], 'the file keeps its mode, and no temporary file stays in /etc/nginx');
ok(count($calls()) === 2 && strpos($calls()[0], 'nginx -t -c ') === 0 && substr($calls()[0], -strlen('/etc/nginx/nginx.conf.bulkhead-test')) === '/etc/nginx/nginx.conf.bulkhead-test' && !file_exists("$R/etc/nginx/nginx.conf.bulkhead-test") && $calls()[1] === 'rc.nginx reload', 'one browser: the candidate, beside nginx.conf so that relative includes resolve, is tested (nginx -t) before the file is written and removed after, then rc.nginx reload; php-fpm is not touched: ' . implode(' | ', $calls()));
ok($st['nginx']['state'] === 'applied' && $st['nginx']['value'] === 32 && $st['nginx']['orig_md5'] === md5($NG) && $st['fpm']['state'] === 'stock' && strpos($st['nginx']['msg'], 'new worker process') !== false, 'one browser: the state names the value, the md5 of the file before, and the new worker as proof of the reload');
[$lvl, $txt, $settled] = bh_wl_summary($wc('one-browser'), $W + 1);
ok($lvl === 'ok' && $settled && strpos($txt, 'HTTP/2 stream limit 32') !== false && strpos($txt, "Unraid's own 50 kept") !== false && strpos($txt, 'not served over HTTP/2') === false, "summary: $txt");
$st2 = bh_wl_apply($wc('one-browser'), $W + 30);
ok(count($calls()) === 2 && $st2 == $st, 'the next scan finds everything in place: nothing is run, the state is not rewritten');
/* many clients: both */
$st = bh_wl_apply($wc('many-clients'), $W + 60, true);
ok($st['status'] === 'applied' && substr_count($nconf(), 'http2_max_concurrent_streams') === 1 && strpos($nconf(), 'http2_max_concurrent_streams 16; # Bulkhead') !== false, 'many clients: the stream line is replaced, not added twice');
ok($fconf() === str_replace("pm.max_children = 50\n", "; Bulkhead: Web GUI request limits (Unraid's own value: 50)\npm.max_children = 80\n", $FP) && bh_webgui_conf()[0] === 80, 'many clients: pm.max_children = 80 with a note line that keeps Unraid\'s own value; the limit reads back as 80');
ok(array_slice($calls(), 2) === [$calls()[2], 'rc.nginx reload', 'php-fpm -t', 'rc.php-fpm reload'] && strpos($st['fpm']['msg'], 'new master process') !== false && $st['own'] === 50, 'many clients: nginx first, then php-fpm -t and rc.php-fpm reload, confirmed by a new master');
$st = bh_wl_apply($wc('small-server'), $W + 90, true);
ok(substr_count($fconf(), 'Bulkhead') === 1 && strpos($fconf(), "(Unraid's own value: 50)\npm.max_children = 30\n") !== false && $st['own'] === 50, 'another worker number replaces the first: one note, Unraid\'s own value still 50');
/* a foreign change while applied stays, and off takes out only Bulkhead's own */
file_put_contents("$R/etc/nginx/nginx.conf", $nconf() . "# added by someone else\n");
$n0 = count($calls());
$st = bh_wl_apply($wc('small-server'), $W + 120);
ok($st['status'] === 'applied' && count($calls()) === $n0, 'a change by something else elsewhere in nginx.conf is left alone');
$st = bh_wl_apply($wc('off'), $W + 150, true);
ok($nconf() === $NG . "# added by someone else\n" && $fconf() === $FP && $st['status'] === 'off' && strpos($st['restored'][0], 'something else changed the file') !== false && strpos($st['restored'][1], 'identical to the one before') !== false && strpos($st['restored'][1], md5($FP)) !== false, 'off: only Bulkhead\'s own line goes; www.conf is byte-identical again, with the md5 as proof: ' . implode(' | ', $st['restored']));
ok(array_slice($calls(), $n0) === ['rc.nginx reload', 'rc.php-fpm reload'], 'off: both services are reloaded');
/* the round trip without any other change: byte-identical */
$wlReset();
bh_wl_apply($wc('many-clients'), $W, true);
ok($nconf() !== $NG && $fconf() !== $FP, 'control: both files are changed while the option is on');
$done = bh_restore_all(true);
ok($nconf() !== $NG && $fconf() !== $FP && is_file(bh_state('webgui-limits.json')), 'restart and update (keep): the limits stay in both files');
@unlink(bh_state('webgui-limits.json'));
$done = bh_restore_all();
ok(md5($nconf()) === md5($NG) && md5($fconf()) === md5($FP) && count(array_filter($done, fn($x) => strpos($x, '/etc/') === 0)) === 2, 'stop and removal: both files are byte-identical to the originals, also with the state file gone: ' . implode(' | ', $done));
ok(array_filter(bh_restore_all(), fn($x) => strpos($x, '/etc/') === 0) === [] && bh_wl_restore() === [], 'a second restore finds nothing to do in the two files');
/* failures */
$wlReset(); touch("$R/nginx-t-fails");
$st = bh_wl_apply($wc('household'), $W, true);
ok($st['status'] === 'failed' && $nconf() === $NG && $fconf() === $FP && strpos($st['msg'], 'nginx -t refuses the configuration with the new stream limit (nginx: [emerg] refused in') === 0 && $st['tries'] === 1 && $st['retry_at'] === $W + 300, 'nginx -t refuses the candidate: nothing is written, the reason is kept, next try in 5 minutes');
ok(!in_array('rc.nginx reload', $calls(), true) && count($calls()) === 2, 'nginx -t refused: no reload; the untouched configuration was tested too, to tell whose fault it is');
$n0 = count($calls());
bh_wl_apply($wc('household'), $W + 30);
ok(count($calls()) === $n0, 'no new try before the 5 minutes are over');
bh_wl_apply($wc('household'), $W + 300); $st = bh_wl_apply($wc('household'), $W + 600);
ok($st['tries'] === 3 && $st['gave_up'] === true && count($calls()) === $n0 + 4, 'after 3 failures in a row Bulkhead stops trying');
$st = bh_wl_apply($wc('household'), $W + 5000);
[$lvl, $txt] = bh_wl_summary($wc('household'), $W + 5001);
ok(count($calls()) === $n0 + 4 && $lvl === 'act' && strpos($txt, 'tried 3 times') !== false, "gave up: no further try, and the summary says so: $txt");
unlink("$R/nginx-t-fails");
$st = bh_wl_apply($wc('household'), $W + 5030, true);
ok($st['status'] === 'applied' && $st['tries'] === 0 && strpos($nconf(), 'streams 16;') !== false, 'saving the settings again starts over, and it applies once the test passes');
$wlReset(); touch("$R/nginx-t-fails-all");
$st = bh_wl_apply($wc('household'), $W, true);
ok($st['status'] === 'failed' && $nconf() === $NG && strpos($st['msg'], 'before any change by Bulkhead') !== false, 'nginx -t fails on the untouched configuration too: said as such, nothing written');
$wlReset(); touch("$R/nginx-reload-dead");
$st = bh_wl_apply($wc('household'), $W, true);
ok($st['status'] === 'failed' && $nconf() === $NG && strpos($st['msg'], 'no new nginx worker process appeared') !== false && strpos($st['msg'], 'was put back as it was') !== false && strpos($st['msg'], 'not reloaded') !== false, 'a reload that shows no new worker: nginx.conf is put back at once: ' . $st['msg']);
$wlReset(); touch("$R/fpm-t-fails");
$st = bh_wl_apply($wc('many-clients'), $W, true);
[$lvl, $txt] = bh_wl_summary($wc('many-clients'), $W + 1);
ok($st['status'] === 'failed' && $fconf() === $FP && strpos($nconf(), 'streams 16;') !== false && strpos($st['msg'], 'php-fpm -t refuses pm.max_children = 80 (ERROR: [pool www]') === 0 && !in_array('rc.php-fpm reload', $calls(), true), 'php-fpm -t refuses: www.conf is put back at once, php-fpm is not reloaded');
ok($lvl === 'act' && strpos($txt, 'The stream limit 16 is in place.') !== false, "summary after a php-fpm failure names what does hold: $txt");
$wlReset(); touch("$R/fpm-reload-dead");
$st = bh_wl_apply($wc('many-clients'), $W, true);
ok($st['status'] === 'failed' && $fconf() === $FP && strpos($st['msg'], 'still the old process') !== false, 'a php-fpm reload that shows no new master: www.conf is put back');
ok(count(array_keys($calls(), 'rc.php-fpm reload')) === 2 && substr_count($st['msg'], 'still the old process') === 2, 'and php-fpm is reloaded once more after the file is back, so the running one cannot keep the refused value: ' . $st['msg']);
/* stands down */
$wlReset();
bh_wl_apply($wc('household'), $W, true);
file_put_contents("$R/etc/nginx/nginx.conf", str_replace("    server_tokens off;\n", "    server_tokens off;\n    http2_max_concurrent_streams 100;\n", $nconf()));
$st = bh_wl_apply($wc('household'), $W + 30);
ok($st['status'] === 'retired' && substr_count($nconf(), 'http2_max_concurrent_streams') === 1 && strpos($nconf(), 'Bulkhead') === false && strpos($st['msg'], 'sets an HTTP/2 stream limit of its own') !== false, 'a stream limit set by the configuration itself: Bulkhead takes its own line out and stands down');
ok(bh_wl_summary($wc('household'))[0] === 'watch', 'standing down is a watch line, not an error');
$wlReset(); put('/etc/nginx/conf.d/servers.conf', "server {\n    http2 on;\n    http2_max_concurrent_streams 64;\n}\n");
ok(bh_wl_apply($wc('household'), $W, true)['status'] === 'retired' && $nconf() === $NG, 'a stream limit in conf.d counts too');
$wlReset(); put('/etc/nginx/conf.d/servers.conf', "server {\n    # http2_max_concurrent_streams 64;\n}\n");
$st = bh_wl_apply($wc('household'), $W, true);
ok($st['status'] === 'applied' && $st['h2'] === false && strpos(bh_wl_summary($wc('household'))[1], 'not served over HTTP/2') !== false, 'control: a commented-out line does not count; without "http2 on" the summary says the limit has no effect yet');
$wlReset(); put('/etc/nginx/nginx.conf', str_replace("    auth_request /auth-request.php;\n", '', $NG)); $ng2 = $nconf();
$st = bh_wl_apply($wc('household'), $W, true);
ok($st['status'] === 'retired' && $nconf() === $ng2 && $fconf() === $FP && strpos($st['msg'], 'not the file this option was made and measured for') !== false && $calls() === [], 'a nginx.conf that is not the measured one: nothing is written or run');
$wlReset(); put('/etc/php-fpm.d/www.conf', $FP . "[other]\npm.max_children = 5\n"); $fp2 = $fconf();
$st = bh_wl_apply($wc('many-clients'), $W, true);
ok($st['status'] === 'partial' && $fconf() === $fp2 && strpos($nconf(), 'streams 16;') !== false && $st['fpm']['state'] === 'differs' && bh_wl_summary($wc('many-clients'))[0] === 'watch', 'two pm.max_children lines: the worker limit is left alone, the stream limit applies, and that is said');
/* not running yet (boot) */
$wlReset(); put('/var/run/nginx.pid', "99999\n");
$st = bh_wl_apply($wc('household'), $W, true);
ok($st['status'] === 'waiting' && $nconf() === $NG && $calls() === [] && bh_wl_summary($wc('household'))[2] === false, 'the web server does not run yet: nothing is written, Bulkhead waits for the next scan');
put('/var/run/nginx.pid', "300\n");
ok(bh_wl_apply($wc('household'), $W + 30)['status'] === 'applied', 'once it runs, the next scan applies');
/* a custom 128 writes no line */
$wlReset();
$st = bh_wl_apply($wc('custom', 128, 60), $W, true);
ok($st['status'] === 'applied' && $nconf() === $NG && $st['nginx']['state'] === 'stock' && strpos($fconf(), 'pm.max_children = 60') !== false && !in_array('rc.nginx reload', $calls(), true), 'custom with 128 streams: no line is written and nginx is not reloaded; the worker number applies');
bh_wl_restore();
/* leave the fake server as the pages test expects it */
$wlReset(); @unlink("$R/calls.log");
foreach (glob("$R/proc/4[0-9][0-9][0-9]") as $d) { @unlink("$d/exe"); @unlink("$d/stat"); @rmdir($d); }
@unlink("$R/next-pid");
put('/etc/php-fpm.d/www.conf', "[www]\n;             pm.max_children      - the maximum number of children\npm = ondemand\npm.max_children = 50\n");
bh_wl_confirm_s(10.0);
echo "$n checks, $fail failed\n";
exit($fail ? 1 : 0);
