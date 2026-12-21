<?php
/* Bulkhead core: paths, settings, the process and cgroup readers, the apply/restore of caps and protection, the
 * sampler, peaks, recommendations and assessments. Used by the daemon (usr/local/sbin/bulkheadd), the CLI
 * (usr/local/bin/bulkhead) and the pages. BH_ROOT prefixes every path, for the tests.
 *
 * Safety model: every feature has a mode, off / observe / enforce. Observe computes the same plan as enforce and
 * writes nothing. Every value Bulkhead writes (cgroup files, oom_score_adj) is recorded with the value it replaced
 * in originals.json, and restore puts back exactly those, only where the value is still the one Bulkhead set. */
const BH_PLUGIN = 'unraid-bulkhead';
const BH_MODES = ['off', 'observe', 'enforce'];
const BH_MiB = 1048576;
const BH_GiB = 1073741824;
const BH_PROTECT_GROUP = 'bulkhead-protected';
const BH_PLUGIN_GROUP = 'bulkhead-plugins';
/* processes Bulkhead never moves, caps or lets its killer choose: the array, Docker/VM plumbing, the management plane */
const BH_NEVER = ['init', 'sshd', 'emhttpd', 'emhttp', 'nginx', 'php-fpm', 'rsyslogd', 'shfs', 'mover', 'move', 'dockerd',
  'containerd', 'containerd-shim', 'docker-proxy', 'libvirtd', 'virtlogd', 'bulkheadd', 'bulkhead-oomd', 'udevd',
  'elogind-daemon', 'agetty', 'crond', 'acpid', 'smbd', 'nmbd', 'winbindd', 'wsdd2', 'avahi-daemon', 'rpcbind', 'rpc.mountd',
  'rpc.statd', 'ntpd', 'chronyd', 'dhcpcd', 'unraid-api', 'atd', 'inetd', 'mdcmd', 'emcmd'];
/* Identities are exact: the executable (readlink /proc/PID/exe) and, for scripts, argv entries, never a substring and
 * never a name alone, because a program picks its own name and command line. They count only for a host process
 * (bh_host_root): uid 0, the mount namespace of pid 1 (a container sees its own /usr/sbin/nginx), the root cgroup or a
 * Bulkhead group. Paths measured on 7.3.6 (two servers) and 7.4.0 (a test VM), 2026-12-13. */
const BH_IDENT = [
  'sshd' => [['/usr/sbin/sshd', []]],
  'emhttpd' => [['/usr/libexec/unraid/emhttpd', []], ['/usr/local/sbin/emhttpd', []]],
  /* the daemons only (started by init, ppid 1), not their workers: a worker pile-up must stay killable, and the
   * master starts new workers on demand. Measured on a test VM 2026-12-14. */
  'nginx' => [['/usr/sbin/nginx', [], 1]],
  'php-fpm' => [['/usr/sbin/php-fpm', [], 1]],
  'rsyslogd' => [['/usr/sbin/rsyslogd', []]],
  /* node rewrites its title: on 7.3.6 and 7.4.0 the API's argv is one string, its comm "node /usr/local" */
  'unraid-api' => [['/usr/local/bin/node', [0 => 'node /usr/local/unraid-api/dist/main.js']], ['/usr/local/bin/node', [1 => '/usr/local/unraid-api/dist/main.js']]],
  'bulkhead' => [['/usr/bin/php', [1 => '/usr/local/sbin/bulkheadd']], ['/usr/local/sbin/bulkhead-oomd', []], ['/usr/local/sbin/bulkhead-procread', []]],
];
/* the mover and everything it starts: a host process whose ancestor is one of these is never capped or killed.
 * Unraid runs /usr/local/sbin/mover with bash (argv[1]) and /usr/libexec/unraid/move; Mover Tuning runs
 * "mover /usr/local/emhttp/plugins/ca.mover.tuning/age_mover" (bash) and mover.php. */
const BH_MOVER_IDENT = [
  ['/bin/bash', [1 => '/usr/local/sbin/mover']], ['/bin/bash', [0 => '/usr/local/sbin/mover']],
  ['/bin/bash', [0 => 'mover', 1 => '/usr/local/emhttp/plugins/ca.mover.tuning/age_mover']],
  ['/bin/bash', [1 => '/usr/local/emhttp/plugins/ca.mover.tuning/age_mover']],
  ['/usr/bin/php', [1 => '/usr/local/emhttp/plugins/ca.mover.tuning/mover.php']],
  ['/usr/libexec/unraid/move', []],
];
/* web servers whose workers the early OOM killer judges together, as one pool under their master (BH_IDENT entries):
 * fifty php-fpm workers of 200 MiB are one cause, though each alone is smaller than any bystander */
const BH_POOL_IDENT = [['/usr/sbin/php-fpm', [], 1], ['/usr/sbin/nginx', [], 1]];
/* host system programs the early OOM killer never picks (same host-process rule); nginx and php-fpm are in BH_IDENT
 * as masters only */
const BH_NEVER_EXE = ['/sbin/init', '/usr/sbin/sshd', '/usr/libexec/unraid/emhttpd', '/usr/local/sbin/emhttpd', '/usr/sbin/rsyslogd', '/usr/libexec/unraid/shfs', '/usr/libexec/unraid/move', '/usr/bin/dockerd',
  '/usr/bin/containerd', '/usr/bin/containerd-shim-runc-v2', '/usr/bin/docker-proxy', '/usr/sbin/libvirtd', '/usr/sbin/virtlogd',
  '/sbin/udevd', '/lib64/elogind/elogind', '/sbin/agetty', '/usr/sbin/crond', '/usr/sbin/acpid', '/usr/sbin/smbd', '/usr/sbin/nmbd',
  '/usr/sbin/winbindd', '/usr/sbin/wsdd2', '/usr/sbin/rpc.mountd', '/sbin/dhcpcd', '/usr/sbin/atd', '/usr/sbin/inetd'];
const BH_INTERPRETERS = ['php', 'php-cli', 'python', 'python2', 'python3', 'perl', 'bash', 'sh', 'node', 'ruby', 'lua'];
const BH_TIMELINE_KEEP = 7 * 86400;
const BH_DETAIL_KEEP = 2 * 86400;
const BH_KILL_FILES_KEEP = 200;

/* Unraid's PHP CLI has no date.timezone (UTC); the server's zone is the one in Settings, Date and Time */
if (!ini_get('date.timezone')) {
  $bh_tz = @readlink('/etc/localtime');
  if (is_string($bh_tz) && preg_match('#zoneinfo/(.+)$#', $bh_tz, $bh_m) === 1 && in_array($bh_m[1], timezone_identifiers_list(), true)) date_default_timezone_set($bh_m[1]);
  unset($bh_tz, $bh_m);
}

/* ---------- paths and small helpers ---------- */
function bh_root(): string { return rtrim((string)getenv('BH_ROOT'), '/'); }
function bh_p(string $abs): string { return bh_root() . $abs; }
function bh_flash(string $f = ''): string { return bh_p('/boot/config/plugins/' . BH_PLUGIN . ($f !== '' ? "/$f" : '')); }
function bh_state(string $f = ''): string { return bh_p('/var/lib/' . BH_PLUGIN . ($f !== '' ? "/$f" : '')); }
function bh_run(string $f = ''): string { return bh_p('/var/run/' . BH_PLUGIN . ($f !== '' ? "/$f" : '')); }
function bh_cg(string $rel = ''): string { return bh_p('/sys/fs/cgroup' . ($rel !== '' ? '/' . ltrim($rel, '/') : '')); }
function bh_proc(string $rel = ''): string { return bh_p('/proc' . ($rel !== '' ? "/$rel" : '')); }

function bh_read(string $f, int $max = 1048576): ?string {
  $h = @fopen($f, 'r');
  if ($h === false) return null;
  $s = @stream_get_contents($h, $max);   // grows as it reads; fread would allocate $max bytes at once
  fclose($h);
  return $s === false ? null : $s;
}

function bh_write_atomic(string $f, string $data): bool {
  if (!is_dir(dirname($f)) && !@mkdir(dirname($f), 0755, true) && !is_dir(dirname($f))) return false;
  $tmp = "$f.tmp." . getmypid();
  if (@file_put_contents($tmp, $data) !== strlen($data)) { @unlink($tmp); return false; }
  if (@rename($tmp, $f)) return true;
  @unlink($tmp);
  return false;
}

function bh_read_json(string $f, int $max = 16000000): ?array {
  if (!is_file($f) || (int)@filesize($f) > $max) return null;
  $d = json_decode((string)bh_read($f, $max), true);
  return is_array($d) ? $d : null;
}

function bh_write_json(string $f, array $d): bool {
  $j = json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
  return $j !== false && bh_write_atomic($f, $j . "\n");
}

/* A kernel interface file: one write(2) of the whole value; the answer is [ok, error text]. */
function bh_write_sys(string $f, string $value): array {
  $h = @fopen($f, 'w');
  if ($h === false) return [false, 'cannot open ' . $f];
  $n = @fwrite($h, $value);
  $ok = @fclose($h) && $n === strlen($value);
  if (!$ok) { $e = error_get_last(); return [false, 'write refused: ' . ($e['message'] ?? 'unknown')]; }
  return [true, ''];
}

function bh_log(string $msg): void {
  $line = '[bulkhead] ' . date('Y-m-d H:i:s') . " $msg\n";
  if (@file_put_contents(bh_p('/var/log/bulkhead.log'), $line, FILE_APPEND) === false) fwrite(STDERR, $line);
}

/* one line in the system log, for every change Bulkhead makes to the system (never per scan) */
function bh_syslog(string $msg): void {
  bh_log($msg);
  if (bh_root() === '' && function_exists('syslog')) { openlog('bulkhead', LOG_PID, LOG_DAEMON); syslog(LOG_NOTICE, $msg); closelog(); }
}

/* sizes: 512M, 2G, 1.5G, 24GiB, 1073741824; binary units */
function bh_parse_size(string $s): ?int {
  if (preg_match('/^\s*(\d+(?:\.\d+)?)\s*([KMGT]?)(?:i?B)?\s*$/i', $s, $m) !== 1) return null;
  $mult = ['' => 1, 'K' => 1024, 'M' => BH_MiB, 'G' => BH_GiB, 'T' => 1099511627776][strtoupper($m[2])];
  $v = (float)$m[1] * $mult;
  return $v >= 1 && $v < 9e18 ? (int)floor($v) : null;
}

function bh_fmt(?int $b): string {
  if ($b === null) return '-';
  if ($b < 0) return '-' . bh_fmt(-$b);
  if ($b >= BH_GiB) return sprintf('%.1f GiB', $b / BH_GiB);
  if ($b >= BH_MiB) return sprintf('%d MiB', (int)round($b / BH_MiB));
  if ($b >= 1024) return sprintf('%d KiB', (int)round($b / 1024));
  return "$b B";
}

/* a value Unraid's own fields and the cgroup files accept: whole MiB */
function bh_fmt_cfg(int $b): string {
  return $b % BH_GiB === 0 ? ($b / BH_GiB) . 'G' : (int)ceil($b / BH_MiB) . 'M';
}

function bh_round_up(int $b, int $step): int { return (int)(ceil($b / $step) * $step); }

/* ---------- settings ---------- */
/* key => [default, type, label]. Types: mode, size, size_or_empty, docker_cap, int:lo:hi, float:lo:hi, yesno, commlist, patterns, enum:a,b,c */
function bh_schema(): array {
  return [
    'DOCKER_CAP_MODE' => ['observe', 'mode'],
    'DOCKER_CAP' => ['auto', 'docker_cap'],
    'CONTAINER_CAP_MODE' => ['observe', 'mode'],
    'CONTAINER_DEFAULT_CAP' => ['', 'size_or_empty'],
    'PLUGIN_CAP_MODE' => ['observe', 'mode'],
    'PLUGIN_DEFAULT_CAP' => ['2G', 'size'],
    'PLUGIN_PATTERNS' => ['', 'patterns'],
    'PROTECT_MODE' => ['observe', 'mode'],
    'PROTECT_RESERVE' => ['512M', 'size'],
    'OOM_MODE' => ['observe', 'mode'],
    'OOM_MIN_PCT' => ['5', 'int:1:50'],
    'OOM_MIN_MB' => ['1536', 'int:64:1048576'],
    'OOM_SUSTAIN' => ['10', 'int:0:600'],
    'OOM_MIN_VICTIM_MB' => ['256', 'int:0:1048576'],
    'OOM_PROTECT_EXTRA' => ['', 'commlist'],
    'PROTECT_VMS' => ['yes', 'yesno'],
    'NOTIFY' => ['yes', 'yesno'],
    'SCAN_INTERVAL' => ['30', 'int:10:3600'],
    'SAMPLE_INTERVAL' => ['60', 'int:10:3600'],
    'FLASH_INTERVAL' => ['60', 'int:60:1440'],
    'RECOMMEND_FACTOR' => ['1.5', 'float:1.1:5'],
    'WEBGUI_LIMITS' => ['off', 'enum:off,one-browser,household,small-server,many-clients,remote,custom'],
    'WEBGUI_STREAMS' => ['128', 'int:8:128'],
    'WEBGUI_WORKERS' => ['50', 'int:20:200'],
  ];
}

/* The normalised value, or null when it is not valid for the key. */
function bh_validate(string $key, string $v): ?string {
  $s = bh_schema()[$key] ?? null;
  if ($s === null) return null;
  $v = trim($v);
  $t = explode(':', $s[1]);
  switch ($t[0]) {
    case 'mode': return in_array($v, BH_MODES, true) ? $v : null;
    case 'yesno': return in_array($v, ['yes', 'no'], true) ? $v : null;
    case 'enum': return in_array($v, explode(',', $t[1]), true) ? $v : null;
    case 'int':
      if (preg_match('/^\d{1,8}$/', $v) !== 1) return null;
      $n = (int)$v;
      return $n >= (int)$t[1] && $n <= (int)$t[2] ? (string)$n : null;
    case 'float':
      if (preg_match('/^\d{1,3}(\.\d{1,2})?$/', $v) !== 1) return null;
      return (float)$v >= (float)$t[1] && (float)$v <= (float)$t[2] ? $v : null;
    case 'size':
      $b = bh_parse_size($v);
      return $b !== null && $b >= 64 * BH_MiB && $b <= 1024 * BH_GiB ? bh_fmt_cfg($b) : null;
    case 'size_or_empty':
      if ($v === '') return '';
      return bh_validate_size_value($v);
    case 'docker_cap':
      if (strtolower($v) === 'auto') return 'auto';
      if (preg_match('/^(\d{1,2})%$/', $v, $m) === 1) return (int)$m[1] >= 10 && (int)$m[1] <= 95 ? ((int)$m[1]) . '%' : null;
      return bh_validate_size_value($v);
    case 'commlist':
      if ($v === '') return '';
      $parts = array_values(array_filter(array_map('trim', explode(',', $v)), fn($x) => $x !== ''));
      foreach ($parts as $p) if (preg_match('/^[A-Za-z0-9._:+-]{1,15}$/', $p) !== 1) return null;
      return count($parts) <= 32 ? implode(',', $parts) : null;
    case 'patterns':
      if ($v === '') return '';
      if (strlen($v) > 2000 || preg_match('/["\x00-\x1f\x7f]/', $v) === 1) return null;
      $out = [];
      foreach (preg_split('/\s*;\s*/', $v) as $item) {
        if ($item === '') continue;
        if (preg_match('/^([A-Za-z0-9._-]{1,64})=(.{1,200})$/', $item, $m) !== 1) return null;
        if (@preg_match('~' . str_replace('~', '\~', $m[2]) . '~', '') === false) return null;
        $out[] = "$m[1]=$m[2]";
      }
      return implode(';', $out);
  }
  return null;
}

/* what a value of this key must be, for the message that refuses one; '' where the type has no short rule */
function bh_validate_why(string $key): string {
  $t = explode(':', bh_schema()[$key][1] ?? '');
  switch ($t[0]) {
    case 'int': return "a whole number from $t[1] to $t[2]";
    case 'float': return "a number from $t[1] to $t[2]";
    case 'mode': return 'one of ' . implode(', ', BH_MODES);
    case 'yesno': return 'yes or no';
    case 'enum': return 'one of ' . str_replace(',', ', ', $t[1]);
  }
  return '';
}

function bh_validate_size_value(string $v): ?string {
  $b = bh_parse_size($v);
  return $b !== null && $b >= 128 * BH_MiB && $b <= 1024 * BH_GiB ? bh_fmt_cfg($b) : null;
}

/* Settings from the flash drive, never sourced: KEY="value" lines, known keys only, each checked. Returns [values, errors]. */
function bh_config(): array {
  $out = [];
  foreach (bh_schema() as $k => $s) $out[$k] = $s[0];
  $err = [];
  $txt = bh_read(bh_flash('bulkhead.cfg'), 65536);
  if ($txt === null) return [$out, $err];
  foreach (preg_split('/\r?\n/', $txt) as $n => $line) {
    if (trim($line) === '' || $line[0] === '#') continue;
    /* only PHP reads this file (no shell sources it), so a value may hold \ and $ (regex patterns); every value is
       still checked by bh_validate, which refuses quotes and control characters */
    if (preg_match('/^([A-Z_]{1,40})="([^"\\x00-\\x1f]*)"$/', $line, $m) !== 1) { $err[] = 'line ' . ($n + 1) . ' is not KEY="value"'; continue; }
    if (!isset($out[$m[1]])) { $err[] = "unknown key $m[1]"; continue; }
    $v = bh_validate($m[1], $m[2]);
    if ($v === null) { $err[] = "$m[1]=\"$m[2]\" is not valid, the default " . $out[$m[1]] . ' is used'; continue; }
    $out[$m[1]] = $v;
  }
  return [$out, $err];
}

function bh_config_write(array $values): bool {
  $lines = ["# Bulkhead settings. Written by the Settings tab; every value is checked on save and on read."];
  foreach (bh_schema() as $k => $s) {
    $v = array_key_exists($k, $values) ? bh_validate($k, (string)$values[$k]) : $s[0];
    if ($v === null) return false;
    $lines[] = "$k=\"$v\"";
  }
  return bh_write_atomic(bh_flash('bulkhead.cfg'), implode("\n", $lines) . "\n");
}

/* per-container and per-plugin caps chosen on the Caps tab: {"containers": {name: "4G"}, "plugins": {name: "512M"}} */
function bh_caps(): array {
  $d = bh_read_json(bh_flash('caps.json'), 1000000) ?? [];
  $out = ['containers' => [], 'plugins' => []];
  foreach (['containers', 'plugins'] as $kind) {
    foreach ((array)($d[$kind] ?? []) as $name => $v) {
      if (!is_string($name) || preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/', $name) !== 1 || !is_string($v)) continue;
      $ok = bh_validate_size_value($v);
      if ($ok !== null) $out[$kind][$name] = $ok;
    }
  }
  return $out;
}

function bh_caps_write(array $caps): bool { return bh_write_json(bh_flash('caps.json'), $caps); }

/* ---------- memory and processes ---------- */
function bh_meminfo(): array {
  $m = [];
  foreach (explode("\n", (string)bh_read(bh_proc('meminfo'))) as $l) {
    if (preg_match('/^(\w+(?:\(\w+\))?):\s+(\d+)/', $l, $x) === 1) $m[$x[1]] = (int)$x[2] * 1024;
  }
  $m['ARC'] = 0; $m['ARC_reclaimable'] = 0;
  $arc = bh_read(bh_proc('spl/kstat/zfs/arcstats'));
  if ($arc !== null && preg_match('/^size\s+\d+\s+(\d+)/m', $arc, $s) === 1) {
    $m['ARC'] = (int)$s[1];
    if (preg_match('/^c_min\s+\d+\s+(\d+)/m', $arc, $c) === 1) $m['ARC_reclaimable'] = max(0, (int)$s[1] - (int)$c[1]);
  }
  $m['available'] = ($m['MemAvailable'] ?? 0) + $m['ARC_reclaimable'];
  return $m;
}

function bh_psi(): ?array {
  $t = bh_read(bh_proc('pressure/memory'));
  if ($t === null) return null;
  $o = [];
  foreach (['some', 'full'] as $k) if (preg_match("/^$k avg10=([\d.]+) avg60=([\d.]+)/m", $t, $m) === 1) $o[$k] = [(float)$m[1], (float)$m[2]];
  return $o;
}

/* ---------- /proc files whose read can block ---------- */
/* /proc/PID/cmdline and /proc/PID/smaps_rollup wait for the lock on the process's memory map. A process stuck in the
 * kernel can hold that lock for good; the read then never returns and only SIGKILL ends the reader (ps and pgrep hang
 * on the same file). So Bulkhead's PHP code never opens these two files: bulkhead-procread (the same program as
 * bulkhead-oomd under its own file name, so that "every process of the killer's program file" never means the reader;
 * started with --proc-reader) reads them with a
 * limit of 1 s per read, and this function waits at most BH_READER_WAIT s for its answer, then kills the reader.
 * Returns [status, data]: 'ok'; 'gone' (no such process, or not readable); 'timeout' (the read did not return in
 * time); 'nohelper' (the reader cannot be started; tried again after 30 s). After 'timeout' and 'nohelper' the content
 * is unknown, never "empty". $close ends the reader (and the 30 s wait). */
const BH_READER_WAIT = 3.0;
/* reads one scan may wait for (1 s each): 3 keeps a scan with any number of stuck processes under about 3 s of
   waiting, well inside the shortest scan interval, and still names the first stuck ones */
const BH_SCAN_TIMEOUTS = 3;
function bh_slow_read(int $pid, string $kind, bool $close = false): array {
  static $h = null, $pipes = [], $buf = '', $retry = 0;
  $end = function (bool $kill) use (&$h, &$pipes, &$buf): void {
    foreach ($pipes as $p) if (is_resource($p)) @fclose($p);
    if (is_resource($h)) { if ($kill) @proc_terminate($h, 9); @proc_close($h); }
    $h = null; $pipes = []; $buf = '';
  };
  if ($close) { $end(false); $retry = 0; return ['gone', '']; }
  $k = ['cmdline' => 'c', 'smaps_rollup' => 's'][$kind] ?? null;
  if ($k === null || $pid < 1) return ['gone', ''];
  if ($h !== null && !proc_get_status($h)['running']) $end(false);
  if ($h === null) {
    if (time() < $retry) return ['nohelper', ''];
    $bin = bh_p('/usr/local/sbin/bulkhead-procread');
    $buf = '';
    $h = is_executable($bin) ? @proc_open([$bin, '--proc-reader', '--proc-root', bh_proc()], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes) : false;
    if (!is_resource($h)) { $h = null; $pipes = []; $retry = time() + 30; return ['nohelper', '']; }
    stream_set_blocking($pipes[1], false);
  }
  $req = "$pid $k\n";
  if (@fwrite($pipes[0], $req) !== strlen($req) || !@fflush($pipes[0])) { $end(true); return ['timeout', '']; }
  $deadline = microtime(true) + BH_READER_WAIT;
  $need = null;
  for (;;) {
    if ($need === null && ($nl = strpos($buf, "\n")) !== false) {
      $head = substr($buf, 0, $nl);
      $buf = (string)substr($buf, $nl + 1);
      if ($head === 'TIMEOUT') return ['timeout', ''];
      if ($head === 'ERR') return ['gone', ''];
      if (preg_match('/^OK (\d{1,5})$/', $head, $m) !== 1) break;
      $need = (int)$m[1];
    }
    if ($need !== null && strlen($buf) >= $need) {
      $data = substr($buf, 0, $need);
      $buf = (string)substr($buf, $need);
      return ['ok', $data];
    }
    $left = $deadline - microtime(true);
    if ($left <= 0) break;
    $r = [$pipes[1]]; $w = null; $e = null;
    $n = @stream_select($r, $w, $e, (int)$left, (int)(($left - (int)$left) * 1000000));
    if ($n === false) { usleep(2000); continue; }   // a signal arrived: wait again until the deadline
    if ($n === 0) continue;
    $c = @fread($pipes[1], 16384);
    if ($c === false || ($c === '' && feof($pipes[1]))) break;
    $buf .= $c;
  }
  $end(true);   // no answer, the reader ended, or an answer that is not one: the next read starts a new reader
  return ['timeout', ''];
}

/* Every user process: pid, ppid, comm, start (clock ticks), rss (bytes), cgroup path, argv (never stored or shown), exe.
 * The command line comes through bh_slow_read and may not answer ('timeout'), or the reader is missing ('nohelper').
 * Then:
 *   - argv_kept (that word): the command line read in an earlier scan of the SAME process (pid and start time, field
 *     22 of /proc/PID/stat) is used, so a process keeps the role, exemption and plugin it had. A reused pid has a
 *     later start time and inherits nothing.
 *   - noargv (that word): it was never read. bh_unknown() is true and nothing is done with the process in either
 *     direction: no role or plugin from arguments, not moved between cgroups, not counted in a group (bh_apply,
 *     bh_plugin_of, bh_never_tree). What needs no command line (program file, parent, uid, namespace) works as always.
 * One scan waits for at most BH_SCAN_TIMEOUTS reads; the processes left unread for that reason are read first in the
 * next scan. */
/* command lines remembered between scans, in the daemon's memory only. A server runs some hundreds to a few thousand
   processes; 4096 covers that, and with the 4096 bytes per entry the worst case is 16 MiB. Past the cap a process is
   not remembered (and is "never read" if it stops answering). Entries of processes that are gone are dropped at every
   scan. */
const BH_ARGV_CACHE = 4096;
function &bh_scan_memory(): array {
  static $m = ['argv' => [], 'skipped' => [], 'unk' => []];
  return $m;
}
/* A never-read process is "unknown" (nothing is done with it) for BH_UNKNOWN_SCANS scans in a row, then it is handled
   like any process whose command line is empty: by program file, parent, uid and cgroup, with no role, exemption or
   plugin that needs an argument. 3: one scan can fall into a lock a healthy process holds for a moment; scans are at
   least 10 s apart (SCAN_INTERVAL minimum), so three in a row span 20 s or more, and a process unread that long is
   the stuck kind, which does not come back on its own. Being unreadable buys that time, not a standing exemption. */
const BH_UNKNOWN_SCANS = 3;
function bh_unknown(array $p): bool { return ($p['noargv'] ?? '') !== '' && empty($p['noargv_old']); }
function bh_procs(): array {
  $mem = &bh_scan_memory();
  $out = [];
  $page = 4096;
  foreach (@scandir(bh_proc()) ?: [] as $d) {
    if (!ctype_digit($d)) continue;
    $st = bh_read(bh_proc("$d/stat"), 4096);
    if ($st === null || ($l = strpos($st, '(')) === false || ($r = strrpos($st, ')')) === false) continue;
    $f = explode(' ', substr($st, $r + 2));
    if (count($f) < 22) continue;
    $flags = (int)$f[6];
    if ($flags & 0x00200000) continue;   // kernel thread
    $cg = '';
    if (preg_match('/^0::(\S*)/m', (string)bh_read(bh_proc("$d/cgroup"), 4096), $m) === 1) $cg = $m[1];
    $exe = @readlink(bh_proc("$d/exe"));
    if (is_string($exe) && substr($exe, -10) === ' (deleted)') $exe = substr($exe, 0, -10);   // binary replaced by an update
    $uid = preg_match('/^Uid:\s+(\d+)\s+(\d+)/m', (string)bh_read(bh_proc("$d/status"), 8192), $um) === 1 ? [(int)$um[1], (int)$um[2]] : [-1, -1];
    $mnt = @readlink(bh_proc("$d/ns/mnt"));
    $out[(int)$d] = [
      'pid' => (int)$d, 'ppid' => (int)$f[1], 'comm' => substr($st, $l + 1, $r - $l - 1), 'start' => $f[19],
      'rss' => (int)$f[21] * $page, 'cg' => $cg === '' ? '/' : $cg, 'argv' => [], 'exe' => $exe === false ? '' : $exe,
      'uid' => $uid, 'mnt' => $mnt === false ? '' : $mnt, 'noargv' => '', 'argv_kept' => '',
    ];
  }
  /* the command lines, after the start times: an answer is never filed under a later process with the same pid.
     First the processes the last scan had no time for, so that the same ones are not left out scan after scan. */
  $order = [];
  foreach ($out as $pid => $p) if (($mem['skipped'][$pid] ?? null) === $p['start']) $order[] = $pid;
  foreach ($out as $pid => $p) if (($mem['skipped'][$pid] ?? null) !== $p['start']) $order[] = $pid;
  $waited = 0;
  $keep = $skipped = $unk = [];
  foreach ($order as $pid) {
    $start = $out[$pid]['start'];
    if ($waited >= BH_SCAN_TIMEOUTS) { [$how, $cmd] = ['timeout', '']; $skipped[$pid] = $start; }
    else {
      $t0 = microtime(true);
      [$how, $cmd] = bh_slow_read($pid, 'cmdline');
      /* only a read that really waited counts: a pid the reader already knows as stuck is refused at once, for free */
      if ($how === 'timeout' && microtime(true) - $t0 >= 0.5) $waited++;
    }
    if ($how === 'ok') {
      if (strlen($cmd) <= 4096 && count($keep) < BH_ARGV_CACHE) $keep[$pid] = [$start, $cmd];
    } elseif ($how === 'timeout' || $how === 'nohelper') {
      $c = $mem['argv'][$pid] ?? null;
      if ($c !== null && $c[0] === $start) { $cmd = $c[1]; $keep[$pid] = $c; $out[$pid]['argv_kept'] = $how; }
      else {
        $out[$pid]['noargv'] = $how;
        $u = $mem['unk'][$pid] ?? null;
        $unk[$pid] = $u !== null && $u[0] === $start ? [$start, $u[1] + 1] : [$start, 1];   // same pid, other start: counted from 1
        if ($unk[$pid][1] >= BH_UNKNOWN_SCANS) $out[$pid]['noargv_old'] = true;
      }
    }
    $out[$pid]['argv'] = $cmd === '' ? [] : explode("\0", rtrim($cmd, "\0"));
  }
  $mem['argv'] = $keep;   // only processes seen in this scan: the gone are dropped here
  $mem['skipped'] = $skipped;
  $mem['unk'] = $unk;   // only processes unread in this scan: one answer, or the process ending, starts the count over
  return $out;
}

function bh_key(array $p): string { return $p['pid'] . ':' . $p['start']; }

/* the role a process has in the protected set, or null */
/* uid 0 (real and effective), pid 1's mount namespace, the root cgroup or a Bulkhead group: a host system process, not
 * a container's (a container's own /usr/sbin/nginx has the same path) and not a login session */
function bh_host_root(array $p): bool {
  static $init = null;
  if ($init === null) $init = (string)@readlink(bh_proc('1/ns/mnt'));
  if ($init === '' || ($p['mnt'] ?? '') !== $init || ($p['uid'] ?? [-1, -1]) !== [0, 0]) return false;
  return $p['cg'] === '/' || strncmp($p['cg'], '/bulkhead-', 10) === 0;
}

/* the executable and the listed argv entries are exactly those of one identity; a third entry is the parent pid it
 * must have (1: the daemon started by init, not a worker it forked) */
function bh_ident_match(array $p, array $ids): bool {
  foreach ($ids as $id) {
    if ($p['exe'] !== $id[0]) continue;
    if (isset($id[2]) && $p['ppid'] !== $id[2]) continue;
    $ok = true;
    foreach ($id[1] as $i => $v) if (($p['argv'][$i] ?? null) !== $v) $ok = false;
    if ($ok) return true;
  }
  return false;
}

/* $procs (pid => proc) lets an nginx worker count: the same program, forked by the protected nginx master. It is the
 * GUI's front door, long-lived and small (one on each server measured, about 25 MiB), so it joins the group with its
 * master; Bulkhead's OOM killer still judges it with its pool (BH_POOL_IDENT). */
function bh_protect_role(array $p, array $procs = []): ?string {
  if (!bh_host_root($p)) return null;
  if (bh_ident_match($p, BH_IDENT['sshd'])) return $p['ppid'] === 1 ? 'sshd' : null;   // the listener, not the sessions
  foreach (['emhttpd', 'nginx', 'php-fpm', 'rsyslogd', 'unraid-api'] as $r) if (bh_ident_match($p, BH_IDENT[$r])) return $r;
  $m = $procs[$p['ppid']] ?? null;
  if ($m !== null && $p['exe'] === '/usr/sbin/nginx' && bh_protect_role($m) === 'nginx') return 'nginx';
  return null;
}

/* Roles that live in the protected group. Not php-fpm: a process forked in a group is born there and the memory it
 * takes stays charged to that group even after a move, so with the php-fpm master inside, a pile-up of up to 50 workers
 * filled the group's protected memory (2.7 GiB charged on a test VM). Its master is still
 * protected from the early OOM killer, and its workers are judged by it as one pool. nginx keeps its long-lived workers
 * (see bh_protect_role). */
function bh_group_role(string $role): bool { return $role !== 'php-fpm'; }

/* The web GUI's PHP worker pool. The workers of the host php-fpm master against pm.max_children of its pool
 * config: when all are busy the GUI stalls (nginx answers 504 to its auth requests), which is what Unraid logs as
 * "server reached max_children setting". Read only; the syslog line itself is Lookout's (rule php-fpm-max-children). */
function bh_php_fpm_pool(array $procs): ?array {
  $master = null;
  foreach ($procs as $p) if (bh_protect_role($p) === 'php-fpm') { $master = $p['pid']; break; }
  if ($master === null) return null;
  $n = 0; $rss = 0;
  foreach ($procs as $p) if ($p['ppid'] === $master && $p['exe'] === '/usr/sbin/php-fpm' && bh_host_root($p)) { $n++; $rss += $p['rss']; }
  $max = preg_match('/^\s*pm\.max_children\s*=\s*(\d+)\s*$/m', (string)bh_read(bh_p('/etc/php-fpm.d/www.conf'), 262144), $m) ? (int)$m[1] : 0;
  return ['workers' => $n, 'max' => $max, 'rss' => $rss];
}
/* ---------- Web GUI workers: the php-fpm pool that answers every web GUI request ---------- */
/* Sampled by the daemon every BH_WEBGUI_EVERY s into webgui.json (RAM, per boot). Nothing here asks php-fpm itself:
 * when every worker is busy a status request would wait in the same queue. Sources: /proc (stat, exe), the pool's
 * config file, `ss -xl` for the listen queue, /var/log/syslog* for php-fpm's own line, and smaps_rollup through cat
 * under a time limit. "held" = requests waited on every sample for BH_WEBGUI_HELD s or longer; anything shorter is a burst. */
const BH_WEBGUI_EVERY = 5;
const BH_WEBGUI_HELD = 60;
const BH_WEBGUI_PASS = 4.0;   // seconds one memory pass may take in all: under the 5 s between samples, so no sample is skipped for it
const BH_WEBGUI_READ = 1.0;   // seconds one read of a worker's smaps_rollup may take; a healthy read takes milliseconds
const BH_FPM_EXE = '/usr/sbin/php-fpm';
const BH_FPM_CONF = '/etc/php-fpm.d/www.conf';

/* Run a program with a time limit; stdout, or null when it cannot start, fails, or does not finish in time (then it is killed). */
/* A program that did not finish is sent SIGKILL and NOT waited for: a read stuck inside the kernel may not die, and a
   wait for it would hang the caller. Its handle is kept and looked at without waiting on later calls; with
   BH_EXEC_PARKED of them still alive no further program is started (null), so stuck ones cannot pile up without bound:
   8 covers the three reads one memory pass may lose plus one stuck ss over two passes. */
const BH_EXEC_PARKED = 8;
function bh_exec_timed(array $argv, float $sec, int $max = 1048576): ?string {
  static $parked = [];
  foreach ($parked as $i => $h) if (!proc_get_status($h)['running']) { proc_close($h); unset($parked[$i]); }   // ended: proc_close returns at once
  if (count($parked) >= BH_EXEC_PARKED) return null;
  $p = @proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
  if (!is_resource($p)) return null;
  stream_set_blocking($pipes[1], false);
  $out = ''; $deadline = microtime(true) + $sec; $eof = false;
  while (!$eof && strlen($out) < $max) {
    $left = $deadline - microtime(true);
    if ($left <= 0) break;
    $r = [$pipes[1]]; $w = null; $e = null;
    $n = @stream_select($r, $w, $e, (int)$left, (int)(($left - (int)$left) * 1000000));
    if ($n === false) { usleep(2000); continue; }
    if ($n === 0) continue;
    $c = @fread($pipes[1], 65536);
    if ($c === false || ($c === '' && feof($pipes[1]))) $eof = true; else $out .= $c;
  }
  fclose($pipes[1]);
  if (!$eof) { @proc_terminate($p, 9); $parked[] = $p; return null; }
  return proc_close($p) === 0 ? $out : null;
}

/* [limit, socket path] from the pool's config file; limit 0 = not found */
function bh_webgui_conf(): array {
  $c = (string)bh_read(bh_p(BH_FPM_CONF), 262144);
  $max = preg_match('/^\s*pm\.max_children\s*=\s*(\d+)\s*$/m', $c, $m) === 1 ? (int)$m[1] : 0;
  $sock = preg_match('/^\s*listen\s*=\s*(\/\S+)\s*$/m', $c, $m) === 1 ? $m[1] : '/var/run/php-fpm.sock';
  return [$max, $sock];
}

/* The master (pid file, checked: program file php-fpm, parent pid 1; else found by those two facts) and its workers:
   [master pid, [worker pids]] or null when no master runs. Reads only stat and the exe link, never a command line. */
function bh_webgui_workers(): ?array {
  $ppid = [];
  foreach (@scandir(bh_proc()) ?: [] as $d) {
    if (!ctype_digit($d)) continue;
    $st = bh_read(bh_proc("$d/stat"), 4096);
    if ($st === null || ($rp = strrpos($st, ')')) === false) continue;
    $f = explode(' ', trim(substr($st, $rp + 1)));
    if (isset($f[1])) $ppid[(int)$d] = (int)$f[1];
  }
  $isFpm = fn(int $p) => @readlink(bh_proc("$p/exe")) === BH_FPM_EXE;
  $master = (int)trim((string)bh_read(bh_p('/var/run/php-fpm.pid'), 32));
  if (!($master > 1 && ($ppid[$master] ?? -1) === 1 && $isFpm($master))) {
    $master = 0;
    foreach ($ppid as $p => $pp) if ($pp === 1 && $isFpm($p)) { $master = $p; break; }
  }
  if ($master === 0) return null;
  $w = [];
  foreach ($ppid as $p => $pp) if ($pp === $master && $isFpm($p)) $w[] = $p;
  return [$master, $w];
}

/* Requests waiting for a worker: Recv-Q of the pool's listening socket. [count or null, why not] */
function bh_webgui_queue(string $sock): array {
  $ss = null;
  foreach (['/usr/sbin/ss', '/sbin/ss', '/usr/bin/ss', '/bin/ss'] as $c) if (is_executable(bh_p($c))) { $ss = bh_p($c); break; }
  if ($ss === null) return [null, 'the ss program was not found'];
  $out = bh_exec_timed([$ss, '-xl'], 3.0);
  if ($out === null) return [null, 'ss -xl failed or took longer than 3 s'];
  foreach (explode("\n", $out) as $l) {
    if (preg_match('/^u_str\s+LISTEN\s+(\d+)\s+\d+\s+(\S+)\s/', $l, $m) === 1 && $m[2] === $sock) return [(int)$m[1], ''];
  }
  return [null, "ss -xl lists no listening socket $sock"];
}

/* Count php-fpm's "server reached max_children setting" lines in /var/log/syslog and its rotated copies: everything
   once, then only what was added (file identity + offset). Only the count and the time of the last line are kept. */
function bh_webgui_logcount(array &$lg): void {
  $f = bh_p('/var/log/syslog');
  $scan = function (string $file, int $from) use (&$lg): ?int {
    $h = @fopen($file, 'r');
    if ($h === false) return null;
    if ($from > 0 && fseek($h, $from) !== 0) { fclose($h); return null; }
    $off = $from;
    while (($l = fgets($h, 16384)) !== false) {
      if (substr($l, -1) !== "\n") { if (strlen($l) < 16383) break; $off += strlen($l); continue; }   // a half-written last line waits for the next pass
      $off += strlen($l);
      if (strpos($l, 'max_children') === false || preg_match('/php-fpm\[\d+\]: .*server reached (?:pm\.)?max_children setting/', $l) !== 1) continue;
      $lg['count']++;
      $lg['last'] = preg_match('/^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)/', $l, $m) === 1 ? $m[1] : '';
    }
    fclose($h);
    return $off;
  };
  clearstatcache(true, $f);
  $st = @stat($f);
  if ($st === false) { $lg['err'] = '/var/log/syslog cannot be read'; return; }
  $lg['err'] = '';
  $rotated = array_values(array_filter(glob("$f.*") ?: [], fn($r) => preg_match('/\.\d+$/', $r) === 1));
  usort($rotated, fn($a, $b) => (int)substr(strrchr($b, '.'), 1) <=> (int)substr(strrchr($a, '.'), 1));   // oldest first
  if (($lg['ino'] ?? 0) === 0) {
    foreach ($rotated as $r) $scan($r, 0);
    $lg['skipped'] = count(glob("$f.*") ?: []) - count($rotated);   // compressed copies are not read
    $lg['off'] = 0;
  } elseif ($lg['ino'] !== $st['ino'] || $st['size'] < $lg['off']) {
    /* rotated: the rest of the old file, found by its identity, then every copy rotated after it (more than one
       rotation since the last pass, ex. after the daemon was stopped for a while), then the new file from its start */
    $found = false;
    foreach ($rotated as $r) {
      if ($found) { $scan($r, 0); continue; }
      $rs = @stat($r);
      if ($rs !== false && $rs['ino'] === $lg['ino'] && $rs['size'] >= $lg['off']) { $scan($r, $lg['off']); $found = true; }
    }
    $lg['off'] = 0;
  }
  $lg['ino'] = $st['ino'];
  $end = $scan($f, $lg['off']);
  if ($end === null) $lg['err'] = '/var/log/syslog cannot be read'; else $lg['off'] = $end;
}

/* One sample. $deep: also measure memory (PSS) and read the log (the daemon does that once a minute). */
function bh_webgui_sample(?int $now = null, bool $deep = false): array {
  $now ??= time();
  $boot = trim((string)bh_read(bh_proc('sys/kernel/random/boot_id'), 64));
  $s = bh_read_json(bh_state('webgui.json'), 1048576);
  if (!is_array($s) || ($s['v'] ?? 0) !== 1 || ($s['boot'] ?? null) !== $boot) {
    $s = ['v' => 1, 'boot' => $boot, 'since' => $now, 't' => 0, 'samples' => 0, 'peak' => 0, 'peak_t' => 0, 'at_limit' => 0,
          'queue_max' => 0, 'queue_max_t' => 0, 'wait_since' => 0, 'ep' => null, 'last_ep' => null, 'episodes' => 0, 'held_episodes' => 0,
          'pss' => null, 'pss_max_seen' => 0, 'log' => ['ino' => 0, 'off' => 0, 'count' => 0, 'last' => '', 'err' => '', 'skipped' => 0]];
    $deep = true;
  }
  $closeEp = function (int $end) use (&$s): void {
    if ($s['ep'] === null) return;
    $s['ep']['end'] = $end;
    $s['last_ep'] = $s['ep']; $s['ep'] = null;
    $s['episodes']++;
    if ($s['last_ep']['wait_s'] >= BH_WEBGUI_HELD) $s['held_episodes']++;
  };
  /* the daemon was not sampling for a while: what happened in between is unknown, so nothing continues across the gap */
  if ($s['t'] > 0 && $now - $s['t'] > 6 * BH_WEBGUI_EVERY) { $closeEp($s['t']); $s['wait_since'] = 0; }
  [$limit, $sock] = bh_webgui_conf();
  $w = bh_webgui_workers();
  $n = $w === null ? 0 : count($w[1]);
  [$q, $qerr] = $w === null ? [null, 'php-fpm is not running'] : bh_webgui_queue($sock);
  $s['t'] = $now; $s['samples']++;
  $s['limit'] = $limit; $s['sock'] = $sock; $s['master'] = $w[0] ?? 0; $s['workers'] = $n; $s['queue'] = $q; $s['queue_err'] = $qerr;
  if ($n > $s['peak']) { $s['peak'] = $n; $s['peak_t'] = $now; }
  $atLimit = $limit > 0 && $n >= $limit;
  if ($atLimit) $s['at_limit']++;
  if ($q !== null && $q > $s['queue_max']) { $s['queue_max'] = $q; $s['queue_max_t'] = $now; }
  $waiting = $q !== null && $q > 0;
  if ($waiting) { if ($s['wait_since'] === 0) $s['wait_since'] = $now; } else $s['wait_since'] = 0;
  if ($atLimit || $waiting) {
    if ($s['ep'] === null) $s['ep'] = ['start' => $now, 'end' => 0, 'reached' => false, 'wait_s' => 0, 'queue_max' => 0, 'workers_max' => 0];
    $s['ep']['last'] = $now;
    $s['ep']['reached'] = $s['ep']['reached'] || $atLimit;
    $s['ep']['workers_max'] = max($s['ep']['workers_max'], $n);
    $s['ep']['queue_max'] = max($s['ep']['queue_max'], (int)$q);
    if ($waiting) $s['ep']['wait_s'] = max($s['ep']['wait_s'], $now - $s['wait_since']);
  } else $closeEp($now);
  $s['held'] = $s['wait_since'] > 0 && $now - $s['wait_since'] >= BH_WEBGUI_HELD;
  if ($deep) {
    bh_webgui_logcount($s['log']);
    if ($w !== null && $n > 0) {
      $sum = 0; $max = 0; $got = 0; $bad = 0; $why = '';
      $until = microtime(true) + BH_WEBGUI_PASS;
      foreach (array_slice($w[1], 0, 512) as $pid) {
        if (microtime(true) >= $until) { $why = $why !== '' ? $why : 'budget'; break; }   // slow reads that each stay under the limit: the sample every 5 s comes first
        /* cat under a time limit, never a read by the daemon itself: this file can stop answering for good when the
           worker is stuck inside the kernel, and a daemon that waits for it would stop sampling */
        $file = bh_proc("$pid/smaps_rollup");
        if (!@file_exists($file)) continue;   // the worker ended since it was counted
        $txt = bh_exec_timed(['/bin/cat', '--', $file], BH_WEBGUI_READ, 65536);
        if ($txt !== null && preg_match('/^Pss:\s+(\d+) kB/m', $txt, $m) === 1) { $b = (int)$m[1] * 1024; $sum += $b; $max = max($max, $b); $got++; }
        elseif ($txt === null && @file_exists($file)) { $bad++; $why = 'timeout'; if ($bad >= 3) break; }   // a stuck pool: stop, do not wait once per worker
      }
      if ($got > 0) { $s['pss'] = ['t' => $now, 'n' => $got, 'of' => $n, 'avg' => intdiv($sum, $got), 'max' => $max, 'total' => $sum, 'unread' => $bad, 'why' => $why]; $s['pss_max_seen'] = max($s['pss_max_seen'], $max); }
      elseif ($bad > 0) $s['pss'] = ['t' => $now, 'n' => 0, 'of' => $n, 'avg' => 0, 'max' => 0, 'total' => 0, 'unread' => $bad, 'why' => $why];
    }
  }
  bh_write_json(bh_state('webgui.json'), $s);
  return $s;
}

/* worker sizes are a few MiB: one decimal below 100 MiB */
function bh_fmt1(int $b): string { return $b >= BH_MiB && $b < 100 * BH_MiB ? sprintf('%.1f MiB', $b / BH_MiB) : bh_fmt($b); }

function bh_dur(int $sec): string {
  if ($sec < 120) return "$sec s";
  if ($sec < 7200) return intdiv($sec, 60) . ' min';
  return round($sec / 3600, 1) . ' h';
}

/* The "Web GUI workers" block of the status page: rows of [label, value, source], one fact per row, each with the
   place it was read from. $fpm: fpm_get_status() of the pool when the caller runs inside php-fpm (the page does). */
function bh_webgui_view(?array $fpm = null, ?int $now = null): array {
  $now ??= time();
  $s = bh_read_json(bh_state('webgui.json'), 1048576);
  $d = fn(int $t) => date('Y-m-d H:i:s', $t);
  $rows = [];
  if (!is_array($s) || ($s['v'] ?? 0) !== 1 || ($s['boot'] ?? '') !== trim((string)bh_read(bh_proc('sys/kernel/random/boot_id'), 64)))
    return ['state' => 'nodata', 'rows' => [['Samples', 'none yet', 'The Bulkhead daemon counts the workers every ' . BH_WEBGUI_EVERY . ' s while it runs; ' . bh_state('webgui.json')]]];
  $age = $now - (int)$s['t'];
  $stale = $age > 6 * BH_WEBGUI_EVERY;
  $proc = '/proc: processes of ' . BH_FPM_EXE . ' whose parent is the php-fpm master (/var/run/php-fpm.pid)';
  $every = 'counted every ' . BH_WEBGUI_EVERY . ' s since ' . $d((int)$s['since']);
  $rows[] = ['Last sample', $stale ? bh_dur($age) . ' ago: the numbers below are old (is the Bulkhead daemon running?)' : "$age s ago", bh_state('webgui.json') . ', written by the Bulkhead daemon'];
  $limit = (int)$s['limit'];
  $rows[] = ['Limit', $limit > 0 ? "$limit workers" : 'not found', 'pm.max_children in ' . BH_FPM_CONF];
  $rows[] = ['Workers now', $s['master'] ? (string)$s['workers'] . ($limit > 0 ? " of $limit" : '') . ' (busy and idle ones)' : 'php-fpm is not running', $proc];
  $rows[] = ['Most workers seen', $s['peak'] > 0 ? $s['peak'] . ' on ' . $d((int)$s['peak_t']) : '0', "$proc, $every; a peak shorter than " . BH_WEBGUI_EVERY . ' s can be missed'];
  $rows[] = ['Samples at the limit', number_format((int)$s['at_limit']) . ' of ' . number_format((int)$s['samples']), "$proc, $every"];
  if ($fpm !== null && isset($fpm['max-children-reached'])) {
    $rows[] = ['Limit reached, counted by php-fpm', $fpm['max-children-reached'] . ' times since php-fpm started' . (isset($fpm['start-time']) ? ' (' . $d((int)$fpm['start-time']) . ')' : ''), 'fpm_get_status(): max-children-reached, asked by this page'];
  }
  $lg = $s['log'];
  $rows[] = ['Limit reached, lines in the system log', $lg['err'] !== '' ? 'not counted: ' . $lg['err'] : $lg['count'] . ($lg['count'] === 1 ? ' line' : ' lines') . ($lg['last'] !== '' ? ', last ' . $lg['last'] : ''),
             '/var/log/syslog and its rotated copies: "server reached max_children setting"; php-fpm writes one line per episode, however long it lasts' . ($lg['skipped'] > 0 ? "; {$lg['skipped']} compressed copies not read" : '')];
  $qsrc = 'ss -xl: Recv-Q of ' . $s['sock'] . ' (requests nginx handed over that no worker has taken yet)';
  $rows[] = ['Requests waiting now', $s['queue'] === null ? 'not measured: ' . $s['queue_err'] : (string)$s['queue'], $qsrc];
  $rows[] = ['Most requests waiting seen', $s['queue_max'] > 0 ? $s['queue_max'] . ' on ' . $d((int)$s['queue_max_t']) : '0', "$qsrc, $every"];
  $p = $s['pss'];
  $psrc = fn() => '/proc/PID/smaps_rollup (Pss) of ' . $p['n'] . ' of ' . $p['of'] . ' workers at ' . $d((int)$p['t']) . ', read by cat with a limit of 1 s per read';
  if ($p === null) $rows[] = ['Memory per worker', 'not measured yet (measured once a minute while workers run)', '/proc/PID/smaps_rollup (Pss)'];
  elseif ($p['n'] === 0) $rows[] = ['Memory per worker', "not measured: {$p['unread']} workers did not answer the read within 1 s", '/proc/PID/smaps_rollup (Pss) at ' . $d((int)$p['t']) . ', read by cat with a limit of 1 s per read'];
  else {
    $rows[] = ['Memory per worker', bh_fmt1($p['avg']) . ' on average, largest ' . bh_fmt1($p['max']) . ' (PSS: memory shared between workers is counted once, not once per worker)' . ($p['unread'] > 0 ? "; {$p['unread']} workers did not answer the read" : ''), $psrc()];
    $rows[] = [$p['n'] === $p['of'] ? 'Memory of all workers' : 'Memory of the measured workers', bh_fmt1($p['total']) . ($p['n'] === $p['of'] ? '' : " ({$p['n']} of {$p['of']} workers measured)"), $psrc()];
  }
  if ($s['pss_max_seen'] > 0) {
    $rows[] = ['Largest worker seen', bh_fmt1((int)$s['pss_max_seen']), '/proc/PID/smaps_rollup (Pss), measured once a minute since ' . $d((int)$s['since'])];
  }
  /* the estimate adds memory read now to the worker count of the last sample: only when that sample is current */
  if ($s['pss_max_seen'] > 0 && $stale) $rows[] = ['Highest limit the memory allows', 'not worked out: the worker count is ' . bh_dur($age) . ' old', bh_state('webgui.json')];
  elseif ($s['pss_max_seen'] > 0) {
    $os = bh_oomd_status();
    $fresh = isset($os['epoch'], $os['available_kB'], $os['threshold_kB']) && $now - (int)$os['epoch'] <= 30;
    $av = $fresh ? (int)$os['available_kB'] * 1024 : (int)(bh_meminfo()['available'] ?? 0);
    $thr = $fresh ? (int)$os['threshold_kB'] * 1024 : 0;
    $more = intdiv(max(0, $av - $thr), (int)$s['pss_max_seen']);
    $rows[] = ['Highest limit the memory allows', 'about ' . number_format((int)$s['workers'] + $more) . ' workers: ' . $s['workers'] . ' now + ' . number_format($more) . ' more = (' . bh_fmt($av) . ' available' . ($fresh ? ' - ' . bh_fmt($thr) . ' early-kill threshold' : '') . ') / ' . bh_fmt1((int)$s['pss_max_seen']) . ' per worker',
               ($fresh ? bh_state('oomd.status') . ' (available_kB, threshold_kB)' : '/proc/meminfo MemAvailable (the early OOM killer is not running, so no threshold is taken off)') . ' and the largest worker seen'];
  }
  $rule = 'held = requests waited on every ' . BH_WEBGUI_EVERY . ' s sample for ' . BH_WEBGUI_HELD . ' s or longer; shorter is a burst. From the samples above';
  $state = 'none';
  $epText = function (array $e, bool $open, string $verb = 'drained in ') use ($d, $now): string {
    $held = $e['wait_s'] >= BH_WEBGUI_HELD;
    $len = ($open ? $now : (int)$e['end']) - (int)$e['start'];
    $what = $e['reached'] ? 'the limit was reached' : 'requests waited below the limit';
    return ($held ? 'held' : 'burst') . ": $what, " . ($open ? 'going on for ' . bh_dur($len) . ' since ' . $d((int)$e['start']) : $verb . bh_dur($len) . ' on ' . $d((int)$e['start']))
      . ', most workers ' . $e['workers_max'] . ', most requests waiting ' . $e['queue_max'] . ($e['wait_s'] > 0 ? ', waiting without a break for ' . bh_dur((int)$e['wait_s']) : '');
  };
  if ($s['ep'] !== null && !$stale) {
    /* the word in the text is the episode's (held once it waited 60 s without a break); the state of the block is
       what is true now, so a pool that still sits at the limit with nothing waiting is not shown as held */
    $state = !empty($s['held']) ? 'held' : 'burst';
    $rows[] = ['Burst or held', $epText($s['ep'], true) . ($s['ep']['wait_s'] >= BH_WEBGUI_HELD && empty($s['held']) ? '; no request has been waiting that long right now' : ''), $rule];
  }
  elseif ($s['ep'] !== null) {
    $state = 'nodata';
    $rows[] = ['Burst or held', 'not known now: the last sample is ' . bh_dur($age) . ' old. Up to that sample: ' . $epText(['end' => (int)$s['t']] + $s['ep'], false, 'still going on after '), $rule];
  }
  elseif ($s['last_ep'] !== null) { $rows[] = ['Burst or held', 'now: neither. Last time: ' . $epText($s['last_ep'], false), $rule]; }
  else $rows[] = ['Burst or held', 'neither: the limit was not reached and no request waited since ' . $d((int)$s['since']), $rule];
  if ($s['episodes'] > 0) $rows[] = ['Episodes seen', $s['episodes'] . ' (' . ($s['episodes'] - $s['held_episodes']) . ' bursts, ' . $s['held_episodes'] . ' held)', $rule];
  [$wlCfg] = bh_config();
  [$wlLvl, $wlTxt] = bh_wl_summary($wlCfg, $now);
  $rows[] = ['Web GUI request limits', $wlTxt, 'Settings tab: Web GUI request limits; ' . BH_NGINX_CONF . ', ' . BH_FPM_CONF . ', ' . bh_state('webgui-limits.json')];
  $rows[] = ['What Bulkhead does', $wlLvl === 'off'
    ? 'It only shows these numbers: it does not change the limit and sends no notification about it. A higher limit only moves the ceiling: the same burst then starts more workers. A held pool has a cause to find: a page that takes long to answer, or a stalled server. For bursts from a page reload, the Settings tab has an option that makes the burst itself smaller: Web GUI request limits (off by default).'
    : 'It shows these numbers and keeps the Web GUI request limits chosen on the Settings tab in place (row above); it sends no notification about them. A higher worker limit only moves the ceiling: the same burst then starts more workers. A held pool has a cause to find: a page that takes long to answer, or a stalled server.',
    $wlLvl === 'off' ? 'pm.max_children stays as Unraid set it' : 'Settings tab: Web GUI request limits'];
  return ['state' => $state, 'rows' => $rows];
}

/* ---------- Web GUI request limits ---------- */
/* An option, off by default: one line in nginx's main file (how many requests a browser may run at once on one
   HTTP/2 connection) and, when it differs from Unraid's, the pool's worker limit. Both files live in RAM, so the daemon
   applies them at its start and keeps them in place; Off, stop and removal take exactly Bulkhead's own change out.
   What Bulkhead wrote is marked in the files themselves, so putting it back never depends on a state file. */
const BH_NGINX_CONF = '/etc/nginx/nginx.conf';
const BH_NGINX_EXE = '/usr/sbin/nginx';
const BH_WL_MARK = '# Bulkhead: Web GUI request limits';
const BH_WL_FPM_NOTE = "; Bulkhead: Web GUI request limits (Unraid's own value: %d)";
const BH_WL_NGINX_DEFAULT = 128;   // nginx's own http2_max_concurrent_streams when no line sets it
const BH_WL_RETRY = 300;           // seconds between two tries after a failure
const BH_WL_TRIES = 3;             // failures in a row before Bulkhead waits for a settings change or a restart
/* lines of Unraid's nginx.conf as the presets were measured with it; without one of them the numbers no longer hold */
const BH_WL_EXPECT = ['include /etc/nginx/conf.d/servers.conf;', 'auth_request /auth-request.php;'];

/* name => [label, stream limit, PHP workers, who it is for, why]; custom has no numbers of its own */
function bh_wl_presets(): array {
  return [
    'off' => ['Off', null, null, 'The default, and anyone content with Unraid as it comes.', "Bulkhead changes nothing: Unraid's own values (nginx's default of 128 streams, 50 PHP workers)."],
    'one-browser' => ['One browser', 32, 50, 'One person, one browser at a time, on the local network.', 'One browser peaks at about 33 workers, well under 50. 32 is the closest to the HTTP/2 recommendation of 100 that still fits.'],
    'household' => ['Household', 16, 50, 'A PC plus a phone or tablet: two or three browsers on the GUI at times.', 'Each browser takes about 16 to 22 workers, so two or three fit under 50 at the same time (calculated for more than one, measured for one).'],
    'small-server' => ['Small server', 16, 30, 'Little RAM, and the GUI is rarely open.', 'Fewer PHP processes, less memory. One browser still fits (about 22). Extra requests wait in the queue instead of failing.'],
    'many-clients' => ['Many clients', 16, 80, 'Several devices or tools that poll the GUI (dashboards, home automation), and RAM to spare.', 'Room for about four browsers at 16. Costs memory per worker (see PHP workers below).'],
    'remote' => ['Remote over a slow link', 32, 50, 'A GUI mostly reached over a VPN or remote access.', 'A lower limit needs more round trips per page: at 32 a page needs about 10, at 16 about 19 (calculated, not measured).'],
    'custom' => ['Custom', null, null, 'Everyone else.', 'Your own numbers in the two fields below: stream limit 8 to 128, PHP workers 20 to 200.'],
  ];
}

/* [stream limit, PHP workers] the settings ask for, or null when the option is off */
function bh_wl_want(array $cfg): ?array {
  $p = (string)($cfg['WEBGUI_LIMITS'] ?? 'off');
  if ($p === 'off') return null;
  $pre = bh_wl_presets()[$p] ?? null;
  if ($pre !== null && $pre[1] !== null) return [$pre[1], $pre[2]];
  return [(int)($cfg['WEBGUI_STREAMS'] ?? BH_WL_NGINX_DEFAULT), (int)($cfg['WEBGUI_WORKERS'] ?? 50)];
}

/* What the Settings tab saves: a named preset whose numbers were edited is saved as custom (the name would no longer
   say what is applied), and a named preset keeps its own numbers in the two fields. */
function bh_wl_normalise(array $cfg): array {
  $p = (string)($cfg['WEBGUI_LIMITS'] ?? 'off');
  $pre = bh_wl_presets()[$p] ?? null;
  if ($pre === null || $pre[1] === null) return $cfg;
  if ((int)$cfg['WEBGUI_STREAMS'] !== $pre[1] || (int)$cfg['WEBGUI_WORKERS'] !== $pre[2]) $cfg['WEBGUI_LIMITS'] = 'custom';
  return $cfg;
}

/* Run a command whose exit code and text matter, with a time limit: [exit code, output with stderr]; the code is
   null when it could not start or did not end in time (then it is killed and not waited for). The output goes to a
   file, not a pipe: Unraid's rc scripts start helpers that keep an inherited pipe open long after the script ended. */
function bh_exec_rc(array $argv, float $sec, int $max = 65536): array {
  static $parked = [];
  foreach ($parked as $i => $h) if (!proc_get_status($h)['running']) { proc_close($h); unset($parked[$i]); }
  if (count($parked) >= BH_EXEC_PARKED) return [null, 'too many earlier commands have not ended'];
  @mkdir(bh_run(), 0755, true);
  $tmp = bh_run('cmd.' . getmypid() . '.out');
  $p = @proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['file', $tmp, 'w'], 2 => ['file', $tmp, 'a']], $pipes);
  if (!is_resource($p)) { @unlink($tmp); return [null, 'cannot start ' . $argv[0]]; }
  $deadline = microtime(true) + $sec; $code = null;
  while (true) {
    $s = proc_get_status($p);
    if (!$s['running']) { $code = (int)$s['exitcode']; break; }   // the exit code is given once: taken here
    if (microtime(true) >= $deadline) break;
    usleep(50000);
  }
  $out = (string)bh_read($tmp, $max);
  @unlink($tmp);
  if ($code === null) { @proc_terminate($p, 9); $parked[] = $p; return [null, $out]; }
  proc_close($p);
  return [$code, $out];
}

/* the line of a command's output that says what is wrong, as one line of plain text */
function bh_wl_errline(string $out): string {
  $lines = array_values(array_filter(array_map('trim', explode("\n", $out)), fn($l) => $l !== ''));
  if (!$lines) return 'no output';
  $pick = $lines[count($lines) - 1];
  foreach ($lines as $l) if (preg_match('/\[(emerg|alert|crit|error)\]|\bERROR\b/', $l) === 1) { $pick = $l; break; }
  return substr((string)preg_replace('/[^\x20-\x7e]/', '?', $pick), 0, 300);
}

/* seconds to wait for the new processes after a reload */
function bh_wl_confirm_s(?float $set = null): float {
  static $s = 10.0;
  if ($set !== null) $s = $set;
  return $s;
}

/* processes whose program file is $exe: pid => parent pid */
function bh_wl_pids(string $exe): array {
  $o = [];
  foreach (@scandir(bh_proc()) ?: [] as $d) {
    if (!ctype_digit($d) || @readlink(bh_proc("$d/exe")) !== $exe) continue;
    $st = bh_read(bh_proc("$d/stat"), 4096);
    if ($st === null || ($rp = strrpos($st, ')')) === false) continue;
    $f = explode(' ', trim(substr($st, $rp + 1)));
    if (isset($f[1])) $o[(int)$d] = (int)$f[1];
  }
  return $o;
}

/* the web server's master: the pid in its pid file when that process runs nginx's program file, else 0 */
function bh_wl_nginx_master(): int {
  $pid = (int)trim((string)bh_read(bh_p('/var/run/nginx.pid'), 32));
  return $pid > 1 && @readlink(bh_proc("$pid/exe")) === BH_NGINX_EXE ? $pid : 0;
}

/* a file in /etc written whole, with the mode it had */
function bh_wl_write(string $f, string $data): bool {
  $mode = @fileperms($f);
  $tmp = "$f.tmp." . getmypid();
  if (@file_put_contents($tmp, $data) !== strlen($data)) { @unlink($tmp); return false; }
  @chmod($tmp, $mode !== false ? ($mode & 0777) : 0644);
  if (@rename($tmp, $f)) return true;
  @unlink($tmp);
  return false;
}

function bh_wl_nginx_strip(string $c): string {
  return (string)preg_replace('/^[ \t]*http2_max_concurrent_streams[ \t]+\d+;[ \t]*' . preg_quote(BH_WL_MARK, '/') . '\n/m', '', $c);
}
function bh_wl_nginx_set(string $base, int $n): string {
  return (string)preg_replace('/^http \{[ \t]*\n/m', '$0' . "    http2_max_concurrent_streams $n; " . BH_WL_MARK . "\n", $base, 1);
}

/* Why the option stands down on this server, or '' when it applies. $base is nginx.conf without Bulkhead's own line. */
function bh_wl_nginx_retire(string $base): string {
  $set = '/^[ \t]*http2_max_concurrent_streams\b/m';
  if (preg_match($set, $base) === 1) return BH_NGINX_CONF . ' sets an HTTP/2 stream limit of its own (http2_max_concurrent_streams), so Bulkhead leaves the web server and PHP settings as they are: the option is no longer needed for this.';
  foreach (@glob(bh_p('/etc/nginx/conf.d') . '/*.conf') ?: [] as $f) {
    if (preg_match($set, (string)bh_read($f, 1048576)) === 1) return '/etc/nginx/conf.d/' . basename($f) . ' sets an HTTP/2 stream limit of its own (http2_max_concurrent_streams), so Bulkhead leaves the web server and PHP settings as they are: the option is no longer needed for this.';
  }
  $differs = BH_NGINX_CONF . ' is not the file this option was made and measured for (%s), so Bulkhead leaves the web server and PHP settings as they are. A later Bulkhead version may support it.';
  if (preg_match_all('/^http \{[ \t]*$/m', $base) !== 1) return sprintf($differs, 'no single "http {" line');
  foreach (BH_WL_EXPECT as $l) {
    if (preg_match('/^[ \t]*' . preg_quote($l, '/') . '[ \t]*$/m', $base) !== 1) return sprintf($differs, 'a line it relies on is gone');
  }
  return '';
}

/* [www.conf without Bulkhead's change, Unraid's own pm.max_children]; the value is null when the file has not
   exactly one such line (then Bulkhead does not write it) */
function bh_wl_fpm_base(string $c): array {
  $note = str_replace('%d', '(\d+)', preg_quote(BH_WL_FPM_NOTE, '/'));
  $base = (string)preg_replace('/^' . $note . '\n([ \t]*pm\.max_children[ \t]*=[ \t]*)\d+/m', '${2}${1}', $c);
  if (preg_match_all('/^[ \t]*pm\.max_children[ \t]*=[ \t]*(\d+)[ \t]*$/m', $base, $m) !== 1) return [$base, null];
  return [$base, (int)$m[1][0]];
}
function bh_wl_fpm_set(string $base, int $n, int $own): string {
  return (string)preg_replace('/^([ \t]*pm\.max_children[ \t]*=[ \t]*)\d+([ \t]*)$/m', sprintf(BH_WL_FPM_NOTE, $own) . "\n" . '${1}' . $n . '${2}', $base, 1);
}

/* true when the web GUI is served over HTTP/2 at all (https on); the stream limit does nothing otherwise */
function bh_wl_http2(): bool {
  foreach (@glob(bh_p('/etc/nginx/conf.d') . '/*.conf') ?: [] as $f) {
    if (preg_match('/^[ \t]*http2[ \t]+on[ \t]*;|^[ \t]*listen[ \t][^;#]*\bhttp2\b/m', (string)bh_read($f, 1048576)) === 1) return true;
  }
  return false;
}

/* Reload through Unraid's own script, then look for the proof. [true, text] done; [false, text] not confirmed;
   [null, text] the service does not run, so there was nothing to reload. */
function bh_wl_nginx_reload(): array {
  $before = bh_wl_pids(BH_NGINX_EXE);
  if (bh_wl_nginx_master() === 0) return [null, 'nginx is not running, so nothing was reloaded'];
  [$rc, $out] = bh_exec_rc([bh_p('/etc/rc.d/rc.nginx'), 'reload'], 90.0);
  if ($rc === null) return [false, 'rc.nginx reload did not end within 90 s'];
  $until = microtime(true) + bh_wl_confirm_s();
  do {
    /* a worker that was not there before, child of the master the pid file names now (a full restart renames it) */
    $now = bh_wl_pids(BH_NGINX_EXE); $master = bh_wl_nginx_master();
    foreach ($now as $pid => $pp) if (!isset($before[$pid]) && $master > 0 && $pp === $master) return [true, 'nginx reloaded (new worker process, pid ' . $pid . ')'];
    usleep(200000);
  } while (microtime(true) < $until);
  return [false, 'rc.nginx reload ran, but no new nginx worker process appeared within ' . (int)bh_wl_confirm_s() . ' s (' . bh_wl_errline($out) . ')'];
}
function bh_wl_fpm_reload(): array {
  $w = bh_webgui_workers();
  if ($w === null) return [null, 'php-fpm is not running, so nothing was reloaded'];
  [$rc, $out] = bh_exec_rc([bh_p('/etc/rc.d/rc.php-fpm'), 'reload'], 30.0);
  if ($rc === null) return [false, 'rc.php-fpm reload did not end within 30 s'];
  $until = microtime(true) + bh_wl_confirm_s();
  do {
    $w2 = bh_webgui_workers();
    if ($w2 !== null && $w2[0] !== $w[0]) return [true, 'php-fpm reloaded (new master process, pid ' . $w2[0] . ')'];
    usleep(200000);
  } while (microtime(true) < $until);
  return [false, 'rc.php-fpm reload ran, but ' . ($w2 === null ? 'no php-fpm master runs' : 'the php-fpm master is still the old process') . ' after ' . (int)bh_wl_confirm_s() . ' s (' . bh_wl_errline($out) . ')'];
}

function bh_wl_state(): array { return bh_read_json(bh_state('webgui-limits.json'), 65536) ?? []; }

/* Take Bulkhead's own change out of both files and reload what runs. Used by Off, stop, removal and when the option
   stands down. Looks at the files themselves, so it also works when the state file is gone. Returns what was done. */
function bh_wl_restore(): array {
  $done = [];
  $st = bh_wl_state();
  $same = function (?string $want, string $now): string {
    if ($want === null) return '';
    return md5($now) === $want ? ' (the file is identical to the one before Bulkhead changed it, md5 ' . $want . ')' : ' (something else changed the file meanwhile: only Bulkhead\'s own change was taken out)';
  };
  $f = bh_p(BH_NGINX_CONF);
  $cur = bh_read($f, 1048576);
  if ($cur !== null && ($base = bh_wl_nginx_strip($cur)) !== $cur) {
    if (!bh_wl_write($f, $base)) $done[] = BH_NGINX_CONF . ': could not be written, the stream limit line is still in it';
    else {
      [, $txt] = bh_wl_nginx_reload();
      $done[] = BH_NGINX_CONF . ': the stream limit line taken out' . $same($st['nginx']['orig_md5'] ?? null, $base) . "; $txt";
    }
  }
  $f = bh_p(BH_FPM_CONF);
  $cur = bh_read($f, 1048576);
  if ($cur !== null) {
    [$base, $own] = bh_wl_fpm_base($cur);
    if ($base !== $cur) {
      if (!bh_wl_write($f, $base)) $done[] = BH_FPM_CONF . ': could not be written, Bulkhead\'s worker limit is still in it';
      else {
        [, $txt] = bh_wl_fpm_reload();
        $done[] = BH_FPM_CONF . ': pm.max_children back to ' . ($own ?? 'its own value') . $same($st['fpm']['orig_md5'] ?? null, $base) . "; $txt";
      }
    }
  }
  @unlink(bh_state('webgui-limits.json'));
  return $done;
}

/* Called by the daemon at its start, after a settings change ($fresh) and at every scan: brings both files to what
   the settings ask for, tests before each reload, puts the file back as it was when a test or a reload fails, and
   records the outcome for the pages. Does nothing, and reads neither file, while the option is off and nothing of
   Bulkhead's is recorded. */
function bh_wl_apply(array $cfg, ?int $now = null, bool $fresh = false): array {
  $now ??= time();
  $want = bh_wl_want($cfg);
  $file = bh_state('webgui-limits.json');
  $st = bh_wl_state();
  if ($want === null) {
    if ($st === [] || ($st['status'] ?? '') === 'off') return $st === [] ? ['status' => 'off'] : $st;
    $done = bh_wl_restore();
    foreach ($done as $d) bh_syslog("Web GUI request limits off: $d");
    $st = ['v' => 1, 't' => $now, 'status' => 'off', 'want' => null, 'restored' => $done];
    bh_write_json($file, $st);
    return $st;
  }
  $prev = $st;
  if ($fresh || ($st['want'] ?? null) !== $want) { $st['tries'] = 0; $st['retry_at'] = 0; $st['gave_up'] = false; }
  $st = ['v' => 1, 'want' => $want] + $st;
  $st['want'] = $want;
  unset($st['restored']);
  $save = function () use (&$st, $prev, $file, $now): array {
    if ($st != $prev) { $st['t'] = $now; bh_write_json($file, $st); }
    return $st;
  };
  $fail = function (string $part, string $msg) use (&$st, $now): void {
    $st[$part] = ['state' => 'failed', 'msg' => $msg, 't' => $now] + ($st[$part] ?? []);
    $st['status'] = 'failed'; $st['msg'] = $msg;
    $st['tries'] = (int)($st['tries'] ?? 0) + 1;
    $st['gave_up'] = $st['tries'] >= BH_WL_TRIES;
    $st['retry_at'] = $st['gave_up'] ? 0 : $now + BH_WL_RETRY;
    bh_syslog("Web GUI request limits: $msg");
  };
  $nf = bh_p(BH_NGINX_CONF); $ff = bh_p(BH_FPM_CONF);
  $nCur = bh_read($nf, 1048576); $fCur = bh_read($ff, 1048576);
  if ($nCur === null || $fCur === null) {
    $st['status'] = 'waiting'; $st['msg'] = ($nCur === null ? BH_NGINX_CONF : BH_FPM_CONF) . ' cannot be read; Bulkhead looks again at its next scan.';
    return $save();
  }
  $nBase = bh_wl_nginx_strip($nCur);
  $why = bh_wl_nginx_retire($nBase);
  if ($why !== '') {
    $done = bh_wl_restore();
    foreach ($done as $d) bh_syslog("Web GUI request limits stand down: $d");
    if (($prev['status'] ?? '') !== 'retired') bh_syslog("Web GUI request limits: $why");
    $st = ['v' => 1, 'want' => $want, 'status' => 'retired', 'msg' => $why, 't' => ($prev['status'] ?? '') === 'retired' && !$done ? ($prev['t'] ?? $now) : $now];
    bh_write_json($file, $st);   // bh_wl_restore removed the file
    return $st;
  }
  $nTarget = $want[0] >= BH_WL_NGINX_DEFAULT ? $nBase : bh_wl_nginx_set($nBase, $want[0]);
  [$fBase, $fOwn] = bh_wl_fpm_base($fCur);
  $fTarget = $fOwn === null ? null : ($want[1] === $fOwn ? $fBase : bh_wl_fpm_set($fBase, $want[1], $fOwn));
  $needN = $nCur !== $nTarget;
  $needF = $fTarget !== null && $fCur !== $fTarget;
  $st['h2'] = bh_wl_http2();
  $st['own'] = $fOwn;
  if ($fTarget === null) $st['fpm'] = ['state' => 'differs', 'msg' => BH_FPM_CONF . ' has not exactly one pm.max_children line, so Bulkhead leaves the worker limit alone.', 't' => $st['fpm']['t'] ?? $now];
  if (!$needN && !$needF) {
    /* in place: also the case after a daemon restart, or when the state file was lost */
    if (($st['nginx']['state'] ?? '') !== ($nTarget === $nBase ? 'stock' : 'applied') || ($st['nginx']['value'] ?? null) !== $want[0])
      $st['nginx'] = ['state' => $nTarget === $nBase ? 'stock' : 'applied', 'value' => $want[0], 't' => $now, 'orig_md5' => md5($nBase), 'md5' => md5($nTarget), 'msg' => 'found in place'];
    if ($fTarget !== null && (($st['fpm']['state'] ?? '') !== ($fTarget === $fBase ? 'stock' : 'applied') || ($st['fpm']['value'] ?? null) !== $want[1]))
      $st['fpm'] = ['state' => $fTarget === $fBase ? 'stock' : 'applied', 'value' => $want[1], 't' => $now, 'orig_md5' => md5($fBase), 'md5' => md5($fTarget), 'msg' => 'found in place'];
    $st['status'] = $fTarget === null ? 'partial' : 'applied';
    $st['msg'] = ''; $st['tries'] = 0; $st['retry_at'] = 0; $st['gave_up'] = false;
    return $save();
  }
  if (!empty($st['gave_up'])) { $st['status'] = 'failed'; return $save(); }
  if ((int)($st['retry_at'] ?? 0) > $now) return $save();
  if (bh_wl_nginx_master() === 0 || bh_webgui_workers() === null) {
    $st['status'] = 'waiting'; $st['msg'] = 'The web server (nginx) or php-fpm is not running yet; Bulkhead applies the limits at the first scan after both run.';
    return $save();
  }
  $st['status'] = 'applied'; $st['msg'] = '';
  if ($needN) {
    $nginx = bh_p(BH_NGINX_EXE);
    /* beside nginx.conf, not in the state folder: nginx reads relative includes (fastcgi_params in Unraid's servers.conf)
       from the folder of the file it is given, so a candidate anywhere else fails the test for a reason of its own */
    $cand = $nf . '.bulkhead-test';
    if (!bh_write_atomic($cand, $nTarget)) $fail('nginx', "cannot write $cand, so nothing was changed");
    else {
      [$rc, $out] = bh_exec_rc([$nginx, '-t', '-c', $cand], 30.0);
      @unlink($cand);
      if ($rc !== 0) {
        [$rc0, $out0] = bh_exec_rc([$nginx, '-t', '-c', $nf], 30.0);
        $fail('nginx', $rc0 !== 0
          ? "the web server's own configuration test (nginx -t) fails as the configuration is now, before any change by Bulkhead (" . bh_wl_errline($out0) . '), so ' . BH_NGINX_CONF . ' was left as it is'
          : 'nginx -t refuses the configuration with the new stream limit (' . bh_wl_errline($out) . '), so ' . BH_NGINX_CONF . ' was left as it is');
      } elseif (!bh_wl_write($nf, $nTarget)) $fail('nginx', 'cannot write ' . BH_NGINX_CONF);
      else {
        [$ok, $txt] = bh_wl_nginx_reload();
        if ($ok !== true) {
          $back = bh_wl_write($nf, $nCur);
          [$ok2, $txt2] = bh_wl_nginx_reload();
          $fail('nginx', "$txt; " . ($back ? BH_NGINX_CONF . ' was put back as it was' : BH_NGINX_CONF . ' could not be put back') . ($ok2 === true ? ' and nginx reloaded again' : " ($txt2)"));
        } else {
          $st['nginx'] = ['state' => $nTarget === $nBase ? 'stock' : 'applied', 'value' => $want[0], 't' => $now, 'orig_md5' => md5($nBase), 'md5' => md5($nTarget), 'msg' => $txt];
          bh_syslog('Web GUI request limits: ' . ($nTarget === $nBase ? 'stream limit line taken out of ' . BH_NGINX_CONF . ' (nginx\'s default of ' . BH_WL_NGINX_DEFAULT . ' applies)' : "http2_max_concurrent_streams {$want[0]} written to " . BH_NGINX_CONF) . "; $txt");
        }
      }
    }
  }
  if ($needF && $st['status'] !== 'failed') {
    if (!bh_wl_write($ff, (string)$fTarget)) $fail('fpm', 'cannot write ' . BH_FPM_CONF);
    else {
      [$rc, $out] = bh_exec_rc([bh_p(BH_FPM_EXE), '-t'], 30.0);
      if ($rc !== 0) {
        $back = bh_wl_write($ff, $fCur);
        $fail('fpm', "php-fpm -t refuses pm.max_children = {$want[1]} (" . bh_wl_errline($out) . '); ' . BH_FPM_CONF . ($back ? ' was put back as it was' : ' could not be put back'));
      } else {
        [$ok, $txt] = bh_wl_fpm_reload();
        if ($ok !== true) {
          $back = bh_wl_write($ff, $fCur);
          $again = '';
          if (bh_webgui_workers() === null) {
            bh_exec_rc([bh_p('/etc/rc.d/rc.php-fpm'), 'start'], 60.0);
            $txt .= bh_webgui_workers() !== null ? '; php-fpm was started again' : '; php-fpm did not start again: run /etc/rc.d/rc.php-fpm start';
          } elseif ($back) {
            /* the reload may have happened without being seen: reload once more, so the running php-fpm has the file's value again */
            [$ok2, $txt2] = bh_wl_fpm_reload();
            $again = $ok2 === true ? ' and php-fpm reloaded again' : " ($txt2)";
          }
          $fail('fpm', "$txt; " . BH_FPM_CONF . ($back ? ' was put back as it was' : ' could not be put back') . $again);
        } else {
          $st['fpm'] = ['state' => $fTarget === $fBase ? 'stock' : 'applied', 'value' => $want[1], 't' => $now, 'orig_md5' => md5($fBase), 'md5' => md5((string)$fTarget), 'msg' => $txt];
          bh_syslog("Web GUI request limits: pm.max_children {$want[1]} written to " . BH_FPM_CONF . " (Unraid's own value: $fOwn); $txt");
        }
      }
    }
  }
  if ($st['status'] !== 'failed') {
    /* the part that needed no write is recorded too, so the pages can say what holds */
    if (!$needN && !isset($st['nginx']['state'])) $st['nginx'] = ['state' => $nTarget === $nBase ? 'stock' : 'applied', 'value' => $want[0], 't' => $now, 'orig_md5' => md5($nBase), 'md5' => md5($nTarget), 'msg' => 'found in place'];
    if (!$needF && $fTarget !== null && !isset($st['fpm']['state'])) $st['fpm'] = ['state' => $fTarget === $fBase ? 'stock' : 'applied', 'value' => $want[1], 't' => $now, 'orig_md5' => md5($fBase), 'md5' => md5($fTarget), 'msg' => 'found in place'];
    $st['status'] = $fTarget === null ? 'partial' : 'applied';
    $st['tries'] = 0; $st['retry_at'] = 0; $st['gave_up'] = false;
  }
  return $save();
}

/* What holds now, as [level, one paragraph, settled]: for the Settings tab, the Status tab and the assessments.
   settled = the daemon has dealt with the current settings (so a page that waits for the outcome can stop). */
function bh_wl_summary(array $cfg, ?int $now = null): array {
  $now ??= time();
  $want = bh_wl_want($cfg);
  $st = bh_wl_state();
  $d = fn($t) => date('Y-m-d H:i:s', (int)$t);
  if ($want === null) {
    if (($st['status'] ?? 'off') !== 'off') return ['info', 'Off is chosen; Bulkhead puts Unraid\'s own values back within a second while its daemon runs.', false];
    $back = $st['restored'] ?? [];
    return ['off', 'Off: Bulkhead leaves the web server and PHP settings alone.' . ($back ? ' Put back on ' . $d($st['t'] ?? $now) . ': ' . implode('; ', $back) . '.' : ''), true];
  }
  if (($st['want'] ?? null) !== $want || !isset($st['status']) || $st['status'] === 'off')
    return ['info', "Chosen: stream limit {$want[0]}, PHP workers {$want[1]}. Not applied yet: the Bulkhead daemon applies it within a second while it runs.", false];
  $own = $st['own'] ?? null;
  switch ($st['status']) {
    case 'waiting': return ['info', 'Not applied yet. ' . ($st['msg'] ?? ''), false];
    case 'retired': return ['watch', 'Not applied. ' . ($st['msg'] ?? ''), true];
    case 'failed':
      $next = !empty($st['gave_up']) ? 'Bulkhead tried ' . (int)$st['tries'] . ' times and now waits until the settings are saved again or its daemon restarts.' : 'Next try at ' . date('H:i:s', (int)($st['retry_at'] ?? $now)) . ' (try ' . ((int)($st['tries'] ?? 0) + 1) . ' of ' . BH_WL_TRIES . ').';
      $kept = ($st['nginx']['state'] ?? '') === 'applied' ? " The stream limit {$st['nginx']['value']} is in place." : '';
      return ['act', 'Failed: ' . ($st['msg'] ?? 'unknown') . ". $next$kept", true];
  }
  $n = $st['nginx'] ?? []; $f = $st['fpm'] ?? [];
  $parts = [];
  if (($n['state'] ?? '') === 'applied') $parts[] = "HTTP/2 stream limit {$n['value']} in " . BH_NGINX_CONF . ' since ' . $d($n['t']) . ' (' . ($n['msg'] ?? '') . ')';
  elseif (($n['state'] ?? '') === 'stock') $parts[] = 'HTTP/2 stream limit: nginx\'s default of ' . BH_WL_NGINX_DEFAULT . ' kept (no line written)';
  if (($f['state'] ?? '') === 'applied') $parts[] = "PHP workers {$f['value']} in " . BH_FPM_CONF . ($own !== null ? " instead of Unraid's $own" : '') . ' since ' . $d($f['t']) . ' (' . ($f['msg'] ?? '') . ')';
  elseif (($f['state'] ?? '') === 'stock') $parts[] = "PHP workers: Unraid's own {$f['value']} kept (nothing written)";
  elseif (($f['state'] ?? '') === 'differs') $parts[] = 'PHP workers not set: ' . ($f['msg'] ?? '');
  $txt = 'Applied: ' . implode('; ', $parts) . '.';
  if (($n['state'] ?? '') === 'applied' && empty($st['h2'])) $txt .= ' The web GUI of this server is not served over HTTP/2 (that needs https: Settings, Management Access, Use SSL/TLS), so the stream limit has no effect until it is.';
  return [$st['status'] === 'partial' ? 'watch' : 'ok', $txt, true];
}

/* live numbers for the Settings tab, from the worker samples: null where nothing was measured in this boot */
function bh_wl_live(): array {
  $s = bh_read_json(bh_state('webgui.json'), 1048576);
  $o = ['limit' => bh_webgui_conf()[0], 'peak' => null, 'peak_t' => 0, 'since' => 0, 'pss_avg' => null, 'pss_max' => null];
  if (!is_array($s) || ($s['v'] ?? 0) !== 1 || ($s['boot'] ?? '') !== trim((string)bh_read(bh_proc('sys/kernel/random/boot_id'), 64))) return $o;
  $o['peak'] = (int)$s['peak']; $o['peak_t'] = (int)$s['peak_t']; $o['since'] = (int)$s['since'];
  if (($s['pss']['n'] ?? 0) > 0) $o['pss_avg'] = (int)$s['pss']['avg'];
  if (($s['pss_max_seen'] ?? 0) > 0) $o['pss_max'] = (int)$s['pss_max_seen'];
  return $o;
}

/* ---------- cgroups ---------- */
function bh_cg_stats(string $rel): array {
  $d = bh_cg($rel);
  if (!is_dir($d)) return ['exists' => false];
  $num = function ($f) use ($d) { $v = bh_read("$d/$f", 64); if ($v === null) return null; $v = trim($v); return $v === 'max' ? 'max' : (ctype_digit($v) ? (int)$v : null); };
  $ev = [];
  foreach (explode("\n", (string)bh_read("$d/memory.events", 1024)) as $l) if (preg_match('/^(\w+) (\d+)$/', $l, $m) === 1) $ev[$m[1]] = (int)$m[2];
  return ['exists' => true, 'current' => $num('memory.current'), 'max' => $num('memory.max'), 'peak' => $num('memory.peak'),
          'min' => $num('memory.min'), 'low' => $num('memory.low'), 'swap_max' => $num('memory.swap.max'), 'events' => $ev];
}

/* Docker's containers by cgroup: id, name (from Docker's own config.v2.json), the limit set in the container's own config */
function bh_containers(): array {
  $out = [];
  foreach (@scandir(bh_cg('docker')) ?: [] as $id) {
    if (preg_match('/^[0-9a-f]{64}$/', $id) !== 1 || !is_dir(bh_cg("docker/$id"))) continue;
    $cfg = bh_read_json(bh_p("/var/lib/docker/containers/$id/config.v2.json"), 4000000) ?? [];
    $host = bh_read_json(bh_p("/var/lib/docker/containers/$id/hostconfig.json"), 1000000) ?? [];
    $name = ltrim((string)($cfg['Name'] ?? ''), '/');
    if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/', $name) !== 1) $name = substr($id, 0, 12);
    $out[$id] = ['id' => $id, 'name' => $name, 'own_limit' => (int)($host['Memory'] ?? 0), 'stats' => bh_cg_stats("docker/$id")];
  }
  uasort($out, fn($a, $b) => strcmp($a['name'], $b['name']));
  return $out;
}

/* cpus a moved process may use: online minus the cores isolated for VMs (isolcpus); '' when nothing is isolated */
function bh_housekeeping_cpus(): string {
  $iso = trim((string)bh_read(bh_p('/sys/devices/system/cpu/isolated'), 4096));
  if ($iso === '') return '';
  $online = bh_cpulist(trim((string)bh_read(bh_p('/sys/devices/system/cpu/online'), 4096)));
  $keep = array_values(array_diff($online, bh_cpulist($iso)));
  return $keep ? implode(',', $keep) : '';
}

function bh_cpulist(string $s): array {
  $o = [];
  foreach (explode(',', $s) as $part) {
    if (preg_match('/^(\d+)(?:-(\d+))?$/', trim($part), $m) !== 1) continue;
    for ($i = (int)$m[1]; $i <= (int)($m[2] ?? $m[1]) && $i < 4096; $i++) $o[] = $i;
  }
  return $o;
}

/* ---------- plugins ---------- */
/* Installed plugins (Unraid's /var/log/plugins), minus Unraid's own and Bulkhead, with the files their packages installed. */
function bh_plugin_map(): array {
  $map = [];
  foreach (glob(bh_p('/var/log/plugins/*.plg')) ?: [] as $plg) {
    $name = basename($plg, '.plg');
    if ($name === 'unRAIDServer' || $name === BH_PLUGIN || strncmp($name, 'dynamix', 7) === 0) continue;
    if (preg_match('/^[A-Za-z0-9._-]{1,128}$/', $name) !== 1) continue;
    $files = [];
    foreach (array_merge(glob(bh_p("/boot/config/plugins/$name/*.txz")) ?: [], glob(bh_p("/boot/config/plugins/$name/*.tgz")) ?: []) as $pkg) {
      $list = bh_read(bh_p('/var/log/packages/' . preg_replace('/\.t[gx]z$/', '', basename($pkg))), 4000000);
      if ($list === null) continue;
      $pos = strpos($list, "FILE LIST:\n");
      if ($pos === false) continue;
      foreach (explode("\n", substr($list, $pos + 11)) as $f) {
        if ($f === '' || substr($f, -1) === '/' || strpos($f, 'install/') === 0) continue;
        if (preg_match('#^(usr/(local/)?s?bin|s?bin|usr/libexec|opt)/#', $f) === 1) $files['/' . $f] = true;
      }
    }
    $map[$name] = ['files' => $files, 'emhttp' => '/usr/local/emhttp/plugins/' . $name . '/'];
  }
  return $map;
}

/* the map is rebuilt when the plugin list changes, else every 10 minutes: it lists package files on the flash drive */
function bh_plugin_map_cached(): array {
  static $map = null, $sig = null, $at = 0;
  $names = glob(bh_p('/var/log/plugins/*.plg')) ?: [];
  $s = md5(implode(';', $names));
  if ($map === null || $s !== $sig || time() - $at > 600) { $map = bh_plugin_map(); $sig = $s; $at = time(); }
  return $map;
}

function bh_patterns(string $cfg): array {
  $o = [];
  foreach ($cfg === '' ? [] : explode(';', $cfg) as $item) {
    [$n, $re] = explode('=', $item, 2);
    $o[$n] = '~' . str_replace('~', '\~', $re) . '~';
  }
  return $o;
}

/* The plugin a host process belongs to, or null. Only processes in the root cgroup (or already in Bulkhead's plugin
 * group) count: anything in Docker, an SSH session or another group stays where it is. */
/* a host process that is the mover or has the mover as an ancestor (64 levels at most); the ancestor must itself be a
 * host process matching an identity exactly */
/* Signs that a never-read host process is the mover, none of them from its command line: it runs as root a program
   the mover runs, AND (Unraid's own pid file /var/run/mover.pid names it, OR one of its children runs
   /usr/libexec/unraid/move, the program only the mover starts). */
function bh_mover_sign(array $p, array $procs): bool {
  if (($p['uid'][1] ?? -1) !== 0 || !in_array($p['exe'], array_column(BH_MOVER_IDENT, 0), true)) return false;
  if ((int)trim((string)bh_read(bh_p('/var/run/mover.pid'), 32)) === $p['pid']) return true;
  foreach ($procs as $c) if ($c['ppid'] === $p['pid'] && $c['exe'] === '/usr/libexec/unraid/move' && bh_host_root($c)) return true;
  return false;
}

function bh_never_tree(array $p, array $procs): bool {
  if (!bh_host_root($p)) return false;
  for ($d = 0; $d < 64; $d++) {
    if (bh_host_root($p) && bh_ident_match($p, BH_MOVER_IDENT)) return true;
    /* a host process that runs a program the mover runs (bash, php) and was never read may be the mover. The program
       file alone is not enough (every shell would qualify): it counts as the mover only with a second sign that needs
       no command line, and only while it is "unknown" (BH_UNKNOWN_SCANS scans), see bh_mover_sign(). This holds for
       the process itself ($d === 0) only: an unknown ancestor gives its descendants nothing. */
    if ($d === 0 && bh_unknown($p) && bh_mover_sign($p, $procs)) return true;
    if ($p['ppid'] <= 1 || !isset($procs[$p['ppid']]) || $p['ppid'] === $p['pid']) return false;
    $p = $procs[$p['ppid']];
  }
  return false;
}

function bh_plugin_of(array $p, array $map, array $patterns, array $procs = []): ?string {
  if ($p['cg'] !== '/' && strpos($p['cg'], '/' . BH_PLUGIN_GROUP . '/') !== 0) return null;
  if (bh_unknown($p)) return null;   // never read: not counted to a plugin and not moved (a group it is in is kept while it is there)
  if (in_array($p['comm'], BH_NEVER, true) || bh_protect_role($p, $procs) !== null || $p['pid'] === 1) return null;
  if (bh_never_tree($p, $procs)) return null;
  $argv = array_slice($p['argv'], 0, 3);
  $base = $p['exe'] !== '' ? basename($p['exe']) : basename($argv[0] ?? '');
  $interp = in_array(preg_replace('/[\d.]+$/', '', $base), BH_INTERPRETERS, true);
  foreach ($map as $name => $m) foreach ($argv as $a) if (strpos($a, $m['emhttp']) === 0) return $name;
  foreach ($map as $name => $m) {
    if ($interp) { foreach (array_slice($argv, 1) as $a) if (isset($m['files'][$a])) return $name; }
    elseif (isset($m['files'][$p['exe']]) || isset($m['files'][$argv[0] ?? ''])) return $name;
  }
  foreach ($patterns as $name => $re) {
    if (@preg_match($re, $p['comm']) === 1 || @preg_match($re, implode(' ', $argv)) === 1) return $name;
  }
  return null;
}

/* ---------- the journal of changed values ---------- */
function bh_journal(): array { return bh_read_json(bh_state('originals.json')) ?? ['files' => [], 'adj' => [], 'moved' => []]; }
function bh_journal_save(array $j): bool { return bh_write_json(bh_state('originals.json'), $j); }

/* Write a cgroup file; the first time, the value it replaced is kept. */
function bh_set_file(array &$j, string $rel, string $value): array {
  /* the kernel keeps memory.min/low/max in whole pages: a value that is not a page multiple reads back lower, so every
     scan would see a change and restore would not recognise its own value (VM, 2026-12-13: 411341619 read back as 411340800) */
  if (ctype_digit($value) && preg_match('~(^|/)memory\.(min|low|high|max)$~', $rel) === 1) $value = (string)(intdiv((int)$value, 4096) * 4096);
  $f = bh_cg($rel);
  $cur = bh_read($f, 64);
  if ($cur === null) return [false, "missing $rel"];
  $cur = trim($cur);
  /* an earlier write that landed but was never confirmed in the journal: the kernel value is ours, record it as set
     before a new pending value replaces the only record that recognises it */
  if (isset($j['files'][$rel]['pending']) && $cur === $j['files'][$rel]['pending']) { $j['files'][$rel]['set'] = $cur; unset($j['files'][$rel]['pending']); }
  if ($cur === $value) { if (isset($j['files'][$rel])) { $j['files'][$rel]['set'] = $value; unset($j['files'][$rel]['pending']); } return [true, 'unchanged']; }
  /* the value it replaces is on record BEFORE the kernel value changes: a journal that cannot be written means no change */
  /* 'pending' is the value about to be written: if the daemon ends between the write and the next save, restore still
     recognises the kernel value as its own */
  $prev = $j['files'][$rel] ?? null;
  $j['files'][$rel] = ($prev ?? ['orig' => $cur, 'set' => $cur, 'at' => date('c')]) + ['pending' => $value];
  $j['files'][$rel]['pending'] = $value;
  if (!bh_journal_save($j)) {
    if ($prev === null) unset($j['files'][$rel]); else $j['files'][$rel] = $prev;
    bh_syslog("not set $rel: cannot write originals.json"); return [false, 'cannot write originals.json'];
  }
  [$ok, $e] = bh_write_sys($f, $value);
  if ($ok) { $j['files'][$rel]['set'] = $value; bh_syslog("set $rel = $value (was $cur)"); }
  else bh_syslog("could not set $rel = $value: $e");
  unset($j['files'][$rel]['pending']);
  if (!$ok && $prev === null) unset($j['files'][$rel]);   // nothing changed: no record
  bh_journal_save($j);
  return [$ok, $ok ? "was $cur" : $e];
}

function bh_mkgroup(array &$j, string $rel): bool {
  $d = bh_cg($rel);
  if (isset($j['groups'][$rel]) && is_dir($d)) return true;
  /* a group of this name that Bulkhead did not create belongs to someone else: never used, never emptied or removed */
  if (is_dir($d)) { bh_syslog("cgroup $rel exists but was not created by Bulkhead; left alone"); return false; }
  $j['groups'][$rel] = date('c');
  if (!bh_journal_save($j)) { unset($j['groups'][$rel]); bh_syslog("not creating cgroup $rel: cannot write originals.json"); return false; }
  if (!@mkdir($d, 0755)) { unset($j['groups'][$rel]); bh_syslog("could not create cgroup $rel"); return false; }
  bh_syslog("created cgroup $rel");
  return true;
}

/* move one process (checked again by start time) into a group of ours */
function bh_move(array &$j, array $p, string $rel): array {
  $k = bh_key($p);
  $prev = $j['moved'][$k] ?? null;
  $j['moved'][$k] = ['from' => $prev['from'] ?? $p['cg'], 'to' => "/$rel", 'comm' => $p['comm']];
  if (!bh_journal_save($j)) { if ($prev === null) unset($j['moved'][$k]); else $j['moved'][$k] = $prev; return [false, 'cannot write originals.json']; }
  [$ok, $e] = bh_write_sys(bh_cg("$rel/cgroup.procs"), (string)$p['pid']);
  if (!$ok) { if ($prev === null) unset($j['moved'][$k]); else $j['moved'][$k] = $prev; return [false, $e]; }
  return [true, ''];
}

/* ---------- apply: one plan for observe and enforce ---------- */
function bh_docker_target(array $cfg, int $total, ?array $mem = null): ?int {
  if ($cfg['DOCKER_CAP'] === 'auto') return bh_docker_auto($total, $mem, $cfg)['target'];
  if (preg_match('/^(\d+)%$/', $cfg['DOCKER_CAP'], $m) === 1) return (int)(floor($total * (int)$m[1] / 100 / 4096) * 4096);
  return bh_parse_size($cfg['DOCKER_CAP']);
}

/* memory.stat of a group as name => bytes */
function bh_cg_memstat(string $rel): array {
  $o = [];
  foreach (explode("\n", (string)bh_read(bh_cg($rel) . '/memory.stat', 65536)) as $l) if (preg_match('/^(\w+) (\d+)$/', $l, $m) === 1) $o[$m[1]] = (int)$m[2];
  return $o;
}

/* The default Docker cap ("auto"): RAM less what Docker can never get back from the host (Shmem and unreclaimable kernel
 * memory outside Docker, VMs), a reserve for the host's own programs and the early OOM killer's threshold, or 75% of RAM
 * when that is smaller. With the threshold kept free, Docker reaches its cap (and the kernel kills inside Docker) before
 * its growth alone takes available memory under the threshold, where Bulkhead's killer would pick from the whole server.
 * Shmem (tmpfs
 * and the RAM root file system) and kernel memory are not freed by reclaim or by a kill, so on a server with a lot of
 * them a plain 75% still lets Docker fill the RAM before its cap is reached. Shmem and kernel memory that Docker's own
 * group is charged for are already inside its usage and are not taken off twice. Whole 256 MiB: Shmem moves a little
 * all the time, the cap need not follow every MiB. Never below a quarter of RAM. */
function bh_docker_auto(int $total, ?array $m = null, ?array $cfg = null): array {
  $m = $m ?? bh_meminfo();
  $sc = bh_schema();
  $thr = min((int)($total * (int)($cfg['OOM_MIN_PCT'] ?? $sc['OOM_MIN_PCT'][0]) / 100), (int)($cfg['OOM_MIN_MB'] ?? $sc['OOM_MIN_MB'][0]) * BH_MiB);
  $st = bh_cg_memstat('docker');
  $shmem = max(0, (int)($m['Shmem'] ?? 0) - (int)($st['shmem'] ?? 0));
  $kern = 0;
  foreach (['SUnreclaim', 'KernelStack', 'PageTables', 'Percpu'] as $k) $kern += (int)($m[$k] ?? 0);
  foreach (['slab_unreclaimable', 'kernel_stack', 'pagetables', 'percpu'] as $k) $kern -= (int)($st[$k] ?? 0);
  $kern = max(0, $kern);
  $vm = bh_cg_stats('machine');
  $vms = !empty($vm['exists']) && is_int($vm['current'] ?? null) ? $vm['current'] : 0;
  if ($vms > 0) {
    /* VM memory backed by shared memory (virtiofs, memfd) is in Shmem already, and VM kernel memory in the kernel sum:
     * each is taken off once, here as part of the VMs */
    $vs = bh_cg_memstat('machine');
    $vsh = min($shmem, (int)($vs['shmem'] ?? 0));
    $shmem -= $vsh;
    $vk = 0;
    foreach (['slab_unreclaimable', 'kernel_stack', 'pagetables', 'percpu'] as $k) $vk += (int)($vs[$k] ?? 0);
    $kern = max(0, $kern - $vk);
  }
  $reserve = max(BH_GiB, intdiv($total, 10));
  $quarter3 = (int)floor($total * 0.75);
  $free = $total - $shmem - $kern - $vms - $reserve - $thr;
  $step = 256 * BH_MiB;
  $quarter = intdiv($total, 4);
  if ($free >= $quarter3) { $base = $quarter3; $note = '; 75% of RAM (' . bh_fmt($quarter3) . ') is smaller and used'; }
  elseif ($free < $quarter) { $base = $quarter; $note = '; that is under a quarter of RAM, so a quarter (' . bh_fmt($quarter) . ') is used'; }
  else { $base = $free; $note = ''; }
  /* rounded down to whole 256 MiB, but never under a quarter of RAM rounded up (15.5 GiB: 3.875 GiB -> 4 GiB) */
  $t = max($step, (int)ceil($quarter / $step) * $step, intdiv($base, $step) * $step);
  $why = 'auto: ' . bh_fmt($total) . ' RAM - ' . bh_fmt($shmem) . ' Shmem outside Docker - ' . bh_fmt($kern) . ' kernel memory outside Docker'
    . ($vms > 0 ? ' - ' . bh_fmt($vms) . ' VMs' : '') . ' - ' . bh_fmt($reserve) . ' reserve for the host - ' . bh_fmt($thr) . ' kill threshold = ' . ($free < 0 ? 'nothing' : bh_fmt($free))
    . $note . '; in whole 256 MiB: ' . bh_fmt($t) . '.';
  return ['target' => $t, 'why' => $why, 'shmem' => $shmem, 'kernel' => $kern, 'vms' => $vms, 'reserve' => $reserve, 'threshold' => $thr, 'free' => $free];
}

/* The plan of every feature: what is (or in observe: would be) set, and why something is held back. Writes only in
 * enforce mode; in observe and off it puts back what an earlier enforce set. */
function bh_apply(array $cfg, array $caps, ?array $procs = null): array {
  $mem = bh_meminfo();
  $total = (int)($mem['MemTotal'] ?? 0);
  $procs = $procs ?? bh_procs();
  $j = bh_journal();
  $j += ['files' => [], 'adj' => [], 'moved' => [], 'groups' => []];
  $plan = ['time' => time(), 'docker' => [], 'containers' => [], 'protect' => [], 'plugins' => [], 'errors' => []];
  $v2 = is_file(bh_cg('cgroup.controllers'));
  $plan['cgroup_v2'] = $v2;
  if (!$v2) { $plan['errors'][] = 'No cgroup v2 at /sys/fs/cgroup: Bulkhead needs Unraid 7 (cgroup v2). Nothing is applied.'; return $plan; }

  /* Docker group */
  $mode = $cfg['DOCKER_CAP_MODE'];
  $st = bh_cg_stats('docker');
  $auto = $cfg['DOCKER_CAP'] === 'auto' ? bh_docker_auto($total, $mem, $cfg) : null;
  $target = $auto['target'] ?? bh_docker_target($cfg, $total);
  $d = ['mode' => $mode, 'target' => $target, 'setting' => $cfg['DOCKER_CAP'], 'basis' => $auto['why'] ?? '', 'stats' => $st, 'state' => '', 'why' => ''];
  if (!$st['exists']) { $d['state'] = 'no-docker'; $d['why'] = 'Docker is not running (no /sys/fs/cgroup/docker).'; }
  elseif ($mode === 'enforce') {
    if ($target !== null && is_int($st['current']) && $target < $st['current']) {
      $d['state'] = 'held'; $d['why'] = 'Not applied: Docker uses ' . bh_fmt($st['current']) . ', more than the cap ' . bh_fmt($target) . '. Writing it would make the kernel kill containers at once.';
    } else {
      [$ok, $e] = bh_set_file($j, 'docker/memory.max', (string)$target);
      $d['state'] = $ok ? 'applied' : 'error'; $d['why'] = $ok ? '' : $e;
    }
  } else {
    $d['state'] = $mode;
    if ($target !== null && is_int($st['current']) && $target < $st['current']) $d['why'] = 'Docker uses ' . bh_fmt($st['current']) . ' now, more than this cap: enforce would hold it back until usage falls.';
  }
  $plan['docker'] = $d;

  /* Containers */
  $mode = $cfg['CONTAINER_CAP_MODE'];
  $def = $cfg['CONTAINER_DEFAULT_CAP'] === '' ? null : bh_parse_size($cfg['CONTAINER_DEFAULT_CAP']);
  $names = bh_read_json(bh_state('names.json')) ?? [];
  foreach (bh_containers() as $id => $c) {
    $names[$id] = $c['name'];
    $want = isset($caps['containers'][$c['name']]) ? bh_parse_size($caps['containers'][$c['name']]) : $def;
    $row = ['id' => $id, 'name' => $c['name'], 'own_limit' => $c['own_limit'], 'stats' => $c['stats'], 'target' => $want,
            'source' => isset($caps['containers'][$c['name']]) ? 'Caps tab' : ($def !== null ? 'default' : ''), 'state' => '', 'why' => ''];
    $rel = "docker/$id/memory.max";
    /* no cap wanted any more (cleared on the Caps tab, no default, or its own template limit now): put back what we set */
    if (($c['own_limit'] > 0 || $want === null) && isset($j['files'][$rel])) bh_restore_files($j, ['#^' . preg_quote($rel, '#') . '$#']);
    if ($c['own_limit'] > 0) { $row['state'] = 'own-limit'; $row['why'] = 'Has its own limit (' . bh_fmt($c['own_limit']) . '), set in its template; Bulkhead leaves it.'; }
    elseif ($want === null) $row['state'] = 'none';
    elseif ($mode === 'enforce') {
      $cur = $c['stats']['current'] ?? null;
      if (is_int($cur) && $want < $cur) { $row['state'] = 'held'; $row['why'] = 'Not applied: uses ' . bh_fmt($cur) . ', more than ' . bh_fmt($want) . '.'; }
      else { [$ok, $e] = bh_set_file($j, $rel, (string)$want); $row['state'] = $ok ? 'applied' : 'error'; $row['why'] = $ok ? '' : $e; }
    } else $row['state'] = $mode;
    $plan['containers'][] = $row;
  }
  bh_write_json(bh_state('names.json'), array_slice($names, -500, null, true));

  /* Protected group */
  $mode = $cfg['PROTECT_MODE'];
  $reserve = (int)bh_parse_size($cfg['PROTECT_RESERVE']);
  $limit = (int)floor($total * 0.10);
  $pr = ['mode' => $mode, 'reserve' => $reserve, 'procs' => [], 'unreadable' => [], 'rss' => 0, 'state' => $mode, 'why' => '', 'stats' => bh_cg_stats(BH_PROTECT_GROUP)];
  if ($total > 0 && $reserve > $limit) { $pr['why'] = 'Reserve ' . bh_fmt($reserve) . ' is more than 10% of RAM; ' . bh_fmt($limit) . ' is used (the kernel warns that too much protected memory leads to constant OOMs).'; $reserve = $limit; $pr['reserve'] = $reserve; }
  $hk = bh_housekeeping_cpus();
  $own = $mode === 'enforce' && bh_mkgroup($j, BH_PROTECT_GROUP);   // false also for a group of that name made by someone else
  if ($own) {
    if ($hk !== '') bh_set_file($j, BH_PROTECT_GROUP . '/cpuset.cpus', $hk);
    bh_set_file($j, BH_PROTECT_GROUP . '/memory.min', (string)$reserve);
    bh_set_file($j, BH_PROTECT_GROUP . '/memory.low', (string)$reserve);
  }
  /* oom_score_adj is no longer set (13h): a value set on emhttpd or nginx is inherited by everything they start (at
   * array start: dockerd, containerd, libvirtd, plugin event scripts and daemons), which then no OOM killer could take
   * and no removal would put back. What 13g set is put back here, also in enforce. */
  if ($j['adj']) bh_restore_adj($j);
  foreach ($procs as $p) {
    $role = bh_protect_role($p, $procs);
    $inGroup = $p['cg'] === '/' . BH_PROTECT_GROUP;
    $why = ($p['noargv'] ?? '') !== '' ? $p['noargv'] : ($p['argv_kept'] ?? '');
    $old = !empty($p['noargv_old']);
    if ($why !== '') {
      /* listed for the page. kept: the command line of an earlier scan is used, the process is handled as always.
         Not kept (never read): a role its program file and parent give (sshd) stands; without one nothing is done
         with it: not moved in or out of the group, not counted */
      $pr['unreadable_n'] = ($pr['unreadable_n'] ?? 0) + 1;
      if ($old) $pr['unreadable_old'] = ($pr['unreadable_old'] ?? 0) + 1;
      elseif (!bh_unknown($p)) $pr['unreadable_kept'] = ($pr['unreadable_kept'] ?? 0) + 1;
      if (count($pr['unreadable']) < 100) $pr['unreadable'][] = ['pid' => $p['pid'], 'comm' => $p['comm'], 'why' => $why, 'kept' => !$old && !bh_unknown($p), 'old' => $old];
      if (bh_unknown($p) && $role === null) continue;
    }
    if ($role === null || !bh_group_role($role)) {
      /* Everything else born in the group goes back to / at the next scan: children of emhttpd (docker, libvirt,
       * plugin scripts), php-fpm workers. Only a session forked by the protected sshd gets a minute, so that elogind
       * moves it into its own group first. */
      $session = ($procs[$p['ppid']] ?? null) !== null && bh_protect_role($procs[$p['ppid']]) === 'sshd';
      if ($own && $inGroup && (!$session || bh_age($p) > 60)) {
        if (bh_write_sys(bh_cg('cgroup.procs'), (string)$p['pid'])[0]) bh_syslog("moved {$p['comm']} (pid {$p['pid']}) back to / (not part of the protected set)");
      }
      if ($role === null) continue;
    }
    $adj = trim((string)bh_read(bh_proc($p['pid'] . '/oom_score_adj'), 32));
    $row = ['pid' => $p['pid'], 'comm' => $p['comm'], 'role' => $role, 'rss' => $p['rss'], 'cg' => $p['cg'], 'adj' => $adj, 'adj_target' => $adj, 'state' => ''];
    if (!bh_group_role($role)) $row['state'] = 'killer-only';
    elseif ($p['cg'] !== '/' && !$inGroup) $row['state'] = 'other-group';
    elseif ($mode === 'enforce' && !$own) $row['state'] = 'error';
    elseif ($own) $row['state'] = ($inGroup || bh_move($j, $p, BH_PROTECT_GROUP)[0]) ? 'protected' : 'error';
    else $row['state'] = $mode;
    if (bh_group_role($role)) $pr['rss'] += $p['rss'];   // the reserve covers the group's members
    $pr['procs'][] = $row;
  }
  if ($mode === 'enforce' && !$own) { $pr['state'] = 'error'; $pr['why'] = trim($pr['why'] . ' Not applied: the group ' . BH_PROTECT_GROUP . ' could not be created, or exists and was not made by Bulkhead (Bulkhead log).'); }
  $pr['housekeeping_cpus'] = $hk;
  $pr['php_fpm'] = bh_php_fpm_pool($procs);
  $plan['protect'] = $pr;

  /* Plugin groups */
  $mode = $cfg['PLUGIN_CAP_MODE'];
  $map = bh_plugin_map_cached();
  $patterns = bh_patterns($cfg['PLUGIN_PATTERNS']);
  $def = (int)bh_parse_size($cfg['PLUGIN_DEFAULT_CAP']);
  $by = [];
  foreach ($procs as $p) {
    $n = bh_plugin_of($p, $map, $patterns, $procs);
    if ($n !== null) $by[$n][] = $p;
  }
  $pown = $mode === 'enforce' && $by && bh_mkgroup($j, BH_PLUGIN_GROUP);
  if ($pown) {
    if ($hk !== '') bh_set_file($j, BH_PLUGIN_GROUP . '/cpuset.cpus', $hk);
    $sc = (string)bh_read(bh_cg(BH_PLUGIN_GROUP . '/cgroup.subtree_control'), 256);
    if (strpos($sc, 'memory') === false) bh_write_sys(bh_cg(BH_PLUGIN_GROUP . '/cgroup.subtree_control'), '+memory');
  }
  ksort($by);
  foreach ($by as $name => $list) {
    $rss = array_sum(array_column($list, 'rss'));
    $want = isset($caps['plugins'][$name]) ? (int)bh_parse_size($caps['plugins'][$name]) : $def;
    $rel = BH_PLUGIN_GROUP . '/' . $name;
    $row = ['name' => $name, 'procs' => count($list), 'comms' => array_values(array_unique(array_column($list, 'comm'))), 'rss' => $rss,
            'target' => $want, 'source' => isset($caps['plugins'][$name]) ? 'Caps tab' : 'default', 'state' => $mode, 'why' => '', 'stats' => bh_cg_stats($rel)];
    if ($mode === 'enforce') {
      if ($want < $rss) { $row['state'] = 'held'; $row['why'] = 'Not applied: its processes use ' . bh_fmt($rss) . ' (RSS), more than ' . bh_fmt($want) . '.'; }
      elseif (!$pown) { $row['state'] = 'error'; $row['why'] = 'The group ' . BH_PLUGIN_GROUP . ' could not be created, or exists and was not made by Bulkhead (Bulkhead log).'; }
      elseif (bh_mkgroup($j, $rel)) {
        [$ok, $e] = bh_set_file($j, "$rel/memory.max", (string)$want);
        foreach ($list as $p) if ($p['cg'] !== "/$rel") $ok = bh_move($j, $p, $rel)[0] && $ok;
        $row['state'] = $ok ? 'applied' : 'error'; $row['why'] = $ok ? '' : $e;
        $row['stats'] = bh_cg_stats($rel);
      }
    }
    $plan['plugins'][] = $row;
  }

  /* put back what an earlier enforce set, for every feature that is no longer enforced */
  $undo = [];
  if ($cfg['DOCKER_CAP_MODE'] !== 'enforce') $undo[] = '#^docker/memory\.max$#';
  if ($cfg['CONTAINER_CAP_MODE'] !== 'enforce') $undo[] = '#^docker/[0-9a-f]{64}/memory\.max$#';
  if ($undo) bh_restore_files($j, $undo);
  if ($cfg['PROTECT_MODE'] !== 'enforce') bh_restore_group($j, BH_PROTECT_GROUP, true);
  if ($cfg['PLUGIN_CAP_MODE'] !== 'enforce') bh_restore_group($j, BH_PLUGIN_GROUP, false);
  else bh_prune_plugin_groups($j, array_keys($by));
  bh_journal_save($j);
  bh_write_json(bh_state('plan.json'), $plan);
  return $plan;
}

function bh_age(array $p): float {
  $hz = 100;   // USER_HZ on x86-64 Linux; /proc/<pid>/stat field 22 counts in it
  $up = (float)explode(' ', (string)bh_read(bh_proc('uptime'), 64))[0];   // read per call: a daemon runs for weeks
  return $up - ((int)$p['start'] / $hz);
}

/* ---------- restore ---------- */
function bh_restore_files(array &$j, array $patterns): array {
  $done = [];
  foreach ($j['files'] as $rel => $e) {
    $hit = false;
    foreach ($patterns as $re) if (preg_match($re, $rel) === 1) $hit = true;
    if (!$hit) continue;
    $f = bh_cg($rel);
    $cur = bh_read($f, 64);
    if ($cur === null) { unset($j['files'][$rel]); continue; }   // the group is gone (container recreated, Docker stopped)
    $cur = trim($cur);
    if ($cur !== $e['set'] && $cur !== ($e['pending'] ?? null)) { $done[] = "$rel left at $cur (changed by someone else after Bulkhead set {$e['set']})"; unset($j['files'][$rel]); continue; }
    [$ok, $err] = bh_write_sys($f, $e['orig']);
    if ($ok) { bh_syslog("restored $rel = {$e['orig']}"); unset($j['files'][$rel]); $done[] = "$rel = {$e['orig']}"; }
    else $done[] = "could not restore $rel: $err";
  }
  return $done;
}

/* Put back the oom_score_adj values Bulkhead set (13g and older set -1000 on emhttpd and nginx); a process gone, or one
 * whose value someone else changed since, is dropped from the record; a failed write stays on record for the next try */
function bh_restore_adj(array &$j): array {
  $done = [];
  foreach ($j['adj'] as $k => $e) {
    [$pid, $start] = explode(':', $k, 2);
    $st = bh_read(bh_proc("$pid/stat"), 4096);
    $f = $st !== null && ($r = strrpos($st, ')')) !== false ? explode(' ', substr($st, $r + 2)) : [];
    if (($f[19] ?? null) === $start && trim((string)bh_read(bh_proc("$pid/oom_score_adj"), 32)) === (string)$e['set']) {
      if (bh_write_sys(bh_proc("$pid/oom_score_adj"), (string)$e['orig'])[0]) { $done[] = "oom_score_adj of {$e['comm']} (pid $pid) = {$e['orig']}"; bh_syslog("restored oom_score_adj of {$e['comm']} (pid $pid) = {$e['orig']}"); }
      else { $done[] = "could not restore oom_score_adj of {$e['comm']} (pid $pid); kept on record for the next try"; continue; }
    }
    unset($j['adj'][$k]);   // put back, or the process is gone, or someone else changed the value since
  }
  return $done;
}

/* Move every process out of one of our groups back where it came from (the root cgroup), put back oom_score_adj
 * values, then remove the groups. */
function bh_restore_group(array &$j, string $top, bool $adj): array {
  $done = [];
  /* oom_score_adj first and whatever happens to the group: a failed write stays on record for the next try */
  if ($adj) $done = bh_restore_adj($j);
  foreach ($j['moved'] as $k => $e) if (strpos($e['to'], "/$top") === 0) unset($j['moved'][$k]);
  /* only groups Bulkhead created, each checked on its own: a child someone else made inside ours is left alone */
  $dirs = [];
  if (isset($j['groups'][$top]) && is_dir(bh_cg($top))) {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(bh_cg($top), FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) if ($f->isDir() && isset($j['groups'][substr($f->getPathname(), strlen(bh_cg()) + 1)])) $dirs[] = $f->getPathname();
    $dirs[] = bh_cg($top);
  }
  foreach ($dirs as $dir) {
    foreach (array_filter(explode("\n", (string)bh_read("$dir/cgroup.procs", 1048576))) as $pid) {
      if (bh_write_sys(bh_cg('cgroup.procs'), $pid)[0]) $done[] = "pid $pid back to /";
      else $done[] = "could not move pid $pid back to /";
    }
  }
  /* values are put back before removal: a group a foreign child keeps alive must not stay capped without a record */
  foreach ($dirs as $dir) {
    $done = array_merge($done, bh_restore_files($j, ['~^' . preg_quote(substr($dir, strlen(bh_cg()) + 1), '~') . '/[^/]+$~']));
  }
  foreach ($dirs as $dir) {
    $rel = substr($dir, strlen(bh_cg()) + 1);
    if (@rmdir($dir)) { unset($j['groups'][$rel]); $done[] = "removed cgroup $rel"; bh_syslog("removed cgroup $rel"); }
    elseif (is_dir($dir)) $done[] = "could not remove $rel (not empty)";
    else unset($j['groups'][$rel]);
  }
  return $done;
}

/* plugin groups of plugins that have no process left (removed plugin, stopped daemon) are removed once empty */
function bh_prune_plugin_groups(array &$j, array $active): void {
  foreach (@scandir(bh_cg(BH_PLUGIN_GROUP)) ?: [] as $n) {
    $d = bh_cg(BH_PLUGIN_GROUP . "/$n");
    if ($n[0] === '.' || !is_dir($d) || in_array($n, $active, true) || !isset($j['groups'][BH_PLUGIN_GROUP . "/$n"])) continue;   // only groups Bulkhead made
    if (trim((string)bh_read("$d/cgroup.procs", 65536)) === '' && @rmdir($d)) {
      unset($j['groups'][BH_PLUGIN_GROUP . "/$n"]);
      foreach ($j['files'] as $rel => $e) if (strpos($rel, BH_PLUGIN_GROUP . "/$n/") === 0) unset($j['files'][$rel]);
      bh_syslog('removed cgroup ' . BH_PLUGIN_GROUP . "/$n (no process left)");
    }
  }
}

/* Everything Bulkhead changed, put back. Used by stop and by the plugin's removal. */
function bh_restore_all(bool $keepLimits = false): array {
  $j = bh_journal();
  $j += ['files' => [], 'adj' => [], 'moved' => [], 'groups' => []];
  $done = bh_restore_files($j, ['#^docker/#']);
  $done = array_merge($done, bh_restore_group($j, BH_PROTECT_GROUP, true), bh_restore_group($j, BH_PLUGIN_GROUP, false));
  $done = array_merge($done, bh_restore_files($j, ['#.#']));
  bh_journal_save($j);
  /* the web GUI request limits stay over a restart or an update of the plugin (two reloads less); they go at stop and removal */
  if (!$keepLimits) $done = array_merge($done, bh_wl_restore());
  return $done;
}

/* ---------- oomd ---------- */
function bh_oomd_args(array $cfg): array {
  /* built-in protection is by exact host identity (BH_NEVER_EXE, BH_IDENT, BH_MOVER_IDENT); --protect carries only the
     names the user listed, which match any process of that name (the setting says so) */
  $spec = fn(array $id) => implode('|', array_merge([$id[0]], array_map(fn($k, $v) => "$k=$v", array_keys($id[1]), $id[1]), isset($id[2]) ? ['ppid=' . $id[2]] : []));
  $idents = array_map(fn($e) => [$e, []], BH_NEVER_EXE);
  foreach (BH_IDENT as $ids) foreach ($ids as $id) $idents[] = $id;
  $protect = $cfg['OOM_PROTECT_EXTRA'] !== '' ? explode(',', $cfg['OOM_PROTECT_EXTRA']) : [];
  $a = [bh_p('/usr/local/sbin/bulkhead-oomd'), '--mode', $cfg['OOM_MODE'], '--min-pct', $cfg['OOM_MIN_PCT'], '--min-mb', $cfg['OOM_MIN_MB'],
        '--sustain', $cfg['OOM_SUSTAIN'], '--min-victim-mb', $cfg['OOM_MIN_VICTIM_MB'], '--state-dir', bh_state(),
        '--protect-ident', implode(';', array_unique(array_map($spec, $idents))), '--protect-tree', implode(';', array_map($spec, BH_MOVER_IDENT)),
        '--pool-ident', implode(';', array_map($spec, BH_POOL_IDENT))];
  if ($protect) array_push($a, '--protect', implode(',', array_unique($protect)));
  if ($cfg['PROTECT_VMS'] === 'yes') array_push($a, '--protect-cgroup', '/machine');
  return $a;
}

function bh_oomd_status(): array {
  $o = [];
  foreach (explode("\n", (string)bh_read(bh_state('oomd.status'), 8192)) as $l) if (preg_match('/^(\w+)=(.*)$/', $l, $m) === 1) $o[$m[1]] = $m[2];
  return $o;
}

/* ---------- sampling (RAM) ---------- */
function bh_append(string $file, string $header, array $rows): void {
  $f = bh_state($file);
  $new = !is_file($f);
  $h = @fopen($f, 'a');
  if ($h === false) { bh_log("cannot write $f"); return; }
  if ($new) fwrite($h, $header . "\n");
  foreach ($rows as $r) fwrite($h, implode(',', array_map(fn($v) => str_replace([',', "\n", '"'], '_', (string)$v), $r)) . "\n");
  fclose($h);
}

function bh_sample(array $cfg, array $plan, ?array $procs = null): void {
  $t = time();
  $m = bh_meminfo();
  $psi = bh_psi();
  $os = bh_oomd_status();
  bh_append('timeline.csv', 'time,MemTotal,MemAvailable,available,Shmem,Cached,SwapTotal,SwapFree,ARC,psi_some10,psi_full10,oomd_mode',
    [[$t, $m['MemTotal'] ?? 0, $m['MemAvailable'] ?? 0, $m['available'], $m['Shmem'] ?? 0, $m['Cached'] ?? 0, $m['SwapTotal'] ?? 0, $m['SwapFree'] ?? 0,
      $m['ARC'], $psi['some'][0] ?? 'NA', $psi['full'][0] ?? 'NA', $os['mode'] ?? ($cfg['OOM_MODE'] === 'off' ? 'off' : 'down')]]);
  $rows = [];
  $peaks = bh_read_json(bh_state('peaks.json')) ?? [];
  $add = function (string $kind, string $name, $cur, $max, $peak, array $ev, string $basis) use (&$rows, &$peaks, $t, $cfg) {
    $rows[] = [$t, $kind, $name, $cur ?? '', $max ?? '', $peak ?? '', $ev['oom'] ?? '', $ev['oom_kill'] ?? '', $ev['high'] ?? '', $ev['max'] ?? '', $basis];
    if (!is_int($cur)) return;
    $k = "$kind:$name";
    $e = $peaks[$k] ?? ['peak' => 0, 'peak_at' => 0, 'first' => $t, 'samples' => 0, 'daily' => []];
    if ($cur > $e['peak']) { $e['peak'] = $cur; $e['peak_at'] = $t; }
    $e['samples']++; $e['last'] = $t; $e['interval'] = (int)$cfg['SAMPLE_INTERVAL'];
    $day = date('Y-m-d', $t);
    $e['daily'][$day] = max($e['daily'][$day] ?? 0, $cur);
    if (count($e['daily']) > 14) $e['daily'] = array_slice($e['daily'], -14, null, true);
    /* the highest value of each hour, 7 days: lets a suggestion leave out the hours of a kill (bh_recommendations) */
    $hr = intdiv($t, 3600) * 3600;
    $e['hourly'] = $e['hourly'] ?? [];
    $e['hourly'][$hr] = max($e['hourly'][$hr] ?? 0, $cur);
    if (count($e['hourly']) > 168) $e['hourly'] = array_slice($e['hourly'], -168, null, true);
    $peaks[$k] = $e;
  };
  $d = bh_cg_stats('docker');
  if ($d['exists']) $add('docker', 'docker', $d['current'], $d['max'], $d['peak'], $d['events'], 'cgroup');
  foreach ($plan['containers'] ?? [] as $c) {
    $s = bh_cg_stats('docker/' . $c['id']);
    if ($s['exists']) $add('container', $c['name'], $s['current'], $s['max'], $s['peak'], $s['events'], 'cgroup');
  }
  foreach ($plan['plugins'] ?? [] as $p) {
    $s = bh_cg_stats(BH_PLUGIN_GROUP . '/' . $p['name']);
    if ($s['exists'] && is_int($s['current'])) $add('plugin', $p['name'], max($s['current'], $p['rss']), $s['max'], $s['peak'], $s['events'], 'cgroup+rss');
    else $add('plugin', $p['name'], $p['rss'], null, null, [], 'rss');
  }
  $pr = $plan['protect'] ?? [];
  $s = bh_cg_stats(BH_PROTECT_GROUP);
  $add('protected', 'protected', $s['exists'] && is_int($s['current'] ?? null) ? $s['current'] : (int)($pr['rss'] ?? 0), $s['max'] ?? null, $s['peak'] ?? null, $s['events'] ?? [], $s['exists'] ? 'cgroup' : 'rss');
  bh_append('groups.csv', 'time,kind,name,current,max,peak,oom,oom_kill,high,max_events,basis', $rows);
  bh_write_json(bh_state('peaks.json'), $peaks);
  /* the 10 largest processes, labelled by where they live; never their arguments */
  $procs = $procs ?? bh_procs();
  usort($procs, fn($a, $b) => $b['rss'] <=> $a['rss']);
  $names = bh_read_json(bh_state('names.json')) ?? [];
  $top = [];
  foreach (array_slice($procs, 0, 10) as $p) $top[] = [$t, $p['pid'], $p['comm'], $p['rss'], bh_label($p['cg'], $names)];
  bh_append('procs.csv', 'time,pid,comm,rss,where', $top);
}

function bh_label(string $cg, array $names): string {
  if (preg_match('#^/docker/([0-9a-f]{64})#', $cg, $m) === 1) return 'container ' . ($names[$m[1]] ?? substr($m[1], 0, 12));
  if (strpos($cg, '/' . BH_PLUGIN_GROUP . '/') === 0) return 'plugin ' . substr($cg, strlen(BH_PLUGIN_GROUP) + 2);
  if ($cg === '/' . BH_PROTECT_GROUP) return 'protected';
  if (strpos($cg, '/machine') === 0) return 'VM';
  if ($cg === '/') return 'host';
  if (preg_match('#^/\d+$#', $cg) === 1) return 'session';
  return 'other';
}

/* read a CSV of ours into rows keyed by its header; only rows newer than $since */
function bh_csv(string $file, int $since = 0, int $maxBytes = 50000000): array {
  $f = bh_state($file);
  $h = @fopen($f, 'r');
  if ($h === false) return [];
  $head = fgetcsv($h, 0, ',', '"', '');
  if (!$head) { fclose($h); return []; }
  $size = (int)@filesize($f);
  if ($size > $maxBytes) fseek($h, $size - $maxBytes);
  $rows = [];
  while (($r = fgetcsv($h, 0, ',', '"', '')) !== false) {
    if (count($r) !== count($head)) continue;
    $row = array_combine($head, $r);
    if ((int)$row['time'] >= $since || !ctype_digit((string)$row['time'])) $rows[] = $row;
  }
  fclose($h);
  return $rows;
}

/* groups.csv since $since in one pass, as [kind][name] => [[time, current]...] with the highest sample of each $step
 * seconds: a day at 10 s sampling with 50 containers is 440 000 rows, which as rows would not fit PHP's memory limit */
function bh_group_series(int $since, int $step = 60, int $maxBytes = 50000000): array {
  $f = bh_state('groups.csv');
  $h = @fopen($f, 'r');
  if ($h === false) return [];
  $head = fgetcsv($h, 0, ',', '"', '');
  $ix = is_array($head) ? array_flip($head) : [];
  if (!isset($ix['time'], $ix['kind'], $ix['name'], $ix['current'])) { fclose($h); return []; }
  $size = (int)@filesize($f);
  if ($size > $maxBytes) { fseek($h, $size - $maxBytes); fgets($h); }
  $o = [];
  while (($r = fgetcsv($h, 0, ',', '"', '')) !== false) {
    if (count($r) !== count($head)) continue;
    $t = $r[$ix['time']]; $v = $r[$ix['current']];
    if (!ctype_digit($t) || !ctype_digit($v) || (int)$t < $since) continue;
    $k = $r[$ix['kind']]; $n = $r[$ix['name']]; $b = intdiv((int)$t, $step);
    if (!isset($o[$k][$n][$b]) || (int)$v > $o[$k][$n][$b][1]) $o[$k][$n][$b] = [(int)$t, (int)$v];
  }
  fclose($h);
  foreach ($o as $k => $names) foreach ($names as $n => $pts) $o[$k][$n] = array_values($pts);
  return $o;
}

/* drop rows older than the retention; the files are in RAM and rewritten line by line (never read whole) */
function bh_trim_file(string $f, int $cut, int $keepLast = 0): void {
  $in = @fopen($f, 'r');
  if ($in === false) return;
  $tmp = "$f.tmp." . getmypid();
  $out = @fopen($tmp, 'w');
  if ($out === false) { fclose($in); return; }
  $head = fgets($in);
  if ($head !== false) fwrite($out, $head);
  $dropped = 0; $kept = [];
  while (($l = fgets($in)) !== false) {
    if ($keepLast > 0) { $kept[] = $l; if (count($kept) > $keepLast) { array_shift($kept); $dropped++; } continue; }
    if ((int)$l >= $cut) fwrite($out, $l); else $dropped++;
  }
  foreach ($kept as $l) fwrite($out, $l);
  fclose($in); fclose($out);
  if ($dropped > 0) @rename($tmp, $f); else @unlink($tmp);
}

function bh_trim(): void {
  foreach (['timeline.csv' => BH_TIMELINE_KEEP, 'groups.csv' => BH_DETAIL_KEEP, 'procs.csv' => BH_DETAIL_KEEP] as $file => $keep) {
    if (is_file(bh_state($file))) bh_trim_file(bh_state($file), time() - $keep);
  }
  $kills = glob(bh_state('kills/*.txt')) ?: [];
  sort($kills);
  foreach (array_slice($kills, 0, max(0, count($kills) - BH_KILL_FILES_KEEP)) as $k) @unlink($k);
  if (is_file(bh_state('kills.csv'))) bh_trim_file(bh_state('kills.csv'), 0, 1000);
}

/* ---------- flash copy (hourly, never per sample) ---------- */
function bh_diag_files(): array {
  $files = [];
  foreach (['timeline.csv', 'groups.csv', 'procs.csv', 'kills.csv', 'peaks.json', 'names.json', 'notified.json'] as $f) if (is_file(bh_state($f))) $files[] = $f;
  $kills = glob(bh_state('kills/*.txt')) ?: [];
  sort($kills);
  foreach (array_slice($kills, -50) as $k) $files[] = 'kills/' . basename($k);
  return $files;
}

/* One archive on the flash drive, replaced as a whole: 1 file write per flush. Skipped when nothing changed. */
function bh_flush(bool $force = false): array {
  $files = bh_diag_files();
  if (!$files) return [false, 'nothing to copy'];
  $sig = '';
  foreach ($files as $f) $sig .= $f . ':' . @filesize(bh_state($f)) . ':' . @filemtime(bh_state($f)) . ';';
  $sig = md5($sig);
  if (!$force && trim((string)bh_read(bh_state('.flushed'), 64)) === $sig) return [false, 'unchanged since the last copy'];
  $dst = bh_flash('diag/bulkhead-diag.tar.gz');
  if (!is_dir(dirname($dst)) && !@mkdir(dirname($dst), 0755, true)) return [false, 'cannot create ' . dirname($dst)];
  $tmp = bh_state('.diag.tar.gz');
  $cmd = array_merge(['tar', '-C', bh_state(), '-czf', $tmp], $files);
  $p = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
  if (!is_resource($p) || proc_close($p) !== 0 || !is_file($tmp)) { @unlink($tmp); return [false, 'tar failed']; }
  $size = (int)filesize($tmp);
  $ftmp = "$dst.tmp." . getmypid();
  $ok = $size > 0 && @copy($tmp, $ftmp) && (int)@filesize($ftmp) === $size && @rename($ftmp, $dst);
  @unlink($tmp);
  if (!$ok) { @unlink($ftmp); return [false, 'cannot write ' . $dst]; }
  bh_write_atomic(bh_state('.flushed'), $sig);
  return [true, 'copied ' . count($files) . ' files, ' . bh_fmt($size) . ' to ' . $dst];
}

/* at start: an empty RAM state takes the last flash copy, so history survives a reboot */
function bh_seed(): string {
  $src = bh_flash('diag/bulkhead-diag.tar.gz');
  if (is_file(bh_state('timeline.csv')) || !is_file($src)) return '';
  @mkdir(bh_state(), 0755, true);
  $p = proc_open(['tar', '-C', bh_state(), '--no-same-owner', '-xzf', $src], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
  $ok = is_resource($p) && proc_close($p) === 0;
  return $ok ? 'history restored from ' . $src : 'could not read ' . $src;
}

/* ---------- kills ---------- */
function bh_kills(int $limit = 200): array {
  $rows = bh_csv('kills.csv');
  $names = bh_read_json(bh_state('names.json')) ?? [];
  $out = [];
  foreach (array_reverse(array_slice($rows, -$limit)) as $r) {
    $r['where'] = bh_label($r['cgroup'] ?? '/', $names);
    $out[] = $r;
  }
  return $out;
}

function bh_kill_snapshot(string $name): ?string {
  if (preg_match('/^\d{8}-\d{6}-(kill|would-kill|no-victim)-\d+\.txt$/', $name) !== 1) return null;
  return bh_read(bh_state("kills/$name"), 262144);
}

/* New lines of kills.csv become Unraid notifications: every kill at once, would-kill and no-victim at most one per 10 min.
 * Lines are recognised by time and pid, not by count, so trimming the file never sends old ones again. */
function bh_notify_kills(array $cfg, bool $send = true): array {
  $state = bh_read_json(bh_state('notified.json')) ?? [];
  $state += ['last_time' => null, 'last_keys' => [], 'last_warn' => 0];
  $rows = bh_csv('kills.csv');
  if ($state['last_time'] === null) {   // first run: what is already there was before this daemon, nothing is sent for it
    $last = end($rows);
    $state['last_time'] = $last ? (int)strtotime($last['time']) : 0;
    $state['last_keys'] = $last ? [$last['time'] . '|' . $last['pid']] : [];
    bh_write_json(bh_state('notified.json'), $state);
    return [];
  }
  $new = [];
  foreach ($rows as $r) {
    $t = (int)strtotime($r['time']);
    $k = $r['time'] . '|' . $r['pid'];
    if ($t > $state['last_time'] || ($t === $state['last_time'] && !in_array($k, $state['last_keys'], true))) $new[] = $r;
  }
  $state += ['pending' => []];
  if (!$new && !$state['pending']) return [];
  $sent = [];
  $names = bh_read_json(bh_state('names.json')) ?? [];
  foreach ($new as $r) {
    $t = (int)strtotime($r['time']);
    if ($t > $state['last_time']) { $state['last_time'] = $t; $state['last_keys'] = []; }
    $state['last_keys'][] = $r['time'] . '|' . $r['pid'];
    $where = bh_label($r['cgroup'], $names);
    $rss = bh_fmt((int)$r['rss_kB'] * 1024);
    $avail = bh_fmt((int)$r['available_kB'] * 1024) . ' available, threshold ' . bh_fmt((int)$r['threshold_kB'] * 1024);
    if ($r['action'] === 'kill') {
      $sent[] = ["Bulkhead killed {$r['comm']} ($where, $rss)", "Memory was low ($avail). Pid {$r['pid']}, {$r['exe']}. Details: Bulkhead, Kill log.", 'alert'];
    } elseif (time() - (int)$state['last_warn'] >= 600) {
      $subj = $r['action'] === 'would-kill' ? "Bulkhead (observe) would kill {$r['comm']} ($where, $rss)" : 'Bulkhead: memory low, no process large enough to kill';
      $sent[] = [$subj, "Memory was low ($avail). Nothing was killed" . ($r['action'] === 'would-kill' ? ': the killer is in observe mode.' : ': the memory is held elsewhere (Shmem ' . bh_fmt((int)$r['Shmem_kB'] * 1024) . ').') . ' Details: Bulkhead, Kill log.', 'warning'];
      $state['last_warn'] = time();
    }
  }
  if ($send && $cfg['NOTIFY'] === 'yes') {
    $queue = array_merge((array)$state['pending'], array_map(fn($x) => [$x[0], $x[1], $x[2], 0], $sent));
    $state['pending'] = [];
    foreach ($queue as $i => [$s, $d, $lvl, $tries]) {
      if ($i > 0) sleep(1);   // Unraid names a notification by event and second and drops a second one in the same second
      $cmd = [bh_p('/usr/local/emhttp/webGui/scripts/notify'), '-e', 'Bulkhead', '-s', $s, '-d', $d, '-i', $lvl, '-l', '/Settings/Bulkhead'];
      $p = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
      if (!is_resource($p) || proc_close($p) !== 0) {
        bh_log("notify failed (try " . ($tries + 1) . " of 5): $s");
        if ($tries + 1 < 5) $state['pending'][] = [$s, $d, $lvl, $tries + 1];
      }
    }
  }
  bh_write_json(bh_state('notified.json'), $state);
  return $sent;
}

/* ---------- recommendations ---------- */
function bh_observed(array $e): int { return (int)$e['samples'] * (int)($e['interval'] ?? 60); }

function bh_recommend(int $peak, float $factor): int { return max(128 * BH_MiB, bh_round_up((int)ceil($peak * $factor), 64 * BH_MiB)); }

/* Times (epoch) at which memory was under the kill threshold: kill, would-kill and no-victim lines of kills.csv. */
function bh_incidents(): array {
  $o = [];
  foreach (bh_csv('kills.csv') as $r) {
    if (!in_array($r['action'] ?? '', ['kill', 'would-kill', 'no-victim'], true)) continue;
    $t = strtotime((string)$r['time']);
    if ($t !== false) $o[] = $t;
  }
  sort($o);
  return $o;
}

/* The peak of a peaks.json entry without the hours of an incident: a peak that came with a kill or a would-kill is the
 * runaway itself, not what the group needs, and a cap from it would be too large to stop the next one. An hour counts as
 * an incident's when it begins less than an hour after it and ends less than an hour before it. Days older than the
 * hourly record count by their daily maximum, unless an incident fell on that day. Returns [peak, peak_at, left out:
 * [value, time, incident] or null]; peak_at is null when it came from a daily maximum. */
function bh_clean_peak(?array $e, array $inc): array {
  $peak = (int)($e['peak'] ?? 0); $at = (int)($e['peak_at'] ?? 0);
  $near = function (int $from, int $to) use ($inc): ?int { foreach ($inc as $t) if ($t >= $from - 3600 && $t < $to + 3600) return $t; return null; };
  if ($peak <= 0 || !$inc || ($hit = $near($at, $at)) === null) return [$peak, $at ?: null, null];
  $best = 0; $bestAt = null;
  $hourly = $e['hourly'] ?? [];
  foreach ($hourly as $h => $v) if ($near((int)$h, (int)$h + 3600) === null && (int)$v > $best) { $best = (int)$v; $bestAt = (int)$h; }
  $oldest = $hourly ? min(array_map('intval', array_keys($hourly))) : PHP_INT_MAX;
  /* every day an incident's hour before or after touches (23:50 and 00:10 are one incident) */
  $days = [];
  foreach ($inc as $t) foreach ([$t - 3600, $t, $t + 3600] as $x) $days[date('Y-m-d', $x)] = true;
  $days[date('Y-m-d', $at)] = true;
  foreach ($e['daily'] ?? [] as $day => $v) {
    $ds = strtotime("$day 00:00:00");
    if ($ds === false || $ds + 86400 > $oldest || isset($days[$day])) continue;
    if ((int)$v > $best) { $best = (int)$v; $bestAt = null; }
  }
  return [$best, $bestAt, [$peak, $at, $hit]];
}

function bh_recommendations(array $cfg, array $plan): array {
  $peaks = bh_read_json(bh_state('peaks.json')) ?? [];
  $f = (float)$cfg['RECOMMEND_FACTOR'];
  $total = (int)(bh_meminfo()['MemTotal'] ?? 0);
  $inc = bh_incidents();
  $when = fn(int $t) => date('M j H:i', $t);
  $left = fn(?array $x) => $x ? '; left out: the peak ' . bh_fmt($x[0]) . ' of ' . $when($x[1]) . ', within an hour of a kill or would-kill (' . $when($x[2]) . ')' : '';
  $row = function (string $k, ?int $since_start) use ($peaks, $f, $inc, $when, $left) {
    $e = $peaks[$k] ?? null;
    $ours = $e['peak'] ?? 0;
    [$clean, , $out] = bh_clean_peak($e, $inc);
    /* memory.peak since the container started carries no time: with any incident on record it may be the runaway */
    $ss = (int)$since_start;
    $ssOut = $ss > $clean && $inc ? $ss : 0;
    $basis = $ssOut ? $clean : max($clean, $ss);
    $obs = $e ? bh_observed($e) : 0;
    $reason = $basis > 0 ? 'peak ' . bh_fmt($basis) . ($basis === $clean ? ' (sampled)' : ' (memory.peak since start)') . " × $f" : 'no peak without a kill or would-kill yet';
    $reason .= $left($out) . ($ssOut ? '; left out: memory.peak since start ' . bh_fmt($ssOut) . ', which can come from the kill or would-kill of ' . $when(end($inc)) : '');
    return ['peak' => $ours ?: null, 'peak_at' => $e['peak_at'] ?? null, 'peak_since_start' => $since_start, 'observed_s' => $obs,
            'first' => $e['first'] ?? null, 'enough' => $obs >= 86400, 'suggest' => $basis > 0 ? bh_recommend($basis, $f) : null,
            'left_out' => $out !== null || $ssOut > 0,
            'reason' => $basis > 0 || $out !== null || $ssOut ? $reason : ''];
  };
  $out = ['factor' => $f, 'containers' => [], 'plugins' => [], 'docker' => null];
  foreach ($plan['containers'] ?? [] as $c) {
    $r = $row('container:' . $c['name'], is_int($c['stats']['peak'] ?? null) ? $c['stats']['peak'] : null);
    $out['containers'][] = $r + ['name' => $c['name'], 'own_limit' => $c['own_limit'], 'current' => $c['stats']['current'] ?? null, 'target' => $c['target'], 'state' => $c['state'], 'why' => $c['why'], 'source' => $c['source']];
  }
  foreach ($plan['plugins'] ?? [] as $p) {
    $r = $row('plugin:' . $p['name'], null);
    $out['plugins'][] = $r + ['name' => $p['name'], 'procs' => $p['procs'], 'comms' => $p['comms'], 'current' => $p['rss'], 'target' => $p['target'], 'state' => $p['state'], 'why' => $p['why'], 'source' => $p['source']];
  }
  $d = $plan['docker'] ?? [];
  if (!empty($d['stats']['exists'])) {
    $e = $peaks['docker:docker'] ?? null;
    $ours = $e['peak'] ?? 0;
    [$clean, , $dout] = bh_clean_peak($e, $inc);
    $sug = $clean > 0 ? min(bh_recommend($clean, $f), (int)floor($total * 0.9 / BH_MiB) * BH_MiB) : null;
    $out['docker'] = ['peak' => $ours ?: null, 'peak_at' => $e['peak_at'] ?? null, 'peak_since_start' => $d['stats']['peak'] ?? null,
      'observed_s' => $e ? bh_observed($e) : 0, 'enough' => $e && bh_observed($e) >= 86400, 'current' => $d['stats']['current'] ?? null,
      'target' => $d['target'], 'state' => $d['state'], 'suggest' => $sug, 'left_out' => $dout !== null,
      'reason' => ($clean > 0 ? 'sampled peak ' . bh_fmt($clean) . " × $f, at most 90% of RAM (" . bh_fmt((int)floor($total * 0.9)) . ')' : ($dout !== null ? 'no peak without a kill or would-kill yet' : '')) . $left($dout)];
  }
  return $out;
}

/* ---------- assessments ---------- */
/* least-squares slope in bytes per hour of (time, value) points */
function bh_slope(array $pts): ?float {
  $n = count($pts);
  if ($n < 5) return null;
  $sx = $sy = $sxx = $sxy = 0.0;
  $t0 = $pts[0][0];
  foreach ($pts as [$x, $y]) { $x = ($x - $t0) / 3600; $sx += $x; $sy += $y; $sxx += $x * $x; $sxy += $x * $y; }
  $den = $n * $sxx - $sx * $sx;
  return $den == 0 ? null : ($n * $sxy - $sx * $sy) / $den;
}

/* The steepest least-squares slope (bytes per hour) over any stretch of at most $win seconds that has at least $minSpan
 * seconds and 5 samples: [slope, from, to] or null. Points in time order. Prefix sums keep it linear in the number of
 * samples (a day of them per container at every page load); hours and MiB keep the sums small enough for a double. */
function bh_steepest(array $pts, int $win = 3600, int $minSpan = 1800): ?array {
  $n = count($pts);
  if ($n < 5) return null;
  $t0 = $pts[0][0];
  $X = $Y = $XX = $XY = [0.0];
  foreach ($pts as $i => [$t, $v]) {
    $x = ($t - $t0) / 3600; $y = $v / BH_MiB;
    $X[] = $X[$i] + $x; $Y[] = $Y[$i] + $y; $XX[] = $XX[$i] + $x * $x; $XY[] = $XY[$i] + $x * $y;
  }
  /* the longest window (up to $win) ending at each sample: shorter windows inside it would rank a step, such as a
   * transcode starting, above an hour-long climb, and the climb is what runs a server out of memory */
  $best = null; $lo = 0;
  for ($hi = 0; $hi < $n; $hi++) {
    while ($pts[$hi][0] - $pts[$lo][0] > $win) $lo++;
    $k = $hi - $lo + 1;
    if ($k < 5 || $pts[$hi][0] - $pts[$lo][0] < $minSpan) continue;
    $sx = $X[$hi + 1] - $X[$lo]; $sy = $Y[$hi + 1] - $Y[$lo]; $sxx = $XX[$hi + 1] - $XX[$lo]; $sxy = $XY[$hi + 1] - $XY[$lo];
    $den = $k * $sxx - $sx * $sx;
    if ($den <= 1e-9) continue;
    $sl = ($k * $sxy - $sx * $sy) / $den * BH_MiB;
    /* equal slopes (a steady climb seen through shorter and longer windows) keep the longest window */
    $tie = $best !== null && abs($sl - $best[0]) <= abs($best[0]) * 1e-6;
    if ($best === null || (!$tie && $sl > $best[0]) || ($tie && $pts[$hi][0] - $pts[$lo][0] > $best[2] - $best[1])) $best = [$sl, $pts[$lo][0], $pts[$hi][0]];
  }
  return $best;
}

/* Gaps in the timeline of the last 24 h: Bulkhead samples every SAMPLE_INTERVAL seconds, so a gap of three intervals
 * (at least 3 minutes) means the daemon did not run, or the server was stalled. A gap across a boot is a restart.
 * Returns [from, to, psi full avg10 before, after, available before, after] per gap (null where not recorded: a kernel
 * without PSI writes NA), and the highest psi full avg10 of the day as [value, time]. */
function bh_gaps(array $cfg): array {
  $min = max(180, 3 * (int)$cfg['SAMPLE_INTERVAL']);
  $up = bh_read(bh_proc('uptime'), 128);
  $boot = $up !== null && preg_match('/^(\d+)/', $up, $m) === 1 ? time() - (int)$m[1] : null;
  $pts = []; $top = null;
  foreach (bh_csv('timeline.csv', time() - 86400) as $r) {
    if (!ctype_digit((string)$r['time'])) continue;
    $t = (int)$r['time'];
    $f = is_numeric($r['psi_full10'] ?? '') ? (float)$r['psi_full10'] : null;
    $av = ctype_digit((string)($r['available'] ?? '')) ? (int)$r['available'] : null;
    if ($f !== null && ($top === null || $f > $top[0])) $top = [$f, $t];
    $pts[] = [$t, $f, $av];
  }
  /* a gap is also three times the spacing of the samples next to it: after a change of SAMPLE_INTERVAL the older,
   * sparser samples are the schedule of their time, not missed samples. The spacing on each side is the smallest of
   * the 3 next to it, so a second gap close by does not count as the schedule. */
  $iv = (int)$cfg['SAMPLE_INTERVAL'];
  $n = count($pts);
  $sp = function (int $from, int $step) use ($pts, $n, $iv): int {
    $m = null;
    for ($k = 0, $j = $from; $k < 3 && $j >= 1 && $j < $n; $k++, $j += $step) $m = min($m ?? PHP_INT_MAX, $pts[$j][0] - $pts[$j - 1][0]);
    return $m ?? $iv;
  };
  /* 3 or more spacings in a row of the same length (within 10%) are a schedule that was in force, not missed samples */
  $run = function (int $i) use ($pts, $n): int {
    $d = $pts[$i][0] - $pts[$i - 1][0]; $c = 1;
    for ($j = $i - 1; $j >= 1 && abs(($pts[$j][0] - $pts[$j - 1][0]) - $d) <= $d / 10; $j--) $c++;
    for ($j = $i + 1; $j < $n && abs(($pts[$j][0] - $pts[$j - 1][0]) - $d) <= $d / 10; $j++) $c++;
    return $c;
  };
  $gaps = [];
  for ($i = 1; $i < $n; $i++) {
    [$t0, $f0, $a0] = $pts[$i - 1]; [$t1, $f1, $a1] = $pts[$i];
    if ($t1 - $t0 >= max($min, 3 * $sp($i - 1, -1), 3 * $sp($i + 1, 1)) && $run($i) < 3 && !($boot !== null && $boot > $t0 && $boot < $t1)) $gaps[] = [$t0, $t1, $f0, $f1, $a0, $a1];
  }
  return [$gaps, $top];
}

function bh_assessments(array $cfg, array $plan, array $cfgErrors = []): array {
  $a = [];
  $add = function (string $lvl, string $text, string $cause, string $source) use (&$a) { $a[] = compact('lvl', 'text', 'cause', 'source'); };
  $m = bh_meminfo();
  $os = bh_oomd_status();
  $total = (int)($m['MemTotal'] ?? 0);
  foreach ($cfgErrors as $e) $add('act', "Setting not used: $e.", 'The settings file has a value Bulkhead does not accept.', bh_flash('bulkhead.cfg'));
  foreach ($plan['errors'] ?? [] as $e) $add('act', $e, 'Checked at every scan.', '/sys/fs/cgroup/cgroup.controllers');
  $modes = ['Docker cap' => 'DOCKER_CAP_MODE', 'Container caps' => 'CONTAINER_CAP_MODE', 'Plugin caps' => 'PLUGIN_CAP_MODE', 'Protection' => 'PROTECT_MODE', 'Early OOM killer' => 'OOM_MODE'];
  $obs = array_keys(array_filter($modes, fn($k) => $cfg[$k] === 'observe'));
  if ($obs) $add('info', 'Observe mode: ' . implode(', ', $obs) . '. Nothing of these is enforced; the Caps and Kill log tabs show what enforce would do.', 'Fresh installs start in observe so you can judge the caps from your own data first.', 'Settings tab');

  /* the early OOM killer */
  $since = time() - 86400;
  $kills = array_filter(bh_kills(500), fn($r) => strtotime($r['time']) >= $since);
  if ($cfg['OOM_MODE'] !== 'off') {
    $age = isset($os['epoch']) ? time() - (int)$os['epoch'] : null;
    if ($age === null || $age > 30) $add('act', 'The early OOM killer is not running' . ($age !== null ? ' (last status ' . $age . ' s ago)' : '') . '.', 'bulkhead-oomd writes its status every 5 s.', bh_state('oomd.status'));
    else {
      $thr = (int)$os['threshold_kB'] * 1024; $av = (int)$os['available_kB'] * 1024;
      $lvl = $av < $thr * 2 ? 'watch' : 'ok';
      $add($lvl, 'Available memory ' . bh_fmt($av) . ', ' . bh_fmt($av - $thr) . ' above the kill threshold ' . bh_fmt($thr) . ' (' . $cfg['OOM_MODE'] . ').',
        'Available = MemAvailable ' . bh_fmt((int)$os['MemAvailable_kB'] * 1024) . ' + reclaimable ZFS ARC ' . bh_fmt((int)$os['ARC_reclaimable_kB'] * 1024) . '; threshold = the smaller of ' . $cfg['OOM_MIN_PCT'] . '% of RAM and ' . $cfg['OOM_MIN_MB'] . ' MiB.', bh_state('oomd.status') . ', /proc/meminfo');
    }
  }
  $by = [];
  foreach ($kills as $k) $by[$k['action']][] = ($k['comm'] ?? '?') . ' (' . ($k['where'] ?? '?') . ')';
  if (!empty($by['kill'])) $add('act', count($by['kill']) . ' kill(s) in the last 24 h: ' . implode(', ', array_unique($by['kill'])) . '.', 'Memory stayed below the threshold for ' . $cfg['OOM_SUSTAIN'] . ' s.', bh_state('kills.csv'));
  if (!empty($by['would-kill'])) $add('watch', count($by['would-kill']) . ' would-kill(s) in the last 24 h: ' . implode(', ', array_unique($by['would-kill'])) . '. If these are the processes you would want gone, enforce is safe to consider.', 'Observe mode logs what it would kill, at most once a minute.', bh_state('kills.csv'));
  if (!empty($by['no-victim'])) $add('act', 'Memory was low ' . count($by['no-victim']) . ' time(s) in the last 24 h while no process was large enough to kill: memory was held elsewhere (Shmem, tmpfs, kernel).', 'The largest candidate was under ' . $cfg['OOM_MIN_VICTIM_MB'] . ' MiB.', bh_state('kills.csv'));

  /* timeline: host trend, Shmem */
  $tl = bh_csv('timeline.csv', time() - 3600);
  $pts = array_map(fn($r) => [(int)$r['time'], (int)$r['available']], $tl);
  $sl = bh_slope($pts);
  if ($sl !== null && $sl < -256 * BH_MiB && isset($os['threshold_kB'])) {
    $hrs = ((int)($m['available'] ?? 0) - (int)$os['threshold_kB'] * 1024) / -$sl;
    $add($hrs < 6 ? 'act' : 'watch', 'Available memory is falling ' . bh_fmt((int)-$sl) . '/h; at this rate it reaches the kill threshold in ' . sprintf('%.1f', max(0, $hrs)) . ' h.', 'Least-squares slope over the last hour (' . count($pts) . ' samples).', bh_state('timeline.csv'));
  }
  $sh = (int)($m['Shmem'] ?? 0);
  if ($total > 0) {
    $share = $sh / $total;
    $add($share >= 0.15 ? 'watch' : 'ok', 'Shmem ' . bh_fmt($sh) . ' (' . round($share * 100) . '% of RAM).', 'Shared memory and tmpfs (RAM disks) cannot be freed by killing a process.', '/proc/meminfo Shmem');
  }

  /* stalls: a gap in the samples with memory pressure on either side of it */
  $when = fn(int $t) => date('M j H:i', $t);
  $mins = fn(int $s) => $s >= 5400 ? sprintf('%.1f h', $s / 3600) : (int)round($s / 60) . ' minutes';
  [$gaps, $top] = bh_gaps($cfg);
  $incAll = array_values(array_filter(bh_kills(500), fn($r) => in_array($r['action'] ?? '', ['kill', 'would-kill', 'no-victim'], true)));
  $stalled = false;
  /* without PSI (Unraid 7.3 kernels have none) the memory sign is available memory under twice the early OOM threshold */
  $low = 2 * min((int)($total * (int)$cfg['OOM_MIN_PCT'] / 100), (int)$cfg['OOM_MIN_MB'] * BH_MiB);
  foreach ($gaps as [$g0, $g1, $fb, $fa, $ab, $aa]) {
    $noPsi = $fb === null && $fa === null;
    $short = $noPsi && $total > 0 && (($ab !== null && $ab < $low) || ($aa !== null && $aa < $low));
    $hi = max((float)$fb, (float)$fa);
    $end = null;
    foreach ($incAll as $k) { $kt = strtotime((string)$k['time']); if ($kt !== false && $kt >= $g0 && $kt <= $g1 + 300 && ($end === null || $kt > $end['t'])) $end = $k + ['t' => $kt]; }
    $span = 'No samples from ' . $when($g0) . ' to ' . $when($g1) . ' (' . $mins($g1 - $g0) . ')';
    $psiTxt = $noPsi ? 'available memory was ' . ($ab === null ? 'not recorded' : bh_fmt($ab)) . ' before the gap and ' . ($aa === null ? 'not recorded' : bh_fmt($aa)) . ' after it (no PSI on this kernel)'
      : 'memory pressure (PSI full avg10) was ' . ($fb === null ? 'not recorded' : sprintf('%.0f%%', $fb)) . ' before the gap and ' . ($fa === null ? 'not recorded' : sprintf('%.0f%%', $fa)) . ' after it';
    $killTxt = $end ? '; ' . ($end['action'] === 'kill' ? 'a kill' : ($end['action'] === 'would-kill' ? 'a would-kill' : 'a no-victim')) . ' of ' . ($end['comm'] ?? '?') . ' (' . ($end['where'] ?? '?') . ') at ' . date('H:i', $end['t']) : '';
    if ($short) { $stalled = true; $add('act', "Stall: $span; $psiTxt$killTxt. The server was most likely frozen for lack of memory: Bulkhead samples every " . $cfg['SAMPLE_INTERVAL'] . ' s and could not.', 'This kernel has no PSI, so the sign is available memory under ' . bh_fmt($low) . ' (twice the early OOM threshold) next to a gap in the samples (a gap across a boot is not counted).', bh_state('timeline.csv')); }
    elseif ($hi >= 10) { $stalled = true; $add('act', "Stall: $span; $psiTxt$killTxt. The server was most likely frozen for lack of memory: Bulkhead samples every " . $cfg['SAMPLE_INTERVAL'] . ' s and could not.', 'PSI full is the share of time in which every task waited for memory; 10% or more next to a gap in the samples means the gap was a stall, not a stop of Bulkhead (a gap across a boot is not counted).', bh_state('timeline.csv') . ', /proc/pressure/memory'); }
    elseif ($end) { $stalled = true; $add('watch', "Possible stall: $span$killTxt; $psiTxt.", 'A gap in the samples that ends with a kill, a would-kill or a no-victim: memory ran short around it.', bh_state('timeline.csv') . ', ' . bh_state('kills.csv')); }
    else $add('info', "$span; $psiTxt. Bulkhead was stopped (an update or a restart of the daemon), or the server stalled.", 'Bulkhead samples every ' . $cfg['SAMPLE_INTERVAL'] . ' s; ' . ($noPsi ? 'plenty of available memory' : 'low pressure') . ' on both sides points to a stop of the daemon.', bh_state('timeline.csv'));
  }
  if (!$stalled && $top !== null && $top[0] >= 10) $add('watch', sprintf('Memory pressure (PSI full avg10) reached %.0f%% at %s in the last 24 h: for that share of time every task waited for memory.', $top[0], $when($top[1])), 'The highest PSI full avg10 sampled in the last 24 h; 10% or more is a server on the edge of stalling.', bh_state('timeline.csv'));

  /* Docker group */
  $d = $plan['docker'] ?? [];
  if (!empty($d['stats']['exists'])) {
    $cur = $d['stats']['current']; $max = $d['stats']['max']; $pk = $d['stats']['peak']; $tg = $d['target'];
    $g1h = bh_csv('groups.csv', time() - 3600);
    $gl = array_filter($g1h, fn($r) => $r['kind'] === 'docker');
    $gp = array_map(fn($r) => [(int)$r['time'], (int)$r['current']], array_values($gl));
    $gs = $gp && end($gp)[0] - $gp[0][0] >= 1800 ? bh_slope($gp) : null;   // under 30 minutes of samples a slope is noise
    $cap = is_int($max) ? $max : $tg;
    $txt = 'Docker uses ' . bh_fmt($cur) . (is_int($max) ? ' of its cap ' . bh_fmt($max) : ' (no cap in force; ' . ($d['mode'] === 'off' ? 'cap off' : 'would-be cap ' . bh_fmt($tg)) . ')');
    if ($gs !== null && abs($gs) >= 64 * BH_MiB) $txt .= ', ' . ($gs > 0 ? 'growing ' : 'shrinking ') . bh_fmt((int)abs($gs)) . '/h';
    $lvl = 'ok';
    if (is_int($cap) && is_int($cur) && $cur > 0.8 * $cap) $lvl = 'watch';
    if ($gs !== null && $gs > 0 && is_int($cap) && is_int($cur) && ($cap - $cur) / $gs < 6) { $lvl = 'act'; $txt .= sprintf('; at this rate it reaches the cap in %.1f h', max(0, ($cap - $cur) / $gs)); }
    $add($lvl, $txt . '.', 'memory.current of the docker cgroup' . ($gs !== null ? ', slope over the last hour' : ''), '/sys/fs/cgroup/docker/memory.current, ' . bh_state('groups.csv'));
    if (is_int($pk) && is_int($tg) && $pk > $tg) $add('watch', 'Since Docker started it peaked at ' . bh_fmt($pk) . ', above the ' . ($d['mode'] === 'enforce' ? '' : 'would-be ') . 'cap ' . bh_fmt($tg) . '. With the cap enforced, the kernel would have killed inside Docker at ' . bh_fmt($tg) . ' instead of letting the whole server run short.', 'memory.peak counts from when Docker started, including any time before Bulkhead was installed.', '/sys/fs/cgroup/docker/memory.peak');
    if (!empty($d['why'])) $add($d['state'] === 'held' ? 'act' : 'watch', $d['why'], 'Bulkhead never writes a cap below current usage.', '/sys/fs/cgroup/docker/memory.current');
    $ok = (int)($d['stats']['events']['oom_kill'] ?? 0);
    if ($ok > 0) $add('watch', "The kernel killed $ok process(es) inside Docker for memory since Docker started.", 'A cap on the Docker group or a container was reached.', '/sys/fs/cgroup/docker/memory.events oom_kill');
    if (($m['SwapTotal'] ?? 0) > 0 && ($d['stats']['swap_max'] ?? null) === 'max') $add('watch', 'Swap is on and the Docker group has no swap limit: containers can push host memory to swap instead of hitting the cap.', 'memory.swap.max is max.', '/sys/fs/cgroup/docker/memory.swap.max');
    /* the grower: container with the largest slope */
    $gc = [];
    foreach ($g1h as $r) if ($r['kind'] === 'container' && $r['current'] !== '') $gc[$r['name']][] = [(int)$r['time'], (int)$r['current']];
    /* a container with its own template limit cannot grow past it; under 30 minutes of samples a slope is noise */
    $bounded = array_column(array_filter($plan['containers'] ?? [], fn($c) => ($c['own_limit'] ?? 0) > 0), 'name');
    $best = null;
    foreach ($gc as $n => $p) {
      if (in_array((string)$n, $bounded, true)) continue;   // a name like "123" became an int array key
      $span = end($p)[0] - $p[0][0];
      $s = $span >= 1800 ? bh_slope($p) : null;
      if ($s !== null && $s > 128 * BH_MiB && ($best === null || $s > $best[1])) $best = [$n, $s, $span];
    }
    if ($best) $add('watch', "→ {$best[0]} is the grower: +" . bh_fmt((int)$best[1]) . '/h over the last ' . (int)round($best[2] / 60) . ' minutes.', 'Container with the largest least-squares slope of memory.current, among containers without their own limit, from at least 30 minutes of samples.', bh_state('groups.csv'));
    /* the last 24 h: a runaway at night is gone from the last hour by the time the page is opened */
    $ser = bh_group_series(time() - 86400);
    $dk = $ser['docker']['docker'] ?? [];
    $day = array_filter($ser['container'] ?? [], fn($n) => !in_array((string)$n, $bounded, true), ARRAY_FILTER_USE_KEY);
    $top = null;
    foreach ($day as $n => $p) {
      $s = bh_steepest($p);
      if ($s !== null && $s[0] > 128 * BH_MiB && ($top === null || $s[0] > $top[1][0])) $top = [(string)$n, $s, $p];
    }
    $peakOf = function (array $p): array { $b = $p[0]; foreach ($p as $x) if ($x[1] > $b[1]) $b = $x; return $b; };
    if ($top !== null && !($best && (string)$best[0] === $top[0] && $top[1][2] >= time() - 1800)) {
      [$pv, $pt] = [$peakOf($top[2])[1], $peakOf($top[2])[0]];
      $add('watch', "In the last 24 h {$top[0]} grew fastest: +" . bh_fmt((int)$top[1][0]) . '/h from ' . $when($top[1][1]) . ' to ' . date('H:i', $top[1][2]) . '; its highest was ' . bh_fmt($pv) . ' at ' . $when($pt) . '.',
        'The steepest least-squares slope of memory.current over any hour of the last 24 h (at least 30 minutes of samples), among containers without their own limit, and the highest sample of the same container.', bh_state('groups.csv'));
    }
    if ($dk) {
      [$pt, $pv] = $peakOf($dk);
      $s = bh_steepest($dk);
      $near = is_int($cap) && $cap > 0 && $pv > 0.9 * $cap;
      $add($near ? 'watch' : 'info', 'In the last 24 h Docker used at most ' . bh_fmt($pv) . ' (' . $when($pt) . ')' . (is_int($cap) && $cap > 0 ? ', ' . round(100 * $pv / $cap) . '% of the ' . (is_int($max) ? '' : 'would-be ') . 'cap as it is now (' . bh_fmt($cap) . ')' : '')
        . ($s !== null && $s[0] > 128 * BH_MiB ? '; fastest growth +' . bh_fmt((int)$s[0]) . '/h from ' . $when($s[1]) . ' to ' . date('H:i', $s[2]) : '') . '.',
        'The highest sampled memory.current of the docker cgroup in the last 24 h, and the steepest slope over any hour of it.', bh_state('groups.csv'));
    }
  } else $add('info', 'Docker is not running: no Docker group to cap.', 'No /sys/fs/cgroup/docker.', '/sys/fs/cgroup/docker');

  /* containers held, plugins near cap */
  foreach ($plan['containers'] ?? [] as $c) if ($c['state'] === 'held') $add('act', $c['name'] . ': ' . $c['why'], 'Bulkhead never writes a cap below current usage.', "/sys/fs/cgroup/docker/{$c['id']}/memory.current");
  foreach ($plan['plugins'] ?? [] as $p) {
    if ($p['state'] === 'held') $add('act', $p['name'] . ': ' . $p['why'], 'Bulkhead never writes a cap below current usage.', '/proc/<pid>/stat RSS');
    elseif ($p['target'] > 0 && $p['rss'] > 0.8 * $p['target']) $add('watch', $p['name'] . ' uses ' . bh_fmt($p['rss']) . ', ' . round(100 * $p['rss'] / $p['target']) . '% of its ' . ($p['state'] === 'applied' ? '' : 'would-be ') . 'cap ' . bh_fmt($p['target']) . '.', 'RSS of its processes.', '/proc/<pid>/stat');
  }

  /* protection */
  $pr = $plan['protect'] ?? [];
  if ($pr) {
    $n = count($pr['procs']);
    $roles = array_count_values(array_column($pr['procs'], 'role'));
    $missing = array_diff(['sshd', 'emhttpd', 'nginx'], array_keys($roles));
    $txt = ($pr['mode'] === 'enforce' ? 'Protected: ' : ($pr['mode'] === 'observe' ? 'Would protect: ' : 'Protection off; candidates: ')) . "$n processes (" . implode(', ', array_map(fn($r, $c) => "$r ×$c", array_keys($roles), $roles)) . '), ' . bh_fmt($pr['rss']) . ' RSS against a reserve of ' . bh_fmt($pr['reserve']) . '.';
    $lvl = ($pr['mode'] === 'enforce' && in_array('error', array_column($pr['procs'], 'state'), true)) ? 'act' : 'ok';
    if ($pr['rss'] > $pr['reserve'] && $pr['mode'] !== 'off') { $lvl = 'watch'; $txt .= ' They use more than the reserve: only the reserve is shielded from reclaim.'; }
    $add($lvl, $txt, 'memory.min/memory.low keep these pages in RAM while others are reclaimed; Bulkhead\'s OOM killer never takes them. oom_score_adj is left as it is: a value set on emhttpd would be inherited by everything it starts.', '/proc/<pid>/{stat,cgroup,oom_score_adj}' . ($pr['mode'] === 'enforce' ? ', /sys/fs/cgroup/' . BH_PROTECT_GROUP : ''));
    if ($missing) $add('watch', 'Not found running: ' . implode(', ', $missing) . '.', 'These are looked for by process name (sshd: the listener, parent pid 1).', '/proc/<pid>/stat');
    if (!empty($pr['why'])) $add('watch', $pr['why'], 'Kernel cgroup-v2 documentation on memory.min.', 'Settings: Reserve for SSH and the web GUI');
    $fp = $pr['php_fpm'] ?? null;
    if ($fp !== null) {
      /* memory as PSS from the sampler: RSS counts the pages the workers share once per worker */
      $wg = bh_read_json(bh_state('webgui.json'), 1048576);
      /* the worker count of the sampler's last 5 s sample when it is fresh (this boot, under 30 s old), so this line and
         "Workers now" in the block below say the same number; else the count of the scan this plan was made from */
      if (is_array($wg) && ($wg['v'] ?? 0) === 1 && is_int($wg['workers'] ?? null) && $wg['workers'] >= 0
          && ($wg['boot'] ?? '') === trim((string)bh_read(bh_proc('sys/kernel/random/boot_id'), 64))
          && abs(time() - (int)($wg['t'] ?? 0)) <= 6 * BH_WEBGUI_EVERY) $fp['workers'] = $wg['workers'];
      $busy = $fp['max'] > 0 && $fp['workers'] >= 0.8 * $fp['max'];
      /* the measurement is of the workers of its own moment (once a minute), not of the count beside it: it is used
         only from this boot and at most 3 min old, and the line says how many workers it covers and when */
      $pss = is_array($wg) && ($wg['v'] ?? 0) === 1 && ($wg['pss']['n'] ?? 0) > 0
        && ($wg['boot'] ?? '') === trim((string)bh_read(bh_proc('sys/kernel/random/boot_id'), 64))
        && abs(time() - (int)($wg['pss']['t'] ?? 0)) <= 180 ? $wg['pss'] : null;
      $memTxt = $pss !== null
        ? 'memory ' . bh_fmt1((int)$pss['total']) . ' for ' . ((int)$pss['n'] < (int)$pss['of'] ? (int)$pss['n'] . ' of the ' . (int)$pss['of'] : 'the ' . (int)$pss['n']) . ' workers running at ' . date('H:i:s', (int)$pss['t']) . ' (PSS: shared memory counted once)'
        : 'memory not measured in the last 3 min';
      $add($busy ? 'watch' : 'info', "Web GUI PHP workers: {$fp['workers']}" . ($fp['max'] > 0 ? " of {$fp['max']} (pm.max_children)" : '') . ", $memTxt." . ($busy ? ' Near the limit: further GUI requests wait for a free worker, and the GUI stalls when none frees up.' : ''), 'Children of the php-fpm master (parent pid 1). Bulkhead\'s OOM killer judges them as one pool and never takes the master. Details: the "Web GUI workers" block on this page.', '/proc/<pid>/stat, /etc/php-fpm.d/www.conf' . ($pss !== null ? ', /proc/<pid>/smaps_rollup' : ''));
      if (is_array($wg) && !empty($wg['held']) && abs(time() - (int)($wg['t'] ?? 0)) <= 6 * BH_WEBGUI_EVERY)
        $add('watch', 'Web GUI requests have been waiting for a free PHP worker for ' . bh_dur(time() - (int)$wg['wait_since']) . ' (' . (int)$wg['queue'] . ' waiting now, ' . (int)$wg['workers'] . ' workers).', 'Something keeps the workers busy: a page that takes long to answer, or a stalled server. A higher limit does not help with that.', 'ss -xl: Recv-Q of ' . ($wg['sock'] ?? '/var/run/php-fpm.sock') . ', sampled every ' . BH_WEBGUI_EVERY . ' s');
    }
    [$wlLvl, $wlTxt] = bh_wl_summary($cfg);
    if ($wlLvl !== 'off') $add($wlLvl === 'ok' ? 'info' : $wlLvl, "Web GUI request limits. $wlTxt", 'An option on the Settings tab, off by default: fewer requests at once per browser connection, so a page reload starts fewer PHP workers. Both files live in RAM; Off, stopping or removing Bulkhead takes its change out again.', BH_NGINX_CONF . ', ' . BH_FPM_CONF . ', ' . bh_state('webgui-limits.json'));
    $un = $pr['unreadable'] ?? [];
    if ($un) {
      $names = array_count_values(array_column($un, 'comm'));
      arsort($names);
      $helper = in_array('nohelper', array_column($un, 'why'), true);
      $nAll = (int)($pr['unreadable_n'] ?? count($un));
      $nKept = (int)($pr['unreadable_kept'] ?? 0);
      $nOld = (int)($pr['unreadable_old'] ?? 0);
      $nNew = $nAll - $nKept - $nOld;
      $top = array_slice($names, 0, 5, true);
      $add('watch', 'Unreadable (' . ($helper ? 'no reader' : 'timeout') . "): $nAll " . ($nAll === 1 ? 'process does' : 'processes do') . ' not answer when the command line is read (' . implode(', ', array_map(fn($k, $v) => "$k x$v", array_keys($top), $top)) . ($nAll > count($un) ? ', counted among the first 100' : '') . ').' . ($helper ? ' The reader program could not be started.' : '')
        . ($nKept > 0 ? " For $nKept Bulkhead uses the command line it read earlier from the same process (same pid and start time), so " . ($nKept === 1 ? 'it keeps its' : 'they keep their') . ' role and plugin.' : '')
        . ($nNew > 0 ? " $nNew " . ($nNew === 1 ? 'was' : 'were') . ' never read: Bulkhead leaves ' . ($nNew === 1 ? 'it' : 'them') . ' alone (not moved between groups, not counted in a group, not taken by Bulkhead\'s OOM killer when the answer would depend on the arguments). The kernel\'s own OOM killer still covers ' . ($nNew === 1 ? 'it' : 'them') . '.' : '')
        . ($nOld > 0 ? " $nOld " . ($nOld === 1 ? 'has' : 'have') . ' not answered for ' . BH_UNKNOWN_SCANS . ' scans or more: ' . ($nOld === 1 ? 'it is' : 'they are') . ' handled by program file, parent and cgroup alone, with no role or plugin that needs an argument, and Bulkhead\'s OOM killer may take ' . ($nOld === 1 ? 'it' : 'them') . '.' : ''),
        $helper ? 'Bulkhead reads command lines only through bulkhead-procread, so that a read that hangs cannot hang Bulkhead.' : 'The read of /proc/PID/cmdline waits for a lock inside the kernel; a process stuck there makes ps, pgrep and the web GUI hang too. Bulkhead gives each read 1 s.',
        '/proc/<pid>/cmdline, read by bulkhead-procread');
    }
  }
  $psi = bh_psi();
  $add('info', $psi === null ? 'Memory pressure (PSI) is not available on this kernel (no /proc/pressure/memory); Bulkhead judges from MemAvailable and the cgroup counters.' : sprintf('Memory pressure (PSI) some avg60 %.1f%%, full avg60 %.1f%%.', $psi['some'][1] ?? 0, $psi['full'][1] ?? 0), 'PSI is the kernel\'s measure of time lost waiting for memory.', '/proc/pressure/memory');
  $order = ['act' => 0, 'watch' => 1, 'info' => 2, 'ok' => 3];
  usort($a, fn($x, $y) => $order[$x['lvl']] <=> $order[$y['lvl']]);
  return $a;
}
