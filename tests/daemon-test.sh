#!/bin/bash
# shellcheck disable=SC2016  # the checks are strings that ok() evaluates later
# The daemon's life on a fake root whose /proc is the real one, everything in observe: start, double start, reload,
# the killer stopped by OOM_MODE=off and restarted after it dies, stop (flash copy, nothing left running), and a
# killer left by a daemon that was killed is stopped by the next start.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
R=$HERE/tests/.work/daemon-root; rm -rf "$R"; mkdir -p "$R"
cp -a "$HERE/src/." "$R/"
ln -s /proc "$R/proc"
mkdir -p "$R/sys/fs/cgroup" "$R/var/log" "$R/var/run" "$R/boot/config/plugins/unraid-bulkhead" "$R/usr/local/emhttp/webGui/scripts"
echo "cpuset cpu io memory pids" >"$R/sys/fs/cgroup/cgroup.controllers"
printf '#!/bin/sh\nexit 0\n' >"$R/usr/local/emhttp/webGui/scripts/notify"; chmod 755 "$R/usr/local/emhttp/webGui/scripts/notify"
export BH_ROOT=$R BH_DOCROOT=$R/usr/local/emhttp
CLI=$R/usr/local/bin/bulkhead
OOMD=$R/usr/local/sbin/bulkhead-oomd
fail=0; n=0
ok() { n=$((n + 1)); if eval "$1"; then echo "ok   $2"; else echo "FAIL $2"; fail=$((fail + 1)); fi; }
oomd_pids() { for d in /proc/[0-9]*; do [ "$(readlink "$d/exe" 2>/dev/null)" = "$OOMD" ] && echo "${d#/proc/}"; done; }
# shellcheck disable=SC2329  # called inside the ok() strings
reader_pids() { for d in /proc/[0-9]*; do [ "$(readlink "$d/exe" 2>/dev/null)" = "$R/usr/local/sbin/bulkhead-procread" ] && echo "${d#/proc/}"; done; }
waitfor() { for _ in $(seq 50); do eval "$1" && return 0; sleep 0.2; done; return 1; }
cfg() { printf '%s\n' "$@" >"$R/boot/config/plugins/unraid-bulkhead/bulkhead.cfg"; }

out=$(php "$CLI" start 2>&1); rc=$?
ok '[ $rc = 0 ] && [ "$out" = "bulkhead started" ]' "start: $out"
ok 'waitfor "[ -s $R/var/lib/unraid-bulkhead/plan.json ]"' 'a plan is written'
ok 'waitfor "[ -s $R/var/lib/unraid-bulkhead/oomd.status ]"' 'the killer writes its status'
ok 'grep -q "^mode=observe" "$R/var/lib/unraid-bulkhead/oomd.status"' 'the killer runs in observe'
out=$(php "$CLI" start 2>&1)
ok '[ "$out" = "bulkhead is already running" ]' "a second start: $out"
timeout 10 php "$R/usr/local/sbin/bulkheadd" >/dev/null 2>&1; rc=$?
ok '[ $rc = 3 ]' "a second daemon ends with 3 (rc=$rc)"
php "$CLI" status >/dev/null; rc=$?
ok '[ $rc = 0 ]' 'status: running'
ok 'grep -q "OOM_MODE=observe" <(php "$CLI" status)' 'status shows the modes'
cfg 'OOM_MODE="off"'; php "$CLI" reload >/dev/null
ok 'waitfor "[ -z \"\$(oomd_pids)\" ]"' 'OOM_MODE=off stops the killer'
cfg 'OOM_MODE="observe"'; php "$CLI" reload >/dev/null
ok 'waitfor "[ -n \"\$(oomd_pids)\" ]"' 'observe again starts it'
# what the daemon really passes: apart from its own program and state directory, the killer shows no path at all
# (Unraid's rc scripts look for daemons by path on every command line, PR #1); the settings give the control
# shellcheck disable=SC2034  # read inside the ok() strings
args=$(php -r '$docroot=getenv("BH_DOCROOT"); require "$docroot/plugins/unraid-bulkhead/include/bulkhead.php"; [$c]=bh_config(); echo implode(" ", bh_oomd_args($c));')
ok '[[ $args == */usr/sbin/smbd* && $args == */usr/sbin/sshd* ]]' 'control: the daemon passes the paths of smbd and sshd to the killer'
waitfor '[ -n "$(oomd_pids)" ] && ! tr "\0" " " <"/proc/$(oomd_pids)/cmdline" | grep -q /usr/sbin/'
rest=$(tr '\0' '\n' <"/proc/$(oomd_pids)/cmdline" | grep / | grep -vx -e "$OOMD" -e "$R/var/lib/unraid-bulkhead" -e /machine)   # /machine: the cgroup of VMs
ok '[ -z "$rest" ] && tr "\0" " " <"/proc/$(oomd_pids)/cmdline" | grep -q -- "--protect-ident"' "the running killer shows no other program's path (${rest:-none})"
# Web GUI request limits through the daemon: off leaves no trace; switched on with no web server running it waits and
# writes nothing (the apply path itself runs in unit.php, with stub programs)
mkdir -p "$R/etc/nginx" "$R/etc/php-fpm.d"
printf 'http {\n    auth_request /auth-request.php;\n    include /etc/nginx/conf.d/servers.conf;\n}\n' >"$R/etc/nginx/nginx.conf"
printf '[www]\npm.max_children = 50\n' >"$R/etc/php-fpm.d/www.conf"
# shellcheck disable=SC2034  # read inside the ok() strings
sum=$(cat "$R/etc/nginx/nginx.conf" "$R/etc/php-fpm.d/www.conf" | md5sum)
WL=$R/var/lib/unraid-bulkhead/webgui-limits.json
# shellcheck disable=SC2329  # called inside the ok() strings
wl_status() { [ -s "$WL" ] && php -r 'echo json_decode((string)file_get_contents($argv[1]), true)["status"] ?? "";' "$WL"; }
ok '[ ! -e "$WL" ] && grep -q "WEBGUI_LIMITS=off" <(php "$CLI" status)' 'limits off (the default): no state file, status says off'
cfg 'WEBGUI_LIMITS="household"'; php "$CLI" reload >/dev/null
ok 'waitfor "[ \"\$(wl_status)\" = waiting ]"' 'limits on, no web server running: the daemon waits'
ok '[ "$(cat "$R/etc/nginx/nginx.conf" "$R/etc/php-fpm.d/www.conf" | md5sum)" = "$sum" ]' 'while it waits, neither file is changed'
ok 'grep -q "^web GUI request limits: Not applied yet" <(php "$CLI" status)' 'status says the limits are not applied yet'
cfg 'OOM_MODE="observe"'; php "$CLI" reload >/dev/null
ok 'waitfor "[ \"\$(wl_status)\" = off ]"' 'limits off again: the daemon records off'
ok '[ "$(cat "$R/etc/nginx/nginx.conf" "$R/etc/php-fpm.d/www.conf" | md5sum)" = "$sum" ]' 'and both files are as they were'
p=$(oomd_pids); kill -9 "$p"
ok 'waitfor "[ -n \"\$(oomd_pids)\" ] && [ \"\$(oomd_pids)\" != \"$p\" ]"' 'a killer that dies is started again'
out=$(php "$CLI" stop 2>&1); rc=$?
ok '[ $rc = 0 ] && [[ $out == "bulkhead stopped"* ]]' "stop: $out"
ok '[ -z "$(oomd_pids)" ]' 'nothing left running after stop'
ok '[ -z "$(reader_pids)" ]' 'no reader left running after stop'
ok '[ -s "$R/boot/config/plugins/unraid-bulkhead/diag/bulkhead-diag.tar.gz" ]' 'stop copies the history to the flash drive'
php "$CLI" status >/dev/null; rc=$?
ok '[ $rc = 3 ]' 'status: not running (3)'
# a daemon killed hard leaves its killer; the next start stops it
php "$CLI" start >/dev/null
waitfor "[ -n \"\$(oomd_pids)\" ]"
# shellcheck disable=SC2034  # read inside the ok() strings
old=$(oomd_pids)
ok 'waitfor "[ -n \"\$(reader_pids)\" ]"' 'control: the running daemon has a reader of /proc files'
ok 'waitfor "[ -s \"$R/var/lib/unraid-bulkhead/webgui.json\" ]"' 'the daemon writes the Web GUI workers samples'
kill -9 "$(cat "$R/var/run/unraid-bulkhead/bulkheadd.pid")"
sleep 0.5
ok '[ -n "$old" ] && [ -d "/proc/$old" ]' 'killing the daemon hard leaves the killer'
ok 'waitfor "[ -z \"\$(reader_pids)\" ]"' 'the reader of /proc files ends on its own when the daemon is gone'
php "$CLI" start >/dev/null
ok 'waitfor "[ ! -d /proc/$old ] || grep -q \"^State:.*Z\" /proc/$old/status"' 'the next start stops the old killer'
ok 'grep -q "stopped a bulkhead-oomd left running (pid $old)" "$R/var/log/bulkhead.log"' 'and logs it'
# the pid check of `bulkhead stop` (its SIGKILL fallback) takes only a process run as bh_start runs the daemon
dpid() { php -r '$docroot=getenv("BH_DOCROOT"); require "$docroot/plugins/unraid-bulkhead/include/bulkhead.php";
  $s=file_get_contents($argv[1]); preg_match("/function bh_daemon_pid\(\).*?\n}\n/s",$s,$m); eval($m[0]); var_export(bh_daemon_pid());' "$CLI"; }
real=$(cat "$R/var/run/unraid-bulkhead/bulkheadd.pid")
# shellcheck disable=SC2034
got=$(dpid)
ok '[ "$got" = "$real" ]' "the running daemon is recognised ($got)"
bash -c 'sleep 30; :' bulkheadd /usr/local/sbin/bulkheadd & look=$!   # '; :' keeps bash (a lone command is exec'd and the arguments go)
echo "$look" >"$R/var/run/unraid-bulkhead/bulkheadd.pid"
sleep 0.2
ok 'tr "\\0" " " </proc/$look/cmdline | grep -q "bulkheadd /usr/local/sbin/bulkheadd"' 'control: the look-alike carries the words in its arguments'
got=$(dpid)
ok '[ "$got" = NULL ]' "a process whose arguments only mention bulkheadd is not taken for it ($got)"
pkill -P "$look" sleep; kill "$look"; wait "$look" 2>/dev/null
echo "$real" >"$R/var/run/unraid-bulkhead/bulkheadd.pid"
# the daemon leaves the cgroup it was started in (a login session's) for the root cgroup
cg=$(sed -n 's/^0:://p' /proc/self/cgroup)
if [ "$cg" != / ]; then
  ok 'grep -qx "$real" "$R/sys/fs/cgroup/cgroup.procs"' "the daemon wrote its pid to the root cgroup (started in $cg)"
  ok 'grep -q "moved itself from a login session" "$R/var/log/bulkhead.log"' 'and logs it'
else
  echo "skip the cgroup move checks: this test runs in the root cgroup"
fi
php "$CLI" stop >/dev/null
ok '[ -z "$(oomd_pids)" ]' 'nothing left running at the end'
echo "$n checks, $fail failed"
exit $((fail > 0))
