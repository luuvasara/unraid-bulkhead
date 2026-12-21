#!/bin/bash
# shellcheck disable=SC2016,SC2034  # the checks are strings that ok() evaluates later (they read md5, hist)
# scripts/migrate-memshield on a fake root: Memshield's CLI and Unraid's plugin command are stubs that do what the
# real ones do to the files (stop: empty journal, groups gone; plugin remove: the old remove script, .plg to
# plugins-removed). Cases: nothing to move; a full move (settings byte for byte, history renamed, old folder gone);
# values still on record after the stop (rollback: Memshield started again, nothing removed); plugin remove failing,
# then a second run that finishes; a run interrupted after the removal; a Bulkhead settings file that already
# exists; Memshield processes by exact identity (a look-alike in another mount namespace does not count).
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
MIG=$HERE/src/usr/local/emhttp/plugins/unraid-bulkhead/scripts/migrate-memshield
W=$HERE/tests/.work/migrate; rm -rf "$W"; mkdir -p "$W"
fail=0; n=0
ok() { n=$((n + 1)); if eval "$1"; then echo "ok   $2"; else echo "FAIL $2"; fail=$((fail + 1)); fi; }

# a server with Memshield 2026.12.13h installed, the early OOM killer in enforce
setup() {
  R=$W/$1; rm -rf "$R"; mkdir -p "$R"
  local F=$R/boot/config/plugins/unraid-memshield
  mkdir -p "$F/diag" "$R/boot/config/plugins-removed" "$R/var/log/plugins" "$R/var/log/packages" "$R/var/lib/unraid-memshield" \
    "$R/var/run/unraid-memshield" "$R/usr/local/bin" "$R/usr/local/sbin" "$R/usr/local/emhttp/plugins/unraid-memshield/event" \
    "$R/sys/fs/cgroup/memshield-protected" "$R/proc/1/ns" "$R/bin"
  printf '%s\n' '# Memshield settings. Written by the Settings tab; every value is checked on save and on read.' \
    'DOCKER_CAP_MODE="observe"' 'DOCKER_CAP="75%"' 'PROTECT_MODE="observe"' 'OOM_MODE="enforce"' 'OOM_MIN_VICTIM_MB="256"' >"$F/memshield.cfg"
  cp "$F/memshield.cfg" "$R/orig.cfg"
  echo '{"containers":{"web":"512M"},"plugins":{}}' >"$F/caps.json"
  head -c 3000 /dev/urandom >"$F/diag/memshield-diag.tar.gz"
  echo pkg >"$F/unraid-memshield-2026.12.13h-x86_64-1.txz"
  echo '<PLUGIN name="unraid-memshield"/>' >"$R/boot/config/plugins/unraid-memshield.plg"
  ln -s "$R/boot/config/plugins/unraid-memshield.plg" "$R/var/log/plugins/unraid-memshield.plg"
  echo 'PACKAGE NAME: unraid-memshield-2026.12.13h-x86_64-1' >"$R/var/log/packages/unraid-memshield-2026.12.13h-x86_64-1"
  echo '{"files":{"docker/memory.max":{"orig":"max","set":"1G"}},"adj":[],"moved":[],"groups":{"memshield-protected":"x"}}' >"$R/var/lib/unraid-memshield/originals.json"
  echo log >"$R/var/log/memshield.log"; echo 9 >"$R/var/run/unraid-memshield/memshieldd.pid"
  touch "$R/usr/local/sbin/memshieldd" "$R/usr/local/sbin/memshield-oomd" "$R/usr/local/emhttp/plugins/unraid-memshield/event/started"
  ln -s 'mnt:[4026531841]' "$R/proc/1/ns/mnt"
  # Memshield's CLI: stop puts back (journal empty, group gone) unless STOP_LEAVES is set; every call is logged
  cat >"$R/usr/local/bin/memshield" <<EOF
#!/bin/bash
echo "\$1" >>"$R/cli.log"
case \$1 in
  stop|restore) [ "\${STOP_LEAVES:-}" = all ] || echo '{"files":[],"adj":[],"moved":[],"groups":[]}' >"$R/var/lib/unraid-memshield/originals.json"
     [ -n "\${STOP_LEAVES:-}" ] || rmdir "$R/sys/fs/cgroup/memshield-protected" 2>/dev/null
     echo "memshield stopped" ;;
  start) echo "memshield started" ;;
esac
EOF
  chmod 755 "$R/usr/local/bin/memshield"
  # Unraid's plugin remove: the old .plg's remove script, then the .plg to plugins-removed (PLUGIN_FAILS: it fails)
  cat >"$R/bin/plugin" <<EOF
#!/bin/bash
echo "\$*" >>"$R/plugin.log"
[ "\$1" = remove ] || exit 2
[ -L "$R/var/log/plugins/\$2" ] || { echo "plugin: \$2 removed"; exit 0; }
[ -z "\${PLUGIN_FAILS:-}" ] || { echo "plugin: remove failed"; exit 1; }
rm -f "$R/var/log/plugins/\$2" "$R/var/log/packages/unraid-memshield-"* "$R/usr/local/bin/memshield" "$R/usr/local/sbin/memshieldd" "$R/usr/local/sbin/memshield-oomd"
rm -rf "$R/usr/local/emhttp/plugins/unraid-memshield" "$R/var/run/unraid-memshield" "$R/var/lib/unraid-memshield"
rm -f "$R/var/log/memshield.log" "$R/boot/config/plugins/unraid-memshield/unraid-memshield-"*.txz
mv "$R/boot/config/plugins/\$2" "$R/boot/config/plugins-removed/"
echo "plugin: \$2 removed"
EOF
  chmod 755 "$R/bin/plugin"
  export BH_ROOT=$R BH_PROC=$R/proc BH_PLUGIN_CMD=$R/bin/plugin
}
mig() { "$MIG" >"$R/out.txt" 2>&1; }
NF() { echo "$R/boot/config/plugins/unraid-bulkhead/$1"; }

# nothing to move
R=$W/none; mkdir -p "$R/proc/1/ns" "$R/boot/config/plugins"; ln -s 'mnt:[1]' "$R/proc/1/ns/mnt"
BH_ROOT=$R BH_PROC=$R/proc BH_PLUGIN_CMD=/bin/false "$MIG" >"$R/out.txt" 2>&1; rc=$?
ok '[ $rc = 0 ] && [ ! -s $R/out.txt ] && [ ! -e $R/boot/config/plugins/unraid-bulkhead ]' 'no Memshield: nothing done, nothing created'

# the full move
setup full; md5=$(md5sum <"$R/boot/config/plugins/unraid-memshield/memshield.cfg"); hist=$(md5sum <"$R/boot/config/plugins/unraid-memshield/diag/memshield-diag.tar.gz")
mig; rc=$?
ok '[ $rc = 0 ]' "full move: rc $rc"
ok '[ "$(md5sum <"$(NF bulkhead.cfg)")" = "$md5" ]' 'settings carried byte for byte (md5 equal)'
ok 'grep -qx "OOM_MODE=\"enforce\"" "$(NF bulkhead.cfg)"' 'OOM_MODE enforce kept'
ok 'cmp -s "$(NF caps.json)" <(echo "{\"containers\":{\"web\":\"512M\"},\"plugins\":{}}")' 'caps.json carried'
ok '[ "$(md5sum <"$(NF diag/bulkhead-diag.tar.gz)")" = "$hist" ]' 'history carried as diag/bulkhead-diag.tar.gz'
ok '[ ! -e "$(NF unraid-memshield-2026.12.13h-x86_64-1.txz)" ] && [ ! -e "$(NF previous-plugin)" ]' 'the old package file is not carried'
ok '[ "$(cat $R/cli.log)" = stop ]' 'Memshield stopped by its own stop, once, before removal'
ok '[ -e $R/boot/config/plugins-removed/unraid-memshield.plg ] && [ ! -e $R/boot/config/plugins/unraid-memshield.plg ]' '.plg moved to plugins-removed'
ok '[ "$(cat $R/plugin.log)" = "remove unraid-memshield.plg" ]' 'removed through plugin remove'
ok '[ ! -e $R/boot/config/plugins/unraid-memshield ] && [ ! -e "$(NF .migrating-from-memshield)" ]' 'old flash folder and the marker gone'
ok '[ -z "$(find $R -path $R/boot/config/plugins-removed -prune -o -name "*memshield*" -print)" ]' 'no file named memshield left outside plugins-removed'
ok 'grep -q "OOM_MODE=enforce" $R/var/run/unraid-bulkhead/migrated' "install message modes: $(cat "$R/var/run/unraid-bulkhead/migrated" 2>&1)"
mig; rc=$?
ok '[ $rc = 0 ] && [ ! -s $R/out.txt ]' 'a second run (next boot) does nothing'

# values still on record after the stop: Memshield is started again, nothing is removed
setup leaves; STOP_LEAVES=all mig; rc=$?
ok '[ $rc = 1 ] && grep -q "changed values on record" $R/out.txt' "journal not empty: rc $rc, refused"
ok '[ "$(tr "\n" " " <$R/cli.log)" = "stop start " ]' 'Memshield started again'
ok '[ -e $R/boot/config/plugins/unraid-memshield.plg ] && [ ! -e $R/plugin.log ] && [ -e $R/var/log/packages/unraid-memshield-2026.12.13h-x86_64-1 ]' 'nothing removed'

# an empty journal but a group left: the same
setup group; STOP_LEAVES=group mig; rc=$?
ok '[ $rc = 1 ] && grep -q "cgroups of Memshield are still there" $R/out.txt && [ -e $R/boot/config/plugins/unraid-memshield.plg ]' "a memshield-* cgroup left after the stop: rc $rc, refused, nothing removed"

# a file that appears in the old folder after the copy (written during the removal): the folder is kept, the next
# run copies it and finishes
setup late; sed -i 's#^echo "plugin: \$2 removed"$#echo late >"'"$R"'/boot/config/plugins/unraid-memshield/diag/late.txt"; echo "plugin: $2 removed"#' "$R/bin/plugin"
mig; rc=$?
ok '[ $rc = 1 ] && grep -q "no verified copy of diag/late.txt" $R/out.txt && [ -e $R/boot/config/plugins/unraid-memshield/memshield.cfg ]' "a file without a verified copy keeps the old folder (rc $rc)"
mig; rc=$?
ok '[ $rc = 0 ] && [ "$(cat "$(NF diag/late.txt)")" = late ] && [ ! -e $R/boot/config/plugins/unraid-memshield ]' "the next run copies it and finishes (rc $rc)"

# plugin remove fails; the next run finishes
setup again; PLUGIN_FAILS=1 mig; rc=$?
ok '[ $rc = 1 ] && grep -q "did not remove" $R/out.txt && grep -q "memshield started" $R/out.txt' "plugin remove failing: rc $rc, Memshield started again"
ok '[ -e "$(NF .migrating-from-memshield)" ] && [ -e $R/boot/config/plugins/unraid-memshield/memshield.cfg ]' 'marker and old folder kept for the next run'
mig; rc=$?
ok '[ $rc = 0 ] && [ -e $R/boot/config/plugins-removed/unraid-memshield.plg ] && [ ! -e $R/boot/config/plugins/unraid-memshield ] && [ ! -e "$(NF .migrating-from-memshield)" ]' "second run finishes: rc $rc"
ok '[ "$(tr "\n" " " <$R/cli.log)" = "stop start stop " ]' 'second run stopped Memshield again first'

# interrupted after the removal (power cut): only the marker and the old flash folder are left
setup cut; "$R/bin/plugin" remove unraid-memshield.plg >/dev/null; mkdir -p "$(dirname "$(NF x)")"; date >"$(NF .migrating-from-memshield)"
rm -rf "$R/sys/fs/cgroup/memshield-protected"
mig; rc=$?
ok '[ $rc = 0 ] && cmp -s "$(NF bulkhead.cfg)" $R/orig.cfg' "interrupted after removal: the next run copies and finishes (rc $rc)"
ok '[ ! -e $R/boot/config/plugins/unraid-memshield ] && [ ! -e "$(NF .migrating-from-memshield)" ]' 'old folder and marker gone'

# Bulkhead already has settings of its own: they stay, Memshield's go to previous-plugin/
setup both; mkdir -p "$(dirname "$(NF x)")"; echo 'OOM_MODE="observe"' >"$(NF bulkhead.cfg)"
mig; rc=$?
ok '[ $rc = 0 ] && grep -qx "OOM_MODE=\"observe\"" "$(NF bulkhead.cfg)" && grep -qx "OOM_MODE=\"enforce\"" "$(NF previous-plugin/memshield.cfg)"' "existing settings kept, old ones in previous-plugin/ (rc $rc)"

# processes by exact identity: a look-alike in a container's mount namespace is not Memshield's; the real daemon that
# outlives the stop and cannot be ended stops the move (pids far above any real one: kill finds nothing)
setup procs
mkp() { local d=$R/proc/$1; mkdir -p "$d/ns"; ln -s "$2" "$d/exe"; printf '%s\0' "$3" "$4" >"$d/cmdline"; printf 'Uid:\t0\t0\t0\t0\n' >"$d/status"; ln -s "$5" "$d/ns/mnt"; }
mkp 4194301 /usr/bin/php php /usr/local/sbin/memshieldd 'mnt:[4026532999]'
mig; rc=$?
ok '[ $rc = 0 ]' "a look-alike daemon in another mount namespace does not count (rc $rc)"
setup procs2
mkp 4194302 '/usr/local/sbin/memshield-oomd (deleted)' x y 'mnt:[4026531841]'
mig; rc=$?
ok '[ $rc = 1 ] && grep -q "4194302" $R/out.txt && grep -q "did not end" $R/out.txt' "a host killer that does not end stops the move (rc $rc)"
ok '[ -e $R/boot/config/plugins/unraid-memshield.plg ] && [ ! -e $R/plugin.log ]' 'and nothing is removed'

# 2026.12.21a: a command line that never answers (a FIFO nobody writes to) must not hang the move
setup procs3
mkp 4194303 /usr/bin/php php /usr/local/sbin/other 'mnt:[4026531841]'; rm -f "$R/proc/4194303/cmdline"; mkfifo "$R/proc/4194303/cmdline"
t0=$(date +%s); mig; rc=$?; t1=$(date +%s)
ok '[ $rc = 0 ] && [ $((t1 - t0)) -le 90 ]' "a php process whose command line never answers does not hang the move and is not taken for the old daemon (rc $rc, $((t1 - t0)) s)"
setup procs4
mkp 4194304 /usr/bin/php php /usr/local/sbin/other 'mnt:[4026531841]'; rm -f "$R/proc/4194304/cmdline"; mkfifo "$R/proc/4194304/cmdline"
echo 4194304 >"$R/var/run/unraid-memshield/memshieldd.pid"
mig; rc=$?
ok '[ $rc = 1 ] && grep -q "4194304" $R/out.txt && grep -q "did not end" $R/out.txt' "the same process named by Memshield's pid file counts as its daemon: the move stops while it lives (rc $rc)"

echo "migrate: $n checks, $fail failed"
[ "$fail" = 0 ]
