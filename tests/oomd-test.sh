#!/bin/bash
# shellcheck disable=SC2016  # the checks are strings that ok() evaluates later
# bulkhead-oomd against a fake /proc (--proc-root, observe only): victim choice, protection, the minimum victim size,
# the CSV and snapshot, argument checks. The binary refuses enforce with --proc-root, which is checked too.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
B=$HERE/src/usr/local/sbin/bulkhead-oomd
W=$HERE/tests/.work/oomd; rm -rf "$W"; mkdir -p "$W"
fail=0; n=0
ok() { n=$((n + 1)); if eval "$1"; then echo "ok   $2"; else echo "FAIL $2"; fail=$((fail + 1)); fi; }
mkproc() {   # root pid comm rss_pages oom_score adj cgroup [argv, "|" between entries] [ppid] [uid] [mnt] [exe] [RssAnon kB]
  local d=$1/$2; mkdir -p "$d/ns"
  # fields after ')': state ppid ... flags(9) ... rss(24)
  echo "$2 ($3) S ${9:-1} 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 1000 $4 0 0 0" >"$d/stat"
  echo "$5" >"$d/oom_score"; echo "$6" >"$d/oom_score_adj"; echo "0::$7" >"$d/cgroup"
  printf '%s|' "${8:-$3}" | tr '|' '\0' >"$d/cmdline"; ln -sfn "${12:-/bin/$3}" "$d/exe"
  printf 'Name:\t%s\nUid:\t%s\t%s\t%s\t%s\nRssAnon:\t%s kB\n' "$3" "${10:-0}" "${10:-0}" "${10:-0}" "${10:-0}" "${13:-$(( $4 * 4 ))}" >"$d/status"
  ln -sfn "${11:-mnt:[1]}" "$d/ns/mnt"
}
P=$W/proc; mkdir -p "$P"
# The killer never picks its own pid. Started under a pid that is also one of the fake ones, it would skip that fake
# process, and a check would fail by chance (seen 2026-12-21, when the suite had started enough processes for the
# container's pids to reach 901-910). A subshell knows its pid before exec, and exec keeps it: try again with the next.
oomd() { local rc=99; while [ $rc = 99 ]; do ( [ -e "$P/$BASHPID" ] && exit 99; exec "$B" "$@" ); rc=$?; done; return $rc; }
printf 'MemTotal: 4194304 kB\nMemAvailable: 102400 kB\nShmem: 2048 kB\n' >"$P/meminfo"
ID=$(printf 'a%.0s' $(seq 64))
mkproc "$P" 1 init 100 0 0 / "" 0 0 "mnt:[1]" /sbin/init
mkproc "$P" 100 sshd 900000 999 0 / "sshd: /usr/sbin/sshd [listener]" 1 0 "mnt:[1]" /usr/sbin/sshd   # largest, a host identity
mkproc "$P" 200 hog 300000 800 0 "/docker/$ID" "" 1 0 "mnt:[2]"
mkproc "$P" 300 bigadj 400000 0 -1000 /                    # adj -1000
mkproc "$P" 400 qemu 500000 900 0 /machine/qemu-1          # protected by cgroup
mkproc "$P" 500 node 600000 950 0 / "node /usr/local/unraid-api/dist/main.js" 1 0 "mnt:[1]" /usr/local/bin/node
mkproc "$P" 600 small 1000 700 0 /
# the mover (Mover Tuning's command line) and a large child of it with the highest oom_score: never chosen
mkproc "$P" 700 bash 500 10 0 / "mover|/usr/local/emhttp/plugins/ca.mover.tuning/age_mover" 1 0 "mnt:[1]" /bin/bash
mkproc "$P" 710 rsync 700000 990 0 / rsync 700 0 "mnt:[1]" /usr/bin/rsync
IDENTS='/sbin/init;/usr/sbin/sshd;/usr/local/bin/node|0=node /usr/local/unraid-api/dist/main.js;/usr/local/bin/node|1=/usr/local/unraid-api/dist/main.js'
TREE='/bin/bash|1=/usr/local/sbin/mover;/bin/bash|0=mover|1=/usr/local/emhttp/plugins/ca.mover.tuning/age_mover;/usr/bin/php|1=/usr/local/emhttp/plugins/ca.mover.tuning/mover.php;/usr/libexec/unraid/move'
S=$W/state; mkdir -p "$S"
run() { oomd --mode observe --proc-root "$P" --state-dir "$S" --sustain 0 --once --protect-cgroup /machine --protect-ident "$IDENTS" --protect-tree "$TREE" "$@"; }
run; rc=$?
ok '[ $rc = 0 ]' "observe --once exits 0 (rc=$rc)"
L=$(tail -n 1 "$S/kills.csv" 2>&1)
ok 'head -n 1 "$S/kills.csv" | grep -q "^time,action,pid,comm,exe,rss_kB,oom_score,cgroup,container_id,available_kB"' 'kills.csv header'
ok '[[ $L == *,would-kill,200,hog,* ]]' "would-kill picks the highest oom_score outside the protected set (host sshd, API, mover tree, adj, VM all skipped): $L"
ok '[[ $L == *,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,* ]]' 'the container id is recorded'
ok '[ -n "$(find "$S/kills" -name "*-would-kill-200.txt" -size +0)" ]' 'a snapshot file is written'
ok 'grep -q "^mode=observe" "$S/oomd.status" && grep -q "^would_kills=1" "$S/oomd.status"' 'status file: mode and count'
ok '[ -d "$P/200" ]' 'observe kills nothing (the fake proc stays)'
# control: without --protect-tree the mover's child is the victim
S2=$W/state2; mkdir -p "$S2"
oomd --mode observe --proc-root "$P" --state-dir "$S2" --sustain 0 --once --protect-cgroup /machine --protect-ident "$IDENTS" >/dev/null 2>&1
L2=$(tail -n 1 "$S2/kills.csv" 2>&1)
ok '[[ $L2 == *,would-kill,710,rsync,* ]]' "control: without --protect-tree the mover's rsync child would be chosen: $L2"
# hostile look-alikes, one at a time with the highest oom_score: each must be the victim
pick() { local s=$W/pick; rm -rf "$s"; mkdir -p "$s"; run --state-dir "$s" >/dev/null 2>&1; tail -n 1 "$s/kills.csv" 2>&1 | cut -d, -f3; }
hostile() {   # label pid mkproc-args...
  local label=$1 pid=$2; shift 2
  mkproc "$P" "$pid" "$@"; local v; v=$(pick); rm -rf "${P:?}/$pid"
  ok '[ "$v" = "'"$pid"'" ]' "hostile $label is NOT protected (victim pid $v)"
}
hostile "container process named sshd, exe /usr/sbin/sshd in its own namespace" 801 sshd 800000 999 0 "/docker/$ID" "/usr/sbin/sshd" 1 0 "mnt:[2]" /usr/sbin/sshd
hostile "container process with argv age_mover" 802 hog 800000 999 0 "/docker/$ID" "age_mover" 1 0 "mnt:[2]"
hostile "container process with argv /usr/local/sbin/move" 803 hog 800000 999 0 "/docker/$ID" "/usr/local/sbin/move" 1 0 "mnt:[2]"
# our own group counts as the host's: a protected identity moved into /bulkhead-protected stays protected (the prefix
# compare has the length of "/bulkhead-"; Memshield's was one longer); a look-alike group name does not count
mkproc "$P" 820 sshd 950000 1000 0 /bulkhead-protected "sshd: /usr/sbin/sshd [listener]" 1 0 "mnt:[1]" /usr/sbin/sshd
v=$(pick); rm -rf "${P:?}/820"
ok '[ "$v" = 200 ]' "a host sshd in /bulkhead-protected stays protected (victim pid $v)"
hostile "host sshd in a group named /bulkheadprotected (not ours)" 821 sshd 950000 1000 0 /bulkheadprotected "sshd: /usr/sbin/sshd [listener]" 1 0 "mnt:[1]" /usr/sbin/sshd
hostile "container bash with Mover Tuning's exact argv" 804 bash 800000 999 0 "/docker/$ID" "mover|/usr/local/emhttp/plugins/ca.mover.tuning/age_mover" 1 0 "mnt:[2]" /bin/bash
hostile "container process whose parent is the host mover" 805 rsync 800000 999 0 "/docker/$ID" rsync 700 0 "mnt:[2]" /usr/bin/rsync
hostile "host process named sshd with exe /tmp/sshd" 806 sshd 800000 999 0 / "/usr/sbin/sshd" 1 0 "mnt:[1]" /tmp/sshd
hostile "host non-root process running /usr/sbin/sshd" 807 sshd 800000 999 0 / "/usr/sbin/sshd" 1 1000 "mnt:[1]" /usr/sbin/sshd
hostile "host root sshd in a login session cgroup" 808 sshd 800000 999 0 /c1 "/usr/sbin/sshd" 1 0 "mnt:[1]" /usr/sbin/sshd
hostile "host root bash with age_mover as a substring of argv" 809 bash 800000 999 0 / "bash|/root/age_mover.sh" 1 0 "mnt:[1]" /bin/bash
hostile "host root node with the API path as argv[2]" 810 node 800000 999 0 / "node|x.js|/usr/local/unraid-api/dist/main.js" 1 0 "mnt:[1]" /usr/local/bin/node
# the real ones stay protected when they are the largest
ok '[ "$(pick)" = 200 ]' 'real host sshd, the API and the mover child stay protected next to all of that'
# a binary replaced by an update shows " (deleted)": still the host's own path
ln -sfn "/usr/sbin/sshd (deleted)" "$P/100/exe"
ok '[ "$(pick)" = 200 ]' 'host sshd whose binary was replaced (exe "... (deleted)") stays protected'
ln -sfn /usr/sbin/sshd "$P/100/exe"
# pid 1 mount namespace unreadable: nothing counts as a protected host process (fails toward killable)
mv "$P/1/ns/mnt" "$P/1/ns/mnt.x"
ok '[ "$(pick)" = 100 ]' "without pid 1's mount namespace the strict identities match nothing (host sshd, oom_score 999, is chosen)"
mv "$P/1/ns/mnt.x" "$P/1/ns/mnt"
oomd --mode observe --proc-root "$P" --state-dir "$W/bad" --once --protect-ident 'relative|0=x' >/dev/null 2>&1; rc=$?
ok '[ $rc = 2 ]' "a malformed identity is refused (rc=$rc)"
rm -rf "$P/700" "$P/710"
# worker pools (13h): a php-fpm master (ppid 1) with 10 workers of ~150 MiB private memory each, under
# --min-victim-mb alone and with a lower oom_score than the 1.2 GiB container hog (pid 200); together 1.4 GiB.
mkproc "$P" 900 php-fpm 2000 666 0 / "php-fpm: master process (/etc/php-fpm.conf)" 1 0 "mnt:[1]" /usr/sbin/php-fpm
for i in $(seq 901 910); do mkproc "$P" "$i" php-fpm 40000 700 0 / "php-fpm: pool www" 900 0 "mnt:[1]" /usr/sbin/php-fpm 150000; done
POOL='/usr/sbin/php-fpm|ppid=1;/usr/sbin/nginx|ppid=1'
I13H="$IDENTS;/usr/sbin/php-fpm|ppid=1;/usr/sbin/nginx|ppid=1"
I13G="$IDENTS;/usr/sbin/php-fpm;/usr/sbin/nginx"   # 13g: the program alone, so every worker was protected
pv() { local s=$W/pv; rm -rf "$s"; mkdir -p "$s"; oomd --mode observe --proc-root "$P" --state-dir "$s" --sustain 0 --once --protect-cgroup /machine "$@" >/dev/null 2>&1; tail -n 1 "$s/kills.csv" 2>&1 | cut -d, -f2-4,6-7; }
L=$(pv --protect-ident "$I13G")
ok '[[ $L == would-kill,200,hog,* ]]' "control (13g identities): the workers are protected, the container bystander is chosen: $L"
L=$(pv --protect-ident "$I13H")
ok '[[ $L == would-kill,200,hog,* ]]' "control (13h identities, no --pool-ident): each worker alone loses to the bystander: $L"
L=$(pv --protect-ident "$I13H" --pool-ident "$POOL")
ok '[[ $L == "would-kill,900,php-fpm workers x10,1500000,"* ]]' "with --pool-ident the pile-up of workers is the victim, recorded as the master's pool: $L"
ok '[ "$(cut -d, -f5 <<<"$L")" -eq $(( (1000 + 1500000 * 1000 / 4194304) * 2 / 3 )) ]' "the pool's score is on the oom_score scale (1000 + per mille) * 2/3: $L"
L=$(pv --protect-ident "$I13G" --pool-ident "$POOL")
ok '[[ $L == would-kill,200,hog,* ]]' "a worker matched by an exe-only protect identity is never pooled (protection wins): $L"
mkproc "$P" 920 php 500000 990 0 / "php|/root/x.php" 900 0 "mnt:[1]" /usr/bin/php
L=$(pv --protect-ident "$I13H" --pool-ident "$POOL")
ok '[[ $L == would-kill,920,php,* ]]' "a child of the master running another program is judged alone, not as a worker: $L"
rm -rf "${P:?}/920"
mkproc "$P" 921 php-fpm 500000 990 0 "/docker/$ID" "php-fpm: pool www" 900 0 "mnt:[2]" /usr/sbin/php-fpm
L=$(pv --protect-ident "$I13H" --pool-ident "$POOL")
ok '[[ $L == would-kill,921,php-fpm,* ]]' "a container php-fpm whose parent pid equals the host master's is judged alone: $L"
rm -rf "${P:?}/921"
mkproc "$P" 922 php-fpm 500000 990 0 "/docker/$ID" "php-fpm: master process" 1 0 "mnt:[2]" /usr/sbin/php-fpm
L=$(pv --protect-ident "$I13H" --pool-ident "$POOL")
ok '[[ $L == would-kill,922,php-fpm,* ]]' "hostile: a container php-fpm with ppid 1 is neither a protected master nor a pool: $L"
rm -rf "${P:?}/922"
mkproc "$P" 923 php-fpm 500000 990 0 / "php-fpm: master process" 900 0 "mnt:[1]" /usr/sbin/php-fpm
for i in 924 925; do mkproc "$P" "$i" php-fpm 1000 700 0 / "php-fpm: pool www" 923 0 "mnt:[1]" /usr/sbin/php-fpm 4000; done
L=$(pv --protect-ident "$I13H" --pool-ident "$POOL")
ok '[[ $L == "would-kill,900,php-fpm workers x11,"* ]]' "a php-fpm that is not started by init is a worker, not a protected master (its own children are not a pool): $L"
# the not-init php-fpm's children now hold more together (4 GB anon) than the master's pool, each alone less
for i in 924 925; do mkproc "$P" "$i" php-fpm 500000 700 0 / "php-fpm: pool www" 923 0 "mnt:[1]" /usr/sbin/php-fpm 2000000; done
L=$(pv --protect-ident "$I13H" --pool-ident "/usr/sbin/php-fpm")
ok '[[ $L == "would-kill,900,php-fpm workers x11,"* ]]' "a pool identity without ppid=1 still makes only a master started by init a pool master (the not-init php-fpm's bigger children are not pooled): $L"
rm -rf "${P:?}/923" "${P:?}/924" "${P:?}/925"
# the master is protected by ppid 1: alone and the largest it is never chosen
mkproc "$P" 900 php-fpm 900000 999 0 / "php-fpm: master process (/etc/php-fpm.conf)" 1 0 "mnt:[1]" /usr/sbin/php-fpm 10000
for i in $(seq 901 910); do rm -rf "${P:?}/$i"; done
L=$(pv --protect-ident "$I13H" --pool-ident "$POOL")
ok '[[ $L == would-kill,200,hog,* ]]' "the php-fpm master itself (ppid 1) stays protected when it is the largest: $L"
L=$(pv --protect-ident "$IDENTS" --pool-ident "$POOL")
ok '[[ $L == would-kill,900,php-fpm,* ]]' "control: without its protect identity the master (pool master, no workers) is the victim: $L"
oomd --mode observe --proc-root "$P" --state-dir "$W/bad" --once --protect-ident '/usr/sbin/php-fpm|ppid=2' >/dev/null 2>&1; rc=$?
ok '[ $rc = 2 ]' "only ppid=1 is a parent condition; ppid=2 is refused, not read as an argv entry (rc=$rc)"
rm -rf "${P:?}/900"
oomd --mode observe --proc-root "$P" --state-dir "$W/bad" --once --pool-ident '/usr/sbin/php-fpm|ppid=x' >/dev/null 2>&1; rc=$?
ok '[ $rc = 2 ]' "a malformed pool identity is refused (rc=$rc)"
# every candidate small -> no-victim
rm -rf "$P/200" "$S"; mkdir -p "$S"
run --min-victim-mb 256
L=$(tail -n 1 "$S/kills.csv" 2>&1)
ok '[[ $L == *,no-victim,600,small,*largest-candidate-below-min-victim-mb* ]]' "no-victim when the largest candidate is under the minimum: $L"
# above the threshold: nothing
rm -rf "$S"; mkdir -p "$S"; printf 'MemTotal: 4194304 kB\nMemAvailable: 3000000 kB\nShmem: 0 kB\n' >"$P/meminfo"
run
ok '[ ! -e "$S/kills.csv" ]' 'no line while memory is above the threshold'
ok 'grep -q "^threshold_kB=209715$" "$S/oomd.status"' 'threshold = smaller of 5% (209715 kB) and 1536 MiB'
# ZFS ARC above c_min counts as available
printf 'MemTotal: 4194304 kB\nMemAvailable: 102400 kB\nShmem: 0 kB\n' >"$P/meminfo"
mkdir -p "$P/spl/kstat/zfs"; printf 'name type data\nc_min 4 104857600\nsize 4 1073741824\n' >"$P/spl/kstat/zfs/arcstats"
rm -rf "$S"; mkdir -p "$S"; run
ok '[ ! -e "$S/kills.csv" ] && grep -q "^ARC_reclaimable_kB=946176$" "$S/oomd.status"' 'reclaimable ARC lifts available above the threshold'
oomd --mode enforce --proc-root "$P" --state-dir "$S" --once >/dev/null 2>&1; rc=$?
ok '[ $rc = 2 ]' "enforce with --proc-root is refused (rc=$rc)"
oomd --proc-root "$P" --once >/dev/null 2>&1; rc=$?
ok '[ $rc = 2 ]' "no --mode is refused (rc=$rc)"
"$B" --mode observe --min-pct 0 >/dev/null 2>&1; rc=$?
ok '[ $rc = 2 ]' "out-of-range value is refused (rc=$rc)"
ok '"$B" --version | grep -Eq "^bulkhead-oomd [0-9]{4}\.[0-9]{2}\.[0-9]{2}[a-z]?$"' 'version'
# 2026.12.21a: /proc/PID/cmdline of a process stuck in the kernel never answers. A FIFO nobody writes to blocks a
# read the same way. Each read gets --read-timeout-ms, and nothing waits for it for good. A process that was read
# before keeps the answer it got then (same pid and start time); one that was never read is "unknown" where the answer
# needs an argument: it is left alone (not the victim, no pool master), and the status file counts it.
mkstuck() { rm -rf "${1:?}/${2:?}"; mkproc "$@"; rm -f "$1/$2/cmdline"; mkfifo "$1/$2/cmdline"; }   # rm first: mkproc would write into a FIFO left there and wait for good
rm -rf "$P/spl"; printf 'MemTotal: 4194304 kB\nMemAvailable: 102400 kB\nShmem: 2048 kB\n' >"$P/meminfo"   # memory is short again, no ARC
base=$(pick); ok '[[ $base =~ ^[0-9]+$ ]]' "control: the tree as it is has a victim (pid $base)"
mkproc "$P" 810 node 800000 999 0 / "node|x.js" 1 0 "mnt:[1]" /usr/local/bin/node
v=$(pick); ok '[ "$v" = 810 ]' "control: a host node with other arguments and the highest oom_score is the victim ($v)"
mkstuck "$P" 810 node 800000 999 0 / "" 1 0 "mnt:[1]" /usr/local/bin/node
t0=$(date +%s); s=$W/stuck; rm -rf "$s"; mkdir -p "$s"; run --state-dir "$s" --read-timeout-ms 300 >"$W/stuck.out" 2>&1; rc=$?; t1=$(date +%s)
v=$(tail -n 1 "$s/kills.csv" 2>&1 | cut -d, -f3)
ok '[ $rc = 0 ] && [ $((t1 - t0)) -le 5 ]' "a command line that never answers does not hang the killer (rc=$rc, $((t1 - t0)) s)"
ok '[ "$v" = "$base" ]' "the same node, never read and not answering, is left alone: it may be the API, so it is not the victim ($v, as without it)"
ok 'grep -Eq "^ident_unknown=[1-9]" "$s/oomd.status" && grep -qx "ident_cached=0" "$s/oomd.status"' "and the status file counts it as unknown: $(grep -h '^ident_' "$s/oomd.status" | tr '\n' ' ')"
mkstuck "$P" 810 node 800000 999 0 / "" 1 0 "mnt:[1]" /sbin/init
v=$(pick); ok '[ "$v" = "$base" ]' "control: an identity of the program file alone (/sbin/init) needs no command line and still protects ($v)"
ok 'grep -Eq "^proc_read_timeouts=[1-9]" "$s/oomd.status" && grep -Eq "^proc_reads_waiting=[1-9]" "$s/oomd.status"' "the status file counts the reads that timed out: $(grep -h '^proc_read' "$s/oomd.status" | tr '\n' ' ')"
rm -rf "${P:?}/810"
mkstuck "$P" 811 hog 800000 999 0 / "" 1 0 "mnt:[1]" /bin/hog
v=$(pick); ok '[ "$v" = 811 ]' "a stuck process whose program file matches no identity needs no command line: it stays a candidate ($v)"
rm -rf "${P:?}/811"
mkstuck "$P" 812 bash 500 10 0 / "" 1 0 "mnt:[1]" /bin/bash
mkproc "$P" 813 rsync 900000 999 0 / rsync 812 0 "mnt:[1]" /usr/bin/rsync
v=$(pick); ok '[ "$v" = 813 ]' "a never-read bash that does not answer gives its child nothing: the child is judged by what can be read and is the victim ($v)"
mkstuck "$P" 812 hog 500 10 0 / "" 1 0 "mnt:[1]" /bin/hog
v=$(pick); ok '[ "$v" = 813 ]' "control: under a stuck parent whose program no identity names, the same child is the victim ($v)"
rm -rf "${P:?}/812"; mkproc "$P" 812 bash 500 10 0 / "" 1 0 "mnt:[1]" /bin/bash
printf 'mover|/usr/local/emhttp/plugins/ca.mover.tuning/age_mover|' | tr '|' '\0' >"$W/mv.cmdline"; rm -f "$P/812/cmdline"; cp "$W/mv.cmdline" "$P/812/cmdline"
v=$(pick); ok '[ "$v" = "$base" ]' "control: the same bash with the mover's readable command line protects its child ($v)"
rm -rf "${P:?}/812"
v=$(pick); ok '[ "$v" = 813 ]' "control: without that parent the same rsync is the victim ($v)"
rm -rf "${P:?}/813"
# the reader mode PHP uses: one request per line, an answer per request, a time limit per read
RP=$W/rproc; mkdir -p "$RP/11" "$RP/12"
printf 'a\0b c\0' >"$RP/11/cmdline"; printf 'Rss: 5 kB\nPss: 3 kB\n' >"$RP/11/smaps_rollup"; mkfifo "$RP/12/cmdline"
t0=$(date +%s)
printf '11 c\n11 s\n12 c\n12 c\n13 c\n11 c\nbad\n11 x\n' | "$B" --proc-reader --proc-root "$RP" --read-timeout-ms 300 >"$W/reader.out" 2>"$W/reader.err"; rc=$?
t1=$(date +%s)
printf 'OK 6\na\0b c\0OK 20\nRss: 5 kB\nPss: 3 kB\nTIMEOUT\nTIMEOUT\nERR\nOK 6\na\0b c\0ERR\nERR\n' >"$W/reader.want"
ok '[ $rc = 0 ] && cmp -s "$W/reader.out" "$W/reader.want"' "reader: data with its length, TIMEOUT for a read that never answers (and at once for the same pid again), ERR for a missing pid or a bad request; later requests still answered (rc=$rc)"
ok '[ $((t1 - t0)) -le 3 ]' "reader: ends at end of input although one read is still waiting ($((t1 - t0)) s)"
"$B" --proc-reader --mode observe >/dev/null 2>&1; rc=$?
ok '[ $rc = 2 ]' "--proc-reader with --mode is refused (rc=$rc)"
ok 'cmp -s "$B" "$(dirname "$B")/bulkhead-procread"' 'bulkhead-procread is the same program as bulkhead-oomd'
# the shipped program with every list option: Unraid's rc.samba and rc.sshd ask "pgrep -cf /usr/sbin/smbd" whether that
# daemon runs, so none of the listed names may be seen on our command line (PR #1). pgrep looks at the one pid only.
# shellcheck disable=SC2329  # called inside the ok() strings
seen() { local pat=$1 pid=$2; pgrep -f -- "$pat" | grep -cx "$pid"; }
LI='/usr/sbin/smbd|ppid=1;/usr/sbin/sshd;/usr/sbin/nginx|ppid=1'; LT='/bin/bash|1=/usr/local/sbin/mover'; LP='/usr/sbin/php-fpm|ppid=1'
mkdir -p "$W/hstate"
bash -c 'sleep 30; :' x --protect-ident "$LI" --protect-tree "$LT" --pool-ident "$LP" --protect postgres & ctl=$!   # the lists left in place
"$B" --mode observe --proc-root "$P" --state-dir "$W/hstate" --protect-ident "$LI" --protect-tree "$LT" --pool-ident "$LP" --protect postgres,plexsrv >/dev/null 2>&1 & hp=$!
for _ in $(seq 50); do [ -s "$W/hstate/oomd.status" ] && break; sleep 0.1; done
for s in /usr/sbin/smbd /usr/sbin/sshd /usr/sbin/nginx /usr/local/sbin/mover /usr/sbin/php-fpm postgres; do
  ok '[ "$(seen "$s" "$ctl")" = 1 ]' "control: a process with the lists on its command line is found by pgrep -f $s"
  ok '[ "$(seen "$s" "$hp")" = 0 ]' "the running killer is not found by pgrep -f $s"
done
ok '[ "$(seen "$B" "$hp")" = 1 ] && [ "$(seen "--state-dir $W/hstate" "$hp")" = 1 ]' 'and it is still found by its own path and its state directory'
kill "$hp"; pkill -P "$ctl" sleep; kill "$ctl"; wait "$hp" "$ctl" 2>/dev/null
# enforce kill path (2026-12-16): the pid chosen by the scan is read again after pidfd_open, and a process that is no
# longer the one chosen (other start time, so the pid ended and was reused, or another cgroup) is never signalled.
# The source is built with -DOOMD_TEST, which only adds a command run between scan and kill and allows enforce with a
# test tree; the victim's pid in the tree is a real process of this test, so a kill is real and can be seen.
TB=$W/oomd-test-bin
if gcc -O1 -Wall -Wextra -Werror -DOOMD_TEST -DVERSION='"test"' -o "$TB" "$HERE/tools/oomd/bulkhead-oomd.c" 2>"$W/gcc.log"; then
  kt() {   # hook-command: run enforce once against a tree whose only candidate is a real sleep; prints alive|killed
    local P3=$W/kproc S3=$W/kstate; rm -rf "$P3" "$S3"; mkdir -p "$P3" "$S3"
    sleep 300 & local vp=$!
    printf 'MemTotal: 4194304 kB\nMemAvailable: 102400 kB\nShmem: 2048 kB\n' >"$P3/meminfo"
    mkproc "$P3" 1 init 100 0 0 / "" 0 0 "mnt:[1]" /sbin/init
    mkproc "$P3" "$vp" hog 300000 800 0 "/docker/$ID" "" 1 0 "mnt:[2]"
    OOMD_TEST_BETWEEN=${1//@V/$P3/$vp} "$TB" --mode enforce --proc-root "$P3" --state-dir "$S3" --sustain 0 --once >"$W/kt.out" 2>&1
    sleep 0.3
    local st; st=$(cut -d' ' -f3 "/proc/$vp/stat" 2>&1)   # a killed child stays a zombie (Z) until it is reaped
    if [ "$st" = S ] || [ "$st" = R ]; then echo alive; kill "$vp"; else echo "killed($st)"; fi
    wait "$vp" 2>/dev/null   # its exit status (killed or terminated) is not what is checked
    grep -h '^last=' "$S3/oomd.status" >>"$W/kt.out"
  }
  r=$(kt ''); ok '[[ $r == killed* ]]' "control: enforce kills the chosen process through its pidfd ($r)"
  r=$(kt "sed -i 's/ 0 100 1000 / 0 200 1000 /' @V/stat"); ok '[ "$r" = alive ] && grep -q "not-killed-pid-changed" "$W/kt.out"' "a pid whose start time changed between scan and kill (it ended and the number was reused) is not signalled ($r)"
  r=$(kt "echo 0::/ >@V/cgroup"); ok '[ "$r" = alive ]' "a pid now in another cgroup is not signalled ($r)"
  r=$(kt "echo -1000 >@V/oom_score_adj"); ok '[ "$r" = alive ]' "a pid that became protected (adj -1000) is not signalled ($r)"
  r=$(kt "ln -sfn /bin/other @V/exe"); ok '[ "$r" = alive ]' "a pid that runs another program now (same argv[0], other /proc/PID/exe) is not signalled ($r)"
  # a worker pool: a real master and two real workers (sleeps) described in the tree as a php-fpm master and its pool
  pt() {   # hook-command (@W2 = the second worker's tree folder): prints the state of master, worker 1, worker 2
    local P3=$W/pproc S3=$W/pstate; rm -rf "$P3" "$S3"; mkdir -p "$P3" "$S3"
    sleep 300 & local m=$!; sleep 300 & local w1=$!; sleep 300 & local w2=$!
    printf 'MemTotal: 4194304 kB\nMemAvailable: 102400 kB\nShmem: 2048 kB\n' >"$P3/meminfo"
    mkproc "$P3" 1 init 100 0 0 / "" 0 0 "mnt:[1]" /sbin/init
    mkproc "$P3" "$m" php-fpm 2000 666 0 / "php-fpm: master process (/etc/php-fpm.conf)" 1 0 "mnt:[1]" /usr/sbin/php-fpm
    for w in $w1 $w2; do mkproc "$P3" "$w" php-fpm 400000 700 0 / "php-fpm: pool www" "$m" 0 "mnt:[1]" /usr/sbin/php-fpm 1500000; done
    local h=${1//@W2/$P3/$w2}
    OOMD_TEST_BETWEEN=$h "$TB" --mode enforce --proc-root "$P3" --state-dir "$S3" --sustain 0 --once --protect-ident "$I13H" --pool-ident "$POOL" >"$W/pt.out" 2>&1
    sleep 0.3
    local o='' p st
    for p in $m $w1 $w2; do st=$(cut -d' ' -f3 "/proc/$p/stat" 2>&1); if [ "$st" = S ] || [ "$st" = R ]; then o+=' alive'; kill "$p"; else o+=' killed'; fi; done
    wait "$m" "$w1" "$w2" 2>/dev/null   # exit statuses (killed or terminated) are not what is checked
    echo "${o# }"
  }
  r=$(pt ''); ok '[ "$r" = "alive killed killed" ]' "control: a chosen pool loses both workers, the master stays ($r)"
  r=$(pt "echo -1000 >@W2/oom_score_adj"); ok '[ "$r" = "alive killed alive" ]' "a pool worker that became protected after the scan is not signalled ($r)"
  # a running oomd must not show the listed paths in its cmdline: rc.samba and rc.sshd test "running" with an
  # unanchored pgrep -f /usr/sbin/smbd (or sshd), so a visible list made Samba refuse to start
  mkdir -p "$W/cstate"
  "$TB" --mode observe --proc-root "$P" --state-dir "$W/cstate" --protect-ident "$IDENTS" --protect-tree "$TREE" --pool-ident "$POOL" >/dev/null 2>&1 & op=$!
  sleep 0.3; c=$(tr '\0' ' ' <"/proc/$op/cmdline" 2>&1); kill "$op"; wait "$op" 2>/dev/null
  ok '[[ $c == *--protect-ident* && $c == *"--state-dir $W/cstate"* && $c != */usr/sbin/sshd* && $c != *age_mover* && $c != *php-fpm* ]]' "a running oomd blanks its ident lists in /proc/PID/cmdline ($c)"
else
  ok false "the test build of bulkhead-oomd compiles: $(head -c 400 "$W/gcc.log")"
fi
if [ -x "$TB" ]; then   # more checks with the test build
  # 2026.12.21a, remembered answers: two scans in one process (OOMD_TEST_SCANS=1), a command run between them
  two() {   # hook-command: prints "victim1 victim2", leaves the status file in $W/two
    local s=$W/two; rm -rf "$s"; mkdir -p "$s"
    OOMD_TEST_SCANS=1 OOMD_TEST_RESCAN=$1 "$TB" --mode observe --proc-root "$P" --state-dir "$s" --sustain 0 --once --read-timeout-ms 300 \
      --protect-cgroup /machine --protect-ident "$IDENTS" --protect-tree "$TREE" >"$W/two.out" 2>&1
    cut -d, -f3 "$s/kills.csv" | tail -n 2 | tr '\n' ' '
  }
  st() { grep -h '^ident_' "$W/two/oomd.status" | tr '\n' ' '; }
  fifo="rm -f $P/810/cmdline && mkfifo $P/810/cmdline"
  mk810() { rm -rf "${P:?}/810"; mkproc "$P" 810 node 800000 999 0 / "$1" 1 0 "mnt:[1]" /usr/local/bin/node; }   # rm first: the cmdline there may be a FIFO
  mk810 "node|/usr/local/unraid-api/dist/main.js"
  v=$(two true); ok '[ "$v" = "$base $base " ]' "control: two scans, the API node with the highest oom_score is never the victim ($v)"
  v=$(two "$fifo"); ok '[ "$v" = "$base $base " ] && grep -Eq "^ident_cached=[1-9]" "$W/two/oomd.status" && grep -qx "ident_unknown=0" "$W/two/oomd.status"' "a protected process that stops answering stays protected: the answer read before is used ($v; $(st))"
  mk810 "node|x.js"
  v=$(two "$fifo"); ok '[ "$v" = "810 810 " ] && grep -Eq "^ident_cached=[1-9]" "$W/two/oomd.status"' "a process read before as not protected stays a candidate when it stops answering ($v; $(st))"
  mk810 "node|/usr/local/unraid-api/dist/main.js"
  reuse="sed -i 's/ 100 1000 / 222 1000 /' $P/810/stat && $fifo"
  v=$(two "$reuse"); ok '[ "$v" = "$base $base " ] && grep -qx "ident_cached=0" "$W/two/oomd.status" && grep -Eq "^ident_unknown=[1-9]" "$W/two/oomd.status"' "pid reuse: another process (other start time) under the API's pid inherits nothing, it is unknown ($v; $(st))"
  mk810 "node|x.js"
  v=$(two "$reuse"); ok '[ "$v" = "810 $base " ] && grep -qx "ident_cached=0" "$W/two/oomd.status"' "pid reuse the other way: the answer 'not protected' is not inherited either, the new process is left alone ($v; $(st))"
  rm -rf "${P:?}/810"
  # the answers are collected before memory is short (at start, then every 30 s)
  printf 'MemTotal: 4194304 kB\nMemAvailable: 4000000 kB\nShmem: 2048 kB\n' >"$P/meminfo"
  two true >/dev/null
  ok 'grep -Eq "^ident_remembered=[1-9]" "$W/two/oomd.status" && ! grep -qs would-kill "$W/two/kills.csv"' "with memory free no victim is looked for, and the answers are on record all the same ($(st))"
  printf 'MemTotal: 4194304 kB\nMemAvailable: 102400 kB\nShmem: 2048 kB\n' >"$P/meminfo"
  # the time box: a never-read process is left alone for UNK_PASSES passes and UNK_GRACE_S seconds, then it is a candidate
  rm -rf "${P:?}/810"; mkstuck "$P" 810 node 800000 999 0 / "" 1 0 "mnt:[1]" /usr/local/bin/node
  v=$(two true); ok '[ "$v" = "$base $base " ] && grep -Eq "^ident_unknown=[1-9]" "$W/two/oomd.status" && grep -qx "ident_aged=0" "$W/two/oomd.status"' "never read, two scans within a second: inside the 10 s grace it is left alone ($v; $(st))"
  v=$(OOMD_TEST_GRACE_S=0 two true); ok '[ "$v" = "$base 810 " ] && grep -Eq "^ident_aged=[1-9]" "$W/two/oomd.status"' "the same with the grace over (passes alone decide): unknown in the first scan, an ordinary candidate and the victim in the second ($v; $(st))"
  # the process answers again: a writer on the FIFO lets the waiting read return (as the kernel does when the lock is
  # free again), then the file is a plain one
  back="printf x > $P/810/cmdline; sleep 0.3; rm -f $P/810/cmdline && printf 'node\\0/usr/local/unraid-api/dist/main.js\\0' > $P/810/cmdline"
  v=$(OOMD_TEST_GRACE_S=0 two "$back"); ok '[ "$v" = "$base $base " ] && grep -qx "ident_aged=0" "$W/two/oomd.status"' "it answers before the grace is over and is the API: protected, never taken ($v; $(st))"
  rm -rf "${P:?}/810"
  # worst case for one scan: every read the killer may wait for (64) never answers
  PM=$W/manyproc; mkdir -p "$PM"; cp "$P/meminfo" "$PM/meminfo"
  mkproc "$PM" 1 init 100 0 0 / "" 0 0 "mnt:[1]" /sbin/init
  mkproc "$PM" 20 hog 300000 800 0 "/docker/$ID" "" 1 0 "mnt:[2]"
  for i in $(seq 1001 1070); do mkstuck "$PM" "$i" node 1000 900 0 / "" 1 0 "mnt:[1]" /usr/local/bin/node; done
  s=$W/many; rm -rf "$s"; mkdir -p "$s"; t0=$(date +%s.%N)
  "$TB" --mode observe --proc-root "$PM" --state-dir "$s" --sustain 0 --once --read-timeout-ms 1000 --protect-ident "$IDENTS" >"$W/many.out" 2>&1; rc=$?
  t1=$(date +%s.%N); took=$(echo "$t1 $t0" | awk '{printf "%.1f", $1 - $2}')
  ok '[ $rc = 0 ] && [ "$(tail -n 1 "$s/kills.csv" | cut -d, -f3)" = 20 ] && grep -qx "proc_reads_waiting=64" "$s/oomd.status" && awk "BEGIN{exit !($took >= 3 && $took < 7)}"' "worst case: 70 host node processes never answer, 1 s limit as in use; the killer waits 3 x 1 s, then 20 ms for each of the next 61, refuses the rest at once, leaves all 70 alone and still names the container hog ($took s, rc=$rc, $(grep -h '^proc_reads_waiting' "$s/oomd.status"))"
fi
echo "$n checks, $fail failed"
exit $((fail > 0))
