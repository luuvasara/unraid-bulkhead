# Changelog

Copied by the build from the <CHANGES> block of unraid-bulkhead.plg; edit the .plg, not this file.

## 2026.12.23b
- Fix: SMB shares could go down and stay down while Bulkhead's early OOM killer was running, and SSH could be hit the same way. Unraid's start scripts (/etc/rc.d/rc.samba and /etc/rc.d/rc.sshd) decide whether Samba or SSH runs by looking for its program path on any command line, and the killer had those paths on its own (its list of programs never to kill). So a stop reported "Failed" and a start "Already started" although nothing ran. The killer now clears these lists from its command line as soon as it has read them. Found and fixed by @Joly0 in https://github.com/luuvasara/unraid-bulkhead/pull/1, confirmed by @BilikoX. All versions before this one are affected.
- After the update: if your shares are still unreachable, run `/etc/rc.d/rc.samba start` in a terminal once. The update itself does not start or stop Samba or SSH.
- The list of names from "Never kill also" is cleared from the command line too. What is protected has not changed.
- The change list on the About tab now has links: pull requests, issues and the GitHub profiles of the people who contributed.
## 2026.12.21j
- New option on the Settings tab, off by default: Web GUI request limits. It makes the burst of a page reload smaller, the one behind "server reached max_children setting (50)" in the system log: a limit on how many requests a browser may run at once on one connection (nginx http2_max_concurrent_streams) and, if wanted, another number of PHP workers (php-fpm pm.max_children). Presets with their reasons (One browser, Household, Small server, Many clients, Remote over a slow link) or your own numbers: stream limit 8 to 128, PHP workers 20 to 200.
- How it is applied: one marked line in /etc/nginx/nginx.conf and, only when the worker number differs from Unraid's, one value in /etc/php-fpm.d/www.conf. Each is tested first (nginx -t, php-fpm -t), a failed test or reload puts the file back as it was, and the reload goes through Unraid's own rc scripts. Both files live in RAM: Bulkhead applies the numbers again after a boot, and Off, stopping or removing the plugin takes its change out again. A change of the PHP worker number reloads php-fpm, and a web GUI request under way at that moment fails once.
- The Status tab (Web GUI workers) and `bulkhead status` say what holds: the numbers, since when, or why they were not applied. When Unraid's own files set a stream limit, the option stands down and says so.
- A settings value that is refused now comes with what it must be (for example a whole number from 8 to 128).
- `Restart daemon` and a plugin update keep the web GUI request limits in place; `bulkhead stop` and removing the plugin take them out.
## 2026.12.21i
- Early OOM killer: the call that asks the kernel to free a killed process's memory at once now has the same time limit as the process name reads (1 s). When the call does not return in that time, the killer goes on with its next check and the kernel frees the memory when the process ends, as it always does. A process that waits like this is not chosen again: the next check goes to the next process. How a process is ended is unchanged.
- The killer's status file has two new lines: release_timeouts and releases_waiting.
## 2026.12.21g
- Process name reads now have a time limit. A process that is stuck in the kernel never answers when its command line is read (ps and pgrep hang on it too), and Bulkhead waited with it. The daemon, the early OOM killer, the bulkhead command and the migration script now give each such read a time limit. A process that stops answering keeps the role it had: the command line read earlier from the same process (same pid and start time) is used. A process that never answered is left alone: not moved between groups, not counted in a group, not taken by Bulkhead's OOM killer when the answer would depend on its arguments; the kernel's own OOM killer still covers it. Both kinds are counted under Assessments ("Unreadable"). A scan waits for at most 3 such reads; what it did not get to is read first in the next scan.
- A process whose command line was never read is left alone for a short time only (the daemon: 3 scans; the early OOM killer: 3 passes and 10 s). After that it is handled by its program file, parent and cgroup alone and can be chosen like any other process. What it started gets nothing from it. It counts as the mover only when Unraid's mover pid file names it or one of its children runs the move program.
- New program file bulkhead-procread (the killer's program under its own name) does these reads for the daemon.
## 2026.12.21f
- Status tab: new block "Web GUI workers". It shows the limit of PHP workers, how many run now, the most seen, how often the limit was reached, how many requests wait, the memory per worker, the highest limit the memory allows, and whether a full pool was a short burst or is held. Every row names where its number was read.
- A full pool is told apart: a burst drains in seconds (one tab reloading); held means requests waited on every sample for 60 s or longer. Bulkhead shows this only: it does not change the limit and sends no notification about it.
- Worker memory is now measured as PSS (shared memory counted once). The old line summed RSS, which counts the memory the workers share once per worker.
- The counting runs in the Bulkhead daemon and asks nothing of php-fpm, so it keeps working while every worker is busy. Its reads that can stop answering (a worker's memory file, the ss program) have a time limit of 1 s.
- Caps, protection and the early OOM killer are unchanged.

## 2026.12.18a
- Author shown as luuvasara (was "Bulkhead project").
- The Plugins page shows the name Bulkhead and its description, not the plugin ID: the package now has its README.

## 2026.12.16a
- Docker cap: new default "auto". It works out what Docker can have from what the host needs: RAM, minus Shmem and kernel memory outside Docker, minus memory of VMs, minus a reserve for the host and the early OOM kill threshold. Settings shows the sum. VM memory that is also shared memory counts once. Never under a quarter of RAM. A value you saved earlier (75% was the default before) stays as it is.
- Caps suggestions leave out a peak that came within an hour of a kill, a would-kill or a no-victim event, because that peak is the runaway, not the normal size. An incident shortly before midnight also leaves out the next day's maximum. The reason under each suggestion names the peak that was left out.
- Status shows the last 24 hours: which container grew fastest, by how much per hour and when, and the highest Docker use against its cap as it is now. The day of samples is read in one pass, so a short sample interval with many containers stays within PHP's memory.
- Status says when samples stopped for a while: with high memory pressure (PSI full avg10) before or after the gap, or on a kernel without PSI little available memory, the server was most likely frozen; a kill at the end of the gap is named. After a change of the sample interval, the older samples at their own spacing are not counted as gaps.
- Early OOM killer: before it ends a process it now reads the process again after opening it, and ends it only if it is still the one it chose (same start time, same cgroup, same program, still not protected). The program is compared by the executable file itself, not by its command line. For a pool of workers, each worker is read again the same way, and the pool is left alone when its master process ended in the meantime. A process number that was reused between the choice and the kill is left alone and logged. This gap was in the killer since its first release and is closed in this one.

## 2026.12.14b
- Clearer install steps in the README.
- Shorter README introduction.

## 2026.12.14a
- First public release, on GitHub. Install: in the Unraid web interface go to Plugins, then Install Plugin, paste the address from the README into "Enter URL of remote plugin file or local plugin file" and click Install. Updates arrive through Plugins, Check for updates.
- Every feature starts in observe, the early OOM killer included: it logs what it would end and ends nothing until you switch it to enforce on the Settings tab.
