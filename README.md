# Bulkhead

An Unraid plugin that keeps the server reachable when memory runs out. Named after a ship's bulkheads, which keep one leak from sinking the whole ship.

- **Docker cap**: one memory cap on all containers together (default auto: RAM less the Shmem and kernel memory outside Docker, VMs and a reserve for the host, at most 75% of RAM). When they reach it, the kernel reclaims and kills inside Docker only.
- **Container and plugin caps**: a cap per container, and a group with a cap per plugin daemon, with suggestions from the observed peaks, leaving out peaks that came with a kill or would-kill.
- **Protection**: SSH, the web GUI (emhttpd, nginx), the Unraid API and the system log share a memory reserve; Bulkhead's own OOM killer never takes them, nor the php-fpm master (its workers are judged together, as one pool).
- **Early OOM killer**: when available memory (MemAvailable plus the reclaimable ZFS cache) stays under a threshold, it ends the largest process outside the protected set, before the server stalls. Never the array, Docker or libvirt, and no VM while **Never kill VMs** is yes (the default).
- **History**: a memory timeline in RAM, copied to the flash drive once an hour, when the plugin stops, and after a kill (at most once per 5 minutes); assessments that say what grows and why, over the last hour and the last 24 h, and stalls (a gap in the samples with memory pressure next to it).
- **Web GUI request limits** (an option, off by default): makes the burst of a page reload smaller, the one behind `server reached max_children setting (50)` in the system log. A limit on how many requests a browser may run at once on one connection and, if wanted, another number of PHP workers, as presets with their reasons or as your own numbers. Each change is tested before the reload and put back when the test fails; Off, stopping or removing the plugin takes it out again.

Every feature has a mode: **off**, **observe** (shows what it would do, changes nothing) or **enforce**. A fresh install starts with all five features in observe, the early OOM killer included: it logs what it would end and ends nothing until you switch it to enforce on the Settings tab. Stopping or removing the plugin puts back every value it changed.

Requires Unraid 7.3.6 or newer (cgroup v2). Utilities, Bulkhead.

## Install

In the Unraid web interface go to Plugins, then Install Plugin, paste this address into "Enter URL of remote plugin file or local plugin file" and click Install:

```
https://raw.githubusercontent.com/luuvasara/unraid-bulkhead/main/unraid-bulkhead.plg
```

## Screenshots

A fresh install on a test server, every feature in observe.

| Status, dark theme | Settings, light theme |
|---|---|
| ![Status tab, dark theme](docs/screenshots/status-dark.png) | ![Settings tab, light theme](docs/screenshots/settings-light.png) |
| **Caps** | **About tab** |
| ![Caps tab, light theme](docs/screenshots/caps-light.png) | ![About tab, dark theme](docs/screenshots/about-dark.png) |

## Build

    tools/oomd/build.sh VERSION   # the killer, a static binary built in a container
    ./build.sh                    # the package
    tests/run-tests.sh            # in the test container

## Support

Bugs and feature requests: [issues](https://github.com/luuvasara/unraid-bulkhead/issues).

## Licence

GPL-2.0, see [LICENSE](LICENSE).
