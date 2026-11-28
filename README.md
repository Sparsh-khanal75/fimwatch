# fimwatch

![CI](https://github.com/Sparsh-khanal75/fimwatch/actions/workflows/ci.yml/badge.svg) ![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MITRE](https://img.shields.io/badge/MITRE-T1098%20%7C%20T1548%20%7C%20T1565-red)

A small file integrity monitor (FIM) for Linux servers. It records a trusted state of the files you care about, then tells you what changed, ranked by how much it matters: a new line in `/etc/passwd` or `authorized_keys` is critical, a new setuid binary is high, an app file edit is medium.

The baseline is **signed with HMAC-SHA256**, so an attacker who edits it to hide their change is caught too.

```
$ export FIMWATCH_KEY=...            # keep this off the server if you can
$ fimwatch init /etc /home /usr/local/bin -b /var/lib/fimwatch/baseline.json
Baseline of 4 files written to /var/lib/fimwatch/baseline.json (HMAC-SHA256 signed)

# ...an attacker adds a root user, an SSH key, a sudoers rule and a setuid copy of a script...

$ fimwatch check -b /var/lib/fimwatch/baseline.json
[2026-11-25 14:30:02] 5 change(s) since baseline of 2026-11-24T09:00:00+00:00:
  CRITICAL modified    /srv/etc/passwd
                       content changed (28 -> 49 bytes)
  CRITICAL added       /srv/etc/sudoers.d/99-x
                       new file
  CRITICAL modified    /srv/home/deploy/.ssh/authorized_keys
                       content changed (31 -> 58 bytes)
  HIGH     added       /srv/usr/local/bin/.update
                       new file (setuid/setgid bit)
  HIGH     permissions /srv/usr/local/bin/backup.sh
                       -rw-r--r-- -> -rw-rw-rw- (world-writable)
```

## Screenshots

These come from `bash examples/demo.sh`, which builds a throwaway server tree, signs a baseline, then simulates an intrusion. The intrusion weakens `sshd_config`, adds an SSH key, a cron backdoor, a sudoers rule, a setuid dropper and a web shell, and deletes a file to cover its tracks.

![fimwatch terminal output after a simulated intrusion](docs/screenshots/terminal.png)

**HTML report (`--html report.html`):** a self-contained dashboard you can attach to an incident ticket.

![fimwatch HTML dashboard](docs/screenshots/html-report.png)

## What it records

For every file: SHA-256 of the content, permissions, owner and group, size, and symlink targets. Symlinks are recorded, not followed.

## How changes are ranked

| Severity | When | Why it matters |
|---|---|---|
| critical | Any change to account, sudo, SSH, PAM, cron, systemd unit, shell profile or `ld.so.preload` files | Classic persistence and privilege escalation (T1098, T1136, T1053, T1543, T1546, T1574) |
| high | New setuid/setgid file, a file becoming world-writable, a symlink pointing somewhere new | Privilege escalation (T1548.001) and hijacking |
| medium | Content changed, file added, removed or re-owned | Could be a deploy, could be tampering (T1565) |
| low | Permissions tightened or otherwise changed harmlessly | Worth knowing, not worth a page |

## Usage

```bash
pip install .
fimwatch init /etc /usr/local/bin --exclude "*.log" --exclude "/etc/mtab"
fimwatch check                            # exit 0 clean, 1 changes, 3 baseline tampered
fimwatch check --json changes.json        # for a SIEM
fimwatch check --html report.html         # self-contained HTML dashboard
fimwatch check --update                   # after a planned change: accept it and re-sign
fimwatch check --watch 300                # check every 5 minutes
```

The key comes from `FIMWATCH_KEY` or `--key-file`. Store it somewhere an attacker with root on the box can't read, for example a secret injected by your scheduler, otherwise they can re-sign a forged baseline. The baseline file is written atomically with `0600` permissions.

Cron example that alerts only when something changed:

```cron
*/15 * * * * root FIMWATCH_KEY=$(cat /run/secrets/fim) fimwatch check -b /var/lib/fimwatch/baseline.json --json /var/log/fim.json || logger -p auth.alert "fimwatch: integrity change"
```

## Tests

```bash
pytest -q
```

The tests plant a backdoor user, a sudoers drop-in, a setuid binary and a retargeted symlink, and check that each is caught at the right severity. They also check that an edited baseline and a wrong key are both rejected. CI runs the same scenario end to end with the CLI.

## Limits

This compares snapshots; it isn't a real-time kernel monitor (auditd/inotify), so a change that's made and reverted between checks is missed. A root attacker can also stop the tool itself, so run checks from outside the host or ship results off-box if that matters.

## License

MIT
