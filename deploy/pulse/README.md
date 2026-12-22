# Wardveil security pulse

The pulse is a small, read-only check that runs on one Debian or Ubuntu host as
an ordinary user. It makes no network requests and needs no Docker or root
access. It writes one private report to `~/.local/state/wardveil-pulse/latest.json`.

## What it checks

| Finding | Meaning |
| --- | --- |
| `service_inactive`, `unit_failed` | A required service is down, or any unit has failed |
| `timer_inactive`, `timer_not_enabled` | A scheduled job is enabled but not running, or is missing |
| `listener_unexpected` | A port is open beyond loopback and is not on the reviewed list |
| `login_account_unexpected`, `extra_uid_zero` | An account that can log in, or a second root account, was not reviewed |
| `watched_file_changed`, `watched_file_unsafe_or_missing` | A pinned file such as `authorized_keys` changed |
| `security_updates_pending`, `package_index_stale`, `reboot_required` | Security maintenance is due |
| `php_runtime_present` | A PHP runtime exists on the host and needs review |
| `health_report_stale`, `site_unhealthy`, `backup_not_fresh` | Results read from an optional health report |

A check that cannot be completed produces an `_unknown`, `_unreadable` or
`_missing` finding. It never counts as a pass.

Listeners are written as `protocol/port@scope`. `any` means every interface and
`bound` means one specific address. A service that moves from `bound` to `any`
is a new finding. Unlisted UDP sockets in the ephemeral port range are only
counted, because ordinary clients open and close them constantly. Unlisted TCP
listeners are always reported.

## Status

| Status | Exit | Meaning |
| --- | --- | --- |
| `ok` | 0 | No findings in the covered checks |
| `ok_with_accepted` | 0 | Every finding is covered by a current acceptance, and each is listed |
| `attention` | 2 | At least one finding is open |
| `blocked` | 3 | Wrong host, or untrusted configuration or state |

`ok` covers only the checks above. `not_covered` in each report lists what was
not assessed. The report also names what is new and what was resolved since the
previous run.

## Accepting a known finding

A check that is always red is soon ignored. Record a known problem under
`accepted` with its exact finding name, a reason and an expiry date no more than
90 days ahead. Wildcards are rejected. The finding stays visible and becomes
open again on expiry.

## Install

1. Copy `tools/pulse/wardveil_pulse.py` from a reviewed revision to
   `~/.local/libexec/wardveil/`, mode 0600.
2. Create `~/.config/wardveil/` and `~/.local/state/wardveil-pulse/`, mode 0700.
3. Copy `pulse.example.json` to `~/.config/wardveil/pulse.json`, mode 0600, and
   replace every example value. Review each observed value before you list it.
4. Preview with `python3 -I ~/.local/libexec/wardveil/wardveil_pulse.py --no-write`.
5. Copy the two unit files to `~/.config/systemd/user/`. Run
   `systemctl --user daemon-reload`, then
   `systemctl --user enable --now wardveil-pulse.timer`.
6. Confirm a next run with `systemctl --user list-timers wardveil-pulse.timer`.

User timers need lingering (`loginctl enable-linger`) to run without a login.

## Watch the watcher

The pulse cannot report its own absence. Have a different monitor, preferably on
another host, run `wardveil_pulse.py --check-fresh 45`. It exits 2 when no report
was written in the last 45 minutes.

## Limits

An intruder with this user's access can alter the program, its configuration and
its report. Treat the pulse as early warning, not as proof that the host is safe.
It does not deliver alerts.

## Remove

Run `systemctl --user disable --now wardveil-pulse.timer`, delete the two unit
files and run `systemctl --user daemon-reload`. The report and configuration can
be kept or deleted; nothing else depends on them.
