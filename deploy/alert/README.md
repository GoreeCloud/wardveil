# Wardveil alert delivery

This component reads the report written by the [security pulse](../pulse/README.md)
and sends a message when a problem starts, ends or stays open. It supports a
self-hosted ntfy server for phones and SMTP for email. It never changes the host
and collects nothing else.

## Behavior

- A problem must appear in two pulse reports before it is announced, and be
  absent from two before it is called fixed. A job that is restarting therefore
  sends nothing. Signs of intrusion, such as a changed key file, are announced
  at once.
- Problems that stay open are listed again once per `reminder_hours`.
- Each channel has its own state. A failed channel is retried every run without
  repeating messages elsewhere, and the run exits 2 so that the failure is
  visible to the pulse.
- If the pulse report is missing or too old, that is announced. Earlier problems
  are not called fixed.
- ntfy messages name the affected unit, port or file. Email leaves your own
  infrastructure, so it carries only general wording.

Email needs implicit TLS, usually port 465. ntfy needs HTTPS, except on loopback
or in the overlay range 100.64.0.0/10, where the overlay already encrypts traffic.

## Install

1. Install the pulse first.
2. Copy `tools/alert/wardveil_alert.py` from a reviewed revision to
   `~/.local/libexec/wardveil/`, mode 0600.
3. Create `~/.local/state/wardveil-alert/`, mode 0700.
4. Copy `alert.example.json` to `~/.config/wardveil/alert.json`, mode 0600.
   Replace the example values and remove any channel that you do not use.
5. Save each password at a hidden prompt, never on a command line:
   `python3 -I ~/.local/libexec/wardveil/wardveil_alert.py --store-secret ~/.config/wardveil/smtp-password`
6. Run the program with `--test`, then with `--dry-run`.
7. Install the two `wardveil-alert` unit files as user units and enable the timer.

Use a dedicated sending account for email. A mail password stored on a server can
often read that account's mail as well.

## Private ntfy server

`compose.yaml` and `ntfy/` run ntfy without root, capabilities, a web page, sign-up
or anonymous access. It listens on loopback. `wardveil-ntfy-private.socket` offers
it on one private overlay address.

Copy the files to a private directory and replace the example address in
`server.yml` and the socket. Create `data/`, owned by the user that runs the
container. Then create one account that can only publish and one that can only read:

```
docker compose exec ntfy ntfy user add publisher
docker compose exec ntfy ntfy access publisher example-alerts write-only
docker compose exec ntfy ntfy user add phone
docker compose exec ntfy ntfy access phone example-alerts read-only
```

`ntfy token add publisher` prints the token for `token_file`. Avoid leaving it in
a terminal log.

## Watch the server from another host

A server cannot report that it is down. Set `heartbeat_file` to a path that a
second host can read, and add its directory to `ReadWritePaths` in a drop-in. The
file holds only a time. Install this component on the second host with
`watcher.example.json`. It sends a message when the heartbeat stops and another
when it returns.

## Remove

Disable the timer and the socket, remove the unit files and run
`systemctl --user daemon-reload`. Run `docker compose down` for ntfy. Revoke the
mail password at the provider.
