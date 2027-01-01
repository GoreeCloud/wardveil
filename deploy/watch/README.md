# Wardveil security watch

The watch checks twice a day whether published vulnerabilities or breaches touch
one host. It runs as an ordinary user. It only reports: it never updates,
restarts or changes anything. The [pulse](../pulse/README.md) covers the host's
own packages and settings.

## What it checks

| Check | Source | Finding |
| --- | --- | --- |
| `containers` | Docker on this host | The images that run now. Skipped ones are always named |
| `exploited` | CISA list of exploited vulnerabilities | A recent entry names a product you use, and any image finding on the list becomes urgent |
| `images` | Trivy and its vulnerability database | High and critical holes that have a fix, and any hole that attackers use |
| `apps` | Security advisories on GitHub | The maker says that the running version is affected, or the range is unclear |
| `parts` | OSV database, and the source of our own apps | A library or program that is built into an app has a published hole |
| `breaches` | Have I Been Pwned list of breached sites | A supplier had a breach within the last year |

A check that did not run is reported as `NOT CHECKED` and fails the job. Its older
findings stay. A finding ends only when a later check no longer sees it.

## Parts of our own apps

An app on a phone carries its own libraries, and no container scan sees them. Each
entry in `parts` names one of them:

| Setting | Meaning |
| --- | --- |
| `file` | Where the app's source says the version: owner, repository, branch and path on GitHub |
| `before` | The text right before the version in that file |
| `ecosystem`, `package` | How OSV names the part: `GIT` with an address, or `Maven` |
| `tag` | How its maker writes a version, such as `openssl-{}` |
| `known` | An old version with a known hole. Leave it empty only if none has one |

OSV answers a wrong name and a clean part alike: with nothing. So each check first
asks about `known`, and fails if that finds nothing. OSV may also name a version
that the maker has repaired already, so read a finding before acting on it.

## Use

```
wardveil_watch.py --config FILE status
wardveil_watch.py --config FILE news
wardveil_watch.py --config FILE handled FINDING --days 7 --note "What was decided, and why"
```

A decision lasts 30 days at most, or 3 days for a hole that attackers use. The
finding returns sooner when something new is added to it.

## Install

1. Copy `tools/watch/wardveil_watch.py` from a reviewed revision to
   `~/.local/libexec/wardveil/`, mode 0600.
2. Install a verified [Trivy](https://github.com/aquasecurity/trivy) release at the
   path named in the settings. Check its signature. Versions 0.69.4 to 0.69.6
   were tampered with in March 2026.
3. Copy `watch.example.json` to `~/.config/wardveil/watch.json`, mode 0600, and
   replace every example value. Create `~/.local/state/wardveil-watch`, mode 0700.
4. Copy the two unit files to `~/.config/systemd/user/`, then run
   `systemctl --user daemon-reload` and
   `systemctl --user enable --now wardveil-watch.timer`.

## Limits

- Access to Docker is as powerful as root. The watch only lists and reads images.
- Not covered: stopped containers, repositories, phones, and programs installed
  outside packages and containers. Parts of apps are covered only if they are listed,
  and by the version in the source, which can be newer than the installed app.
- Apps whose makers publish no advisories on GitHub are covered only by the image
  scan. Holes without a fix are counted, not listed.
- The breach list covers suppliers, not the addresses of people.
- No findings is not proof that a host is safe.

## Remove

Run `systemctl --user disable --now wardveil-watch.timer`, then delete the two unit
files, the program, its settings and its state folder.
