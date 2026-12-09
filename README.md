# CompLock Updater

Installs the [CompLock](https://deadlockconfig.com/) pack for Deadlock and shows when a mod has an update.

This is a hardened fork of [jcStani/CompLock-Updater](https://github.com/jcStani/CompLock-Updater). **[Download CompLock.exe](https://github.com/JeremyMorse/CompLock-Updater-Secure/releases/latest/download/CompLock.exe)** from this repository's releases and run it. There is nothing to install.

![The CompLock Updater window](screenshot.png)

## What it changes

| Where | What |
|---|---|
| `game\citadel\addons\` | the pack's files |
| `game\citadel\gameinfo.gi` | the pack's gameinfo.gi (your old one is kept) |
| `video.txt` | only with Recommended Video Settings on (your old one is kept) |
| `%LOCALAPPDATA%\CompLock\` | its own settings and log |

It never touches game binaries or game memory, never asks for administrator rights, and never runs in the background.
Every download is checked before anything in the game folder changes.

## Windows warning

The exe is not signed, so Windows SmartScreen warns the first time it runs: More info, then Run anyway.

## Hardening in this fork

The app downloads its pack data from deadlockconfig.com. Upstream, that data could name any file path, so a compromised
site could have written or deleted files anywhere your account can reach. This fork checks everything the site sends
(see `src/Guard.cs`) and refuses the whole pack if anything is off:

| Check | What it stops |
|---|---|
| Every file name must be `pakNN_dir.vpk` or `pakNN_NNN.vpk`, and every path is checked to stay in `addons` before a write, move or delete | writing or deleting outside the game's addons folder (`..\`, `C:\...`, `\\server\...`, alternate data streams) |
| Entries in `complock.json` that aren't pak names are dropped | a tampered state file making Remove delete other files |
| Download URLs must be plain paths on the site, ending in the file's SHA-256 prefix | downloads from other hosts; installs with no hash to check |
| The SHA-256 prefix is always checked, plus the full SHA-256 when the data gives one | swapped files that still match the size and CRC32 |
| Downloads are cut off past their stated size; sizes are capped at 2 GiB | filling the disk with an endless download |
| Responses must come from the site after any redirect (at most 3), and `COMPLOCK_SITE` must be https | redirects to another host; plain-http overrides |
| gameinfo.gi settings must be plain names and values; every SearchPaths entry must be a relative path inside the game | injected gameinfo.gi blocks; making the game load content from other folders |
| Links in the window must be paths on the site | links to other sites or `file:` URLs |

What it can't do: the site is still trusted for what the mods themselves contain.

### Tests

    powershell -ExecutionPolicy Bypass -File tests\security.ps1 [-Live]

These run offline against a made-up game folder and a local stand-in for the site, which also plays a site that has
been taken over. `-Live` also checks that the real site's current pack data passes every check. The release workflow
runs them with `-Live` and only publishes if they pass. `test.ps1` is upstream's end-to-end test against the live site.

### Building

Push a tag that matches `AppVersion` in `src/Core.cs` (currently `v3`) to build and publish a release with GitHub Actions.
Or run the workflow by hand (Actions > release > Run workflow) to build and test it, and download the exe from the run's artifacts.
Locally on Windows: `powershell -ExecutionPolicy Bypass -File build.ps1`.

## Privacy

No account, telemetry or analytics. It only downloads the pack from deadlockconfig.com.

By jcStani; hardening by JeremyMorse. [MIT](LICENSE)
