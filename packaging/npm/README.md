# Wirecall for npm (release template)

**Wirecall is not yet published to npm.** Do not install packages under these
names until the [v0.3.0 release](https://github.com/chrisblaschke/wirecall/releases)
assets are live and the project announces the official npm packages.

The package has no install hooks or runtime JavaScript dependencies. During
installation, npm selects a native package pinned to version 0.3.0 for Linux,
macOS or Windows on x64 or arm64.

The [launcher](bin/wirecall.js) resolves the installed executable at
`@wirecall-cli/<platform>-<arch>/bin/wirecall` (`wirecall.exe` on Windows).
It passes your arguments directly to the binary, shares the terminal and
returns the command's exit status. The launcher never downloads a binary,
checks for updates or invokes a shell.

If npm omitted the platform package, the launcher prints installation options
and exits with status 1. Once v0.3.0 is available, verify the release archive
against `checksums.txt` before extracting it, or install from source with Go.

```sh
go install github.com/chrisblaschke/wirecall/cmd/wirecall@v0.3.0
```
