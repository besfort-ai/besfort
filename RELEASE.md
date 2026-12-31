# v0.13.0

## What you have to do

This is the first release published from `github.com/besfort-ai/besfort` (formerly `github.com/besfort-ai/relay`).

- **If you build from source or import Go packages,** update your module path from `github.com/besfort-ai/relay` to `github.com/besfort-ai/besfort`.
- **If you installed with Homebrew or Scoop,** switch to the new repository URL as shown in [Homebrew and Scoop](https://github.com/besfort-ai/besfort/blob/main/docs/homebrew-scoop.md).
- **If the relay may change an OPNsense** (`changes.json`), make sure the read key has the **Firewall: NAT: Source NAT** right.

**Everybody else:** download the new release from [besfort-ai/besfort](https://github.com/besfort-ai/besfort/releases/latest) and update as usual. [How to update](https://github.com/besfort-ai/besfort/blob/main/docs/update.md)

Homebrew and Scoop can offer this version later than this page. `besfort --version` shows which one you have.

## New

- **Repository and module migrated to `besfort-ai/besfort`.** All links, Go imports, Homebrew/Scoop manifests, systemd units, Claude Desktop extension metadata, and docs now point to `besfort-ai/besfort` and [Besfort Cloud](https://besfort.ai).
- **One command turns changes on for a FortiGate, or off for any device.**
- **Firewall review findings include the change that repairs them.**
- **Rules for any OPNsense interface, aliases that fetch their list, and ping in "which rule decides".**

## Better

- **Reviews begin with a short summary**, show device kinds clearly, and shorten the list of finished changes.
- **Updated README** with plain US English, offline backup review, [check.besfort.ai](https://check.besfort.ai), and Besfort Cloud overview.

## Checked

No package dependency and no GitHub Actions workflow changed since v0.12.0; only the module path in `go.mod` changed from `github.com/besfort-ai/relay` to `github.com/besfort-ai/besfort`.
