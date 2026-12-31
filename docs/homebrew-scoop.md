# Install the relay with Homebrew or Scoop

[Homebrew](https://brew.sh) is for macOS and Linux, [Scoop](https://scoop.sh) is for Windows. This repository has what
both need, so you add it once and then install and update the relay like your other programs.

**These ways are for the program, not for a service that runs all the time.** Use them to run `besfort` yourself, or to let
an AI client on your computer start it. Homebrew and Scoop put the program where your own account can change it. A relay
that runs as a service holds the keys to your devices, so only root or an administrator should be able to change it. For a
service, use [the download](start.md#1-download) or, on Linux, [a package](linux-packages.md), and then
[connect it](connect.md). The same goes for [an AI client on Linux that must not get the key](linux-ai-client.md).

Homebrew and Scoop can be behind the newest release for a while. `besfort --version` shows which one you have, and
[this page](https://github.com/besfort-ai/besfort/releases/latest) always shows the newest one.

## Homebrew: macOS and Linux

Homebrew builds the relay on your computer from the source of a release. For that it installs Go, if it is not there.

Install:

```sh
brew tap besfort-ai/besfort https://github.com/besfort-ai/besfort
brew install besfort-ai/besfort/besfort
besfort --version
```

Write the whole name, `besfort-ai/besfort/besfort`, when you install. Homebrew then trusts this one formula. With the short
name, it asks you to trust it first.

Update. First see which version you have and which one you would get:

```sh
brew update
brew info besfort
```

**Read before you go on.** Open the [list of releases](https://github.com/besfort-ai/besfort/releases) and read the text of
each one after yours, up to the one you would get. Do what stands there under "What you have to do". Then:

```sh
brew upgrade besfort
besfort --version
```

`brew upgrade` without a name updates the relay together with everything else, so read the texts before that, too. Homebrew
deletes the old version after an update. [Go back](#go-back) says how to get it again.

Take it away:

```sh
brew uninstall --force besfort
brew untap besfort-ai/besfort
```

## Scoop: Windows

Scoop downloads the zip of a release for your processor and compares its SHA-256 with the one in this repository. Type
these in a normal PowerShell, not one opened with "Run as administrator". Scoop needs Git to add a repository; skip the
first line if you have it.

Install:

```powershell
scoop install git
scoop bucket add besfort https://github.com/besfort-ai/besfort
scoop install besfort/besfort
besfort --version
```

Update. First see which version you have and which one you would get:

```powershell
scoop update
scoop info besfort
```

**Read before you go on.** Open the [list of releases](https://github.com/besfort-ai/besfort/releases) and read the text of
each one after yours, up to the one you would get. Do what stands there under "What you have to do". Then close your AI
client, because Scoop doesn't update a program that runs:

```powershell
scoop update besfort
besfort --version
```

`scoop update *` updates the relay together with everything else, so read the texts before that, too.

Take it away, again with the AI client closed:

```powershell
scoop uninstall besfort
scoop bucket rm besfort
```

## Go back

This repository offers Homebrew and Scoop only one version. So you install an older one by hand:

1. Close your AI client.
2. An older version can refuse a config that has newer settings. [Go back](update.md#5-go-back) in the update guide lists
   them for each version. Take out those that the older one doesn't know, and keep a copy.
3. `besfort check` says where the audit file is. Give that file another name and keep it: it is the record of your calls. The
   older version can take a newer file for changed and not start, so it begins a new one.
4. Take the program away, with `brew uninstall --force besfort` or `scoop uninstall besfort`.
5. Download the version you had from the [list of releases](https://github.com/besfort-ai/besfort/releases). Check and unpack
   it as in steps [1](start.md#1-download) and [2](start.md#2-unpack) of the start guide.
6. Write the new path into the settings of your AI client, as [its guide](claude-desktop.md) shows: `/usr/local/bin/besfort`,
   or on Windows `C:\Program Files\Besfort\besfort.exe`. Then run `besfort check`, and open the client when every device says `ok`.

The commands in the update guide are for a relay that was installed by hand. Take only the list of settings from there.

## A warning can still come

The programs have no signature from Apple or Microsoft. macOS, Windows or a security program can warn you or stop the
program, also when you installed it in one of these ways. [When something goes wrong](problems.md) says what to do.

## Then

Go on with [step 3 of the start guide](start.md#3-create-a-key-on-the-fortigate). You don't need its steps 1 and 2, and no
`Set-Alias` on Windows.

An AI client needs the whole path of the program. Where [its guide](claude-desktop.md) names one, write the one that this
shows:

| Installed with | Command | The path to write |
|---|---|---|
| Homebrew | `echo "$(brew --prefix)/bin/besfort"` | what it shows |
| Scoop | `scoop prefix besfort` | what it shows, followed by `\besfort.exe` |

Both paths stay the same when you update.

**Did you install the relay by hand before?** Then your terminal may still find that copy. `which -a besfort` on macOS and
Linux, or `Get-Command besfort -All` in PowerShell, shows every one it finds. Remove the old program only if no service uses
it.

Taking the program away leaves your config, your stored keys and the record of calls. To remove those too, see points 2 to 4
of [Remove it](start.md#remove-it).

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
