# Build the files of a release yourself

Anybody can check that the files of a release come from the code you can read here and the libraries it names. Build them
from the same commit, and you get the same files, to the last byte.

It shows that the files were made from this commit, the libraries in `go.mod` and `go.sum`, and Go, and from nothing
else.

## What you need

A computer with Linux, Git, curl, [Go from go.dev](https://go.dev/dl/), 1.26 or newer, and about 2 GB of free space. The
script loads the exact version of Go that the release was built with, and the libraries. Go compares both with known
checksums. The Go of a Linux distribution may be set so that it doesn't load another version. Then the script stops and
says so.

The computer has to reach the internet directly. The script doesn't take over the settings for a proxy.

## Build and compare

For v0.2.0, in an empty folder:

```sh
git clone https://github.com/besfort-ai/besfort
cd relay
git checkout v0.2.0
scripts/release.sh v0.2.0 without-checks
```

After some minutes the files are in the folder `dist`. Load the list of the published ones into the folder above, and compare:

```sh
curl -L -o ../published https://github.com/besfort-ai/besfort/releases/download/v0.2.0/SHA256SUMS
(cd dist && sha256sum --check --ignore-missing ../../published)
```

For v0.2.0 there should be eleven lines, and each should end with `OK`. The list names one more file,
`besfort-v0.2.0-parts.cdx.json`, with the names of all libraries. Another program makes it, so it isn't in `dist`, and the
command leaves it out.

**This compared your files with the list. Compare the file that you downloaded, too.** In the folder where it is:

```sh
sha256sum besfort-v0.2.0-linux-amd64.tar.gz
```

Take the name of your file. The number must be the same as in the line for this file in your own `dist/SHA256SUMS`.

For another release, write its number instead of `v0.2.0` everywhere.

## When a file is different

- **You built it with `go build`.** Then it is another file, although the code is the same: Go writes into the program how
  it was built. Use the script.
- **You are on another commit.** `git log -1` should show the commit that the page of the release names.
- **Neither of them?** Please [tell us privately](../SECURITY.md), with the name of the file, and don't start the
  downloaded one.

`gh attestation verify` from the [start guide](start.md#1-download) is the faster check. It shows that GitHub built the file
from this repository. When you build it yourself, you don't have to rely on GitHub's computers for that.
