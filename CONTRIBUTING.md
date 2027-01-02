# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

## Sign-off (DCO)

Every commit needs a `Signed-off-by` line, which says you wrote the change or
have the right to submit it under the licence of the
folder it is in
([Developer Certificate of Origin](https://developercertificate.org)):

```sh
git commit -s -m "Explain what changed and why"
```

There is no contributor licence agreement.

## Rules for code

- Go standard library first. A new dependency needs a reason in the pull request
  and a permissive licence (MIT, BSD, Apache-2.0; MPL-2.0 only unmodified). GPL
  and AGPL are refused by the licence check.
- Tools only read. Mark every tool with `sdk.Read`; the relay refuses `sdk.Write`. A change goes only
  through `internal/change`, with a preview, the approval of a person and a way back.
- Never log or return a credential. Device output goes through the guard.
- Tests run against the mock FortiOS API (`mock/fortios`), never a real device.
- People come from the newest release to the guides on `main`. When a guide describes something that this release doesn't
  have, that part begins with "Not in" and the version, such as `**Not in v0.3.1.**`. The [threat model](docs/threat-model.md) has one list of them at its top.
  A new check gets this line on [its page](docs/checks.md) by itself: `make docs`
- Does somebody who uses the relay have to do something because of your change, such as give a setting another name? Then say
  so in the pull request, and [what it means for the version](docs/update.md#what-the-numbers-mean).
- Before you push: `make check` (race tests, fuzz, cross-build, lint,
  govulncheck and `scripts/third-party-notices.sh --check`). Pull requests
  only run `make fast`; the full suite is `full.yml`, started by hand and for
  every release.

## Before a release

The number and the text of a release are in [RELEASE.md](RELEASE.md). The first line is the number, such as `# v0.1.0`.
Everything below it is the text on the page of the release. Change both in one pull request. The tests check the form.
Once that is on `main`, GitHub runs all tests, makes the files, tries them on each system, sets the tag and publishes the release.
So the review of this pull request is the last look before it is public. `gh workflow run release.yml` tries all this without
publishing anything.

Did a workflow file change on `main` while the tests ran? Then the last job stops before it publishes, and says on which commit
a person has to set the tag. After that, run the job again.

With the files of `make release` in `dist`, this shows what publishing them would do, and changes nothing:

```sh
NUMBER=v0.1.0 GITHUB_REPOSITORY=besfort-ai/besfort GITHUB_SHA=$(git rev-parse HEAD) go run ./cmd/publish-release publish -dry-run
```

Small updates of packages and actions can reach `main` without a person. So before every release,
somebody reads what changed in them since the last one, and the release text says that it was done:

```sh
git diff v0.1.0 HEAD -- go.mod go.sum .github/workflows # with the number of the last release
```

For each new version, read the changes in its source, not only its release notes. The first release
has none before it: look at every package in `go.mod` and every action.

In the same release, the notes about the one before go out, because it has all of it now:

```sh
git grep -niE 'not in v|v0\.1\.0|newer versions' -- docs internal/checks internal/tried # with the number of the last release
```

For the page of the checks, `make docs` does that as soon as the README names the new release. It then writes every check of
today into `cmd/besfort/testdata/released-checks.txt`. Take out those that came after the release, and run it again.
`git show v0.13.0:docs/checks.md` shows which ones it has, with its own number.

`bash scripts/name-release.sh v0.1.0`, with the number of the new release, names it in the README, the start guide and this
file, and takes the list of its checks from its tag. Run `make docs` after it. The notes stay for you to take out.

Run `go generate ./internal/support` too. It collects the words of the relay's messages, because the file from
`besfort support` shows no others.

## New connectors

[Add a device](docs/add-a-device.md) shows the way, with a small example. A connector
implements `sdk.Connector` in `connectors/<name>`. Bring a mock of the
device API with synthetic or scrubbed fixtures, and tests that prove the
connector only reads. Each tool says with `sdk.Asks` which device a call is about, so that the
audit log names it. A connector for devices also implements `sdk.DeviceLister`: `list_devices`
names only the devices of connectors that do.
