# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

Does somebody with a server have to do something because of your change, such as give a setting another name? Then say so
in the pull request, and [what it means for the version](docs/setup.md#what-the-numbers-mean).

We take changes to everything except the `cx/` folder.

## Sign-off (DCO)

Every commit needs a `Signed-off-by` line, which says you wrote the change or
have the right to submit it under the license of the part you change: Apache 2.0 for
`internal/gateway/`, MIT for everything else
([Developer Certificate of Origin](https://developercertificate.org)):

```sh
git commit -s -m "Explain what changed and why"
```

There is no contributor license agreement.

## Rules for code

- Go standard library first. A new dependency needs a reason in the pull request
  and a permissive license (MIT, BSD, Apache-2.0; MPL-2.0 only unmodified). GPL
  and AGPL are refused by the license check.
- Pages are templ, htmx and Tailwind, served by Go. No inline scripts or styles.
  After a change in `web/`, run `scripts/generate.sh` and commit the result.
- Every table with an organization's data has forced Row-Level Security. A test
  fails without it.
- Never log a token, code, cookie or query string.
- Code outside `cx/` never imports `cx/`.

## Tests

The database tests need PostgreSQL and a normal role:

```sql
CREATE ROLE besfort_app LOGIN PASSWORD 'test';
CREATE DATABASE besfort_test OWNER besfort_app;
```

```sh
export BESFORT_TEST_DATABASE_URL='postgres://besfort_app:test@localhost:5432/besfort_test?sslmode=disable'
make check
```

Without that variable they are skipped, and `make check` says so in its last line. With
`BESFORT_TEST_NEEDS_DB=1` they fail instead, for a computer that should always have a
database. Pull requests always run them.
