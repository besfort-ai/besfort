# Besfort: notes for coding agents

`CLAUDE.md` only points here.

- Public repo: MIT, `cx/` under the Besfort Commercial License. No customer data, own ids, secrets or internal plans.
- MCP server code and SDK packages get Apache-2.0 in their own folder with their own LICENSE.
- Code outside `cx/` never imports `cx/`. The build without `cx/` must work.
- Go 1.27.5 or newer. Standard library first; dependencies only with a permissive licence.
- Pages are templ + htmx 2 + Tailwind v4, served by Go. No Node at runtime, no inline scripts or styles (the Content-Security-Policy forbids them). Light theme only. Browser target: Baseline Widely available.
- Every table with tenant data gets `ENABLE` and `FORCE ROW LEVEL SECURITY` with a `besfort.tenant_id` policy. Reach those tables only through `Store.InTenant`.
- Sign-in fails closed: no allowed directory, no proof of MFA, no session. Never weaken those checks. The dev sign-in runs only on the `local` stage.
- Never log tokens, codes, cookies, query strings or tool output.
- Before a commit: `make check`. After a change in `web/`: `scripts/generate.sh`. After a dependency change: `scripts/third-party-notices.sh`. Commit the results.
- Commits need a DCO sign-off (`git commit -s`).
- Write for people outside the project: page text, comments, docs, errors, logs, commits, issues and pull requests. Say what works now, in words a customer understands. No milestone, task or decision codes, and no notes about what comes later. `scripts/wording.sh` catches the common ones.
- Plain words in docs, short sentences, no em dashes.
