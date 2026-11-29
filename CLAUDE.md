# GitHub Actions cost rule (owner's standing rule)

GitHub Actions minutes are paid on private repositories, and a GitHub-hosted macOS minute costs 10 times a Linux minute. In November 2026 macOS runners were two thirds of the bill and the spending limit stopped a release build.

- **macOS jobs in private repositories run on the owner's own Mac**: `runs-on: [self-hosted, macOS, hanzala-mac]`. Never use `macos-latest`, `macos-26` or any other GitHub-hosted macOS runner there. The Mac must be on, with its runner running, when such a job starts.
- **Never use the self-hosted Mac in a public repository**, and never let it run code from a fork's pull request: anyone could then run code on the owner's computer. Public repositories use GitHub-hosted runners, which are free for them.
- Self-hosted jobs cannot use `sudo` (so no `setup-xcode`). Check required tools in an early step and fail with a clear message instead.
- Everything else runs on `ubuntu-latest`, and only when needed: limit `push` and `pull_request` triggers with `paths`, skip drafts, cancel superseded PR runs, and prefer `workflow_dispatch` for releases, deploys and one-off jobs. Never add `schedule` triggers without the owner's approval.
- Before adding or changing a workflow, say what it will cost per run.

# Standing decisions (owner, November 2026)

Decisions made with the owner. Follow them in every session; change one only when the owner says so, and update this file in the same pull request. No secrets, keys, source identities or story content belong here.

- **Talk to the owner in Arabic.**
- **Nothing is merged, published or deployed without the owner's explicit approval** (they say «ادمج» or «انشر»). Work on a branch and open a pull request; green tests are not approval.
- **Sensitive material never goes to an AI tool or AI scanner** (Copilot, GitHub AI Scan, external model APIs): the HANZALA FORTRESS encryption code, vault contents, HNIS data, and anything that could identify a journalistic source. An AI review is never a substitute for the independent human security audit.
- **Security baseline stays green**: gitleaks secret scan on pull requests, weekly CodeQL (results kept in the run; the job fails on any finding), third-party actions pinned to commit SHAs. Fix findings; do not suppress or skip them.
- **Secrets live only in the platform's secret store** (GitHub, Cloudflare, DigitalOcean), never in the repository. One Anthropic key per project.

## HANZALA FORTRESS (Hanzalaomator and hanzala-fortress-core are one project)
- Treat both repositories as **one product**: a change to the shared core goes into both, in matching pull requests.
- Vault v2: password unlock accepts a payload only in its role's slot (visible at 0, concealed at 1). Do not reorder slots or relax this check.
- An **independent human security audit** is still outstanding and comes before any claim that the vault is safe for at-risk journalists.
- Release checklist: Hanzalaomator #176.
