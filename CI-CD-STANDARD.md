# CI/CD standard

What every a14a repository with code is expected to do.

## 1. Workflow

Every repo has a CI workflow at `.github/workflows/ci.yml` that:

- runs on `pull_request` and on `push` to the default branch;
- declares a top-level `permissions:` block, starting from `contents: read`,
  and grants more only on the job that needs it;
- sets `concurrency` so a new push to a pull request cancels the previous run
  (`cancel-in-progress: ${{ github.event_name == 'pull_request' }}`); runs on the
  default branch are not cancelled;
- sets `timeout-minutes` on every job;
- installs from the lockfile and fails if it is out of date
  (`bun install --frozen-lockfile`, `npm ci`, `uv sync --locked`,
  `cargo build --locked`).

## 2. Gates

CI fails the pull request unless all of these pass:

| Gate | Bun / TypeScript default |
|---|---|
| Lint and format | `bun run lint:check` (Biome) |
| Type check | `bun run typecheck` |
| Unit tests | `bun run test` |
| Build | `bun run build` |
| Smoke test (web apps) | `bun run test:smoke` (Playwright), or an equivalent check against the built app |
| Security scan | the shared workflow, see [Security checks](#10-security-checks) |

Other stacks use their equivalent (`ruff` + `pytest`, `go vet` + `go test`,
`cargo clippy` + `cargo test`). If tests exist in the repo, CI runs them.

## 3. Runners

- **Private repositories** run on the self-hosted pool with the full label set:
  `runs-on: [self-hosted, Linux, X64, default]`. Do not use a bare
  `self-hosted`.
- **Public repositories** run on GitHub-hosted runners (`ubuntu-latest`). A
  self-hosted runner must never execute code from a fork pull request.
- A private repository that people outside the organisation can push to is
  treated like a public one.
- A job that cannot run on the pool (it needs another operating system, a
  virtual machine, or a tool the pool does not have) may stay on a
  GitHub-hosted runner, with a comment on `runs-on` that says why.
- Self-hosted runners keep state between jobs. Do not install into the
  runner's shared interpreters or global package directories, do not use
  fixed container names or published ports, and remove any container the job
  starts, also when it fails.

## 4. Supply chain

- Actions from other repositories, including `actions/*`, are pinned to a full
  commit SHA with the version in a trailing comment:
  `uses: owner/action@<sha> # v1.2.3`. Actions inside the same repository
  (`./.github/actions/...`) need no pin.
- Runtime versions are pinned (`bun-version: "1.4.4"`, never `latest`).
- `.github/renovate.json` extends `github>a14a-org/.github`. Renovate then
  keeps action pins and dependencies current. Runtime versions (Node, Bun) are
  grouped and merged by hand.
- Renovate only visits repositories that are in its rollout filter, and only
  auto-merges in repositories on the allow-list in `default.json`. Adding a
  repo to either is a change to this repository.
- Dependabot alerts are enabled, so Renovate can open security pull requests.
- `pull_request_target` is used only for jobs that never check out or run
  pull request code.

## 5. Secrets

- No secrets in the repository. `.env*` files are git-ignored except
  `.env.example` and files that hold only public build-time values.
- Public repositories have GitHub secret scanning and push protection enabled.

## 6. Branch protection

On the default branch:

- changes arrive through a pull request; an approving review is not required;
- the CI job is a required status check. A required check must come from a
  workflow that runs on every pull request: a workflow with a `paths` filter
  never reports on pull requests outside those paths and blocks them;
- force pushes and branch deletion are blocked;
- the rules apply to administrators too;
- "require branches to be up to date" is optional. A repo that turns it on is
  added to the `rebaseWhen` rule in `default.json`, or Renovate auto-merge
  stalls.

## 7. Default branch stays green

A failing workflow on the default branch is fixed or removed, not left red.
Scheduled workflows that fail repeatedly are either repaired or disabled.

## 8. Deployment

- Production apps expose a health endpoint and have a health check configured
  in the deploy platform, so a build that crashes at start is not promoted.
  Renovate auto-merge is withheld from production apps without one.
- CI builds the image that production runs, starts it and requests the health
  endpoint, without a fixed container name or published port.
- Deploy and release jobs use a GitHub environment restricted to the default
  branch.

## 9. README

Every repository has a `README.md` at its root that follows
[`README-TEMPLATE.md`](README-TEMPLATE.md): what the project is, its status
and owner, how to run it locally, its environment variables, the checks CI
runs, and how it deploys. Framework-generated boilerplate does not count. The
commands in the README match the repo's package manager and scripts.

## 10. Security checks

Every repository with code calls two shared workflows from this repository.
Both need only `contents: read`, use no secrets and pick the runner that
section 3 prescribes.

**Security scan.** A job in `ci.yml`, listed in the `needs` of `ci-ok`:

```yaml
  security:
    uses: a14a-org/.github/.github/workflows/security.yml@<commit sha> # develop
```

| Scanner | Looks at | Blocks when the change adds | Only reports |
|---|---|---|---|
| gitleaks | secrets, in the files and in every commit of the change | any secret | |
| osv-scanner | lockfiles | a package with an advisory rated high or critical (CVSS 7 or higher), or a malicious package | other advisories |
| Semgrep | code, OWASP Top 10 ([rule list](tools/security/semgrep-rules.txt)) | a hit on a `block` rule | a hit on a `report` rule |
| zizmor | workflows and actions | severity high with medium or high confidence | severity medium |
| hadolint | Dockerfiles | an error, a last user that is root, `sudo`, a missing or `latest` tag | warnings |

- Only what the change adds can block. The scan compares the repository after
  the merge with the same files before it. A finding is new when its rule, file
  and flagged lines were not there before, so a moved line or a renamed file
  stays known, and editing the flagged line itself makes it new. For packages
  the comparison is package and advisory. Older findings are listed in the job
  summary.
- A scanner that cannot run fails the job. It never passes silently.
- A false positive is allowed in the repository, in the narrowest way and with
  the reason beside it: `// nosemgrep: <rule id>`, `# zizmor: ignore[<rule>]`,
  `# hadolint ignore=<rule>`, a fingerprint in `.gitleaksignore`, or an
  `[[IgnoredVulns]]` entry with an `ignoreUntil` date in `osv-scanner.toml`.
- Run it before pushing, with the scanners installed:
  `python3 tools/security/scan.py --repo <dir> --rules <semgrep-rules checkout> --base origin/main`.

**Security review.** `.github/workflows/security-review.yml`:

```yaml
name: Security review

on:
  pull_request:
    types: [opened, edited, synchronize, reopened]

permissions:
  contents: read

concurrency:
  group: security-review-${{ github.ref }}
  cancel-in-progress: true

jobs:
  security-review:
    uses: a14a-org/.github/.github/workflows/security-review.yml@<commit sha> # develop
```

A pull request that touches sign-in, permissions, payments, webhooks, uploads,
workflows, Dockerfiles, deploy settings or scanner settings fails this check
until its description holds a filled-in review: who reviewed, which commit, and
an answer on access control, input, secrets, configuration and failure. The
failed check shows the text to paste. The review has to be redone only when a
sensitive file changes after the reviewed commit. Pull requests with only
Renovate's own commits are exempt.

The files are recognised by path ([list](tools/security/review_gate.py)); a
repository adds its own with the `extra-paths` input. The check proves that a
review was written down, not that it was good: whoever merges reads it.

`ci-ok` and `security-review / gate` are both required checks (section 6).

## Local hooks

Lefthook runs lint and type check on commit and tests on push. Commit
messages follow `type: lowercase description`, with an optional scope
(`chore(deps): ...`, as Renovate writes), and types `feat`, `fix`, `chore`,
`docs`, `refactor`, `test`, `style`, `perf`, `ci`, `build`.

## Agent contract

Repositories that agents work in also follow [AGENT-CONTRACT.md](AGENT-CONTRACT.md):
`AGENTS.md`, one `verify` command, the `ci-ok` check, one runtime version, a
deploy manifest and a version endpoint. `tools/contract_check.py` checks all of it,
and warns when the security checks of section 10 are missing.
