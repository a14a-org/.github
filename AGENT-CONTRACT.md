# Agent contract

What a repository provides so that an agent, or a person who has never seen it,
can change it, prove the change works and know when it is live. It adds to
[CI-CD-STANDARD.md](CI-CD-STANDARD.md) and does not replace it.

Check a checkout with:

```bash
python3 tools/contract_check.py <repo-dir>            # files only
python3 tools/contract_check.py <repo-dir> --live     # also the production site
python3 tools/contract_check.py <repo-dir> --live --commit <sha>   # after a deploy
python3 tools/contract_check.py <dir> --live-only --commit <sha>    # only manifest + live site
```

The checker uses the Python standard library only. Exit 0 means no errors.

## 1. `AGENTS.md`

At the repository root, with at least these `##` sections:

| Section | What it answers |
|---|---|
| Verify | The exact commands to install and run every check, and what they need |
| Test environment | Services, variables and ports the checks need; which are optional |
| Deploy | What deploys where, what triggers it, how to tell it is live |
| Never without the owner | Actions an agent must not take alone in this repo |
| Known traps | Things that have gone wrong here before, with dates |

Write only what was checked against the repo or the live site. Write "unknown"
for what could not be established; never guess.

## 2. One `verify` command

`npm run verify` / `bun run verify` (or `make verify`) runs what CI runs, in the
same order, and exits non-zero on the first failure. An agent runs this one
command before it opens a pull request. When CI gains a step, `verify` gains
the same step.

## 3. One check to read: `ci-ok`

`.github/workflows/ci.yml` ends with a job named `ci-ok` that

- runs with `if: always()`,
- lists every other job of the workflow in `needs`,
- fails unless each needed job ended as `success` or `skipped`.

```yaml
  ci-ok:
    if: always()
    needs: [build, test, security]
    runs-on: [self-hosted, Linux, X64, default]
    timeout-minutes: 5
    steps:
      - name: Require every needed job to be success or skipped
        env:
          RESULTS: ${{ join(needs.*.result, ' ') }}
        run: |
          echo "needed job results: $RESULTS"
          test -n "$RESULTS"
          for result in $RESULTS; do
            case "$result" in
              success|skipped) ;;
              *) echo "::error::a needed job ended as $result"; exit 1 ;;
            esac
          done
```

`ci-ok` is the check that branch protection should require and the only check a
merge procedure needs to read. Existing job names stay as they are while they
are still required checks.

Runs on the default branch are never cancelled, so every merged commit ends
with a CI result:

```yaml
concurrency:
  group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.sha }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
```

The group ends in the commit for default-branch runs on purpose. GitHub keeps
only one waiting run per group, so with a group per branch a third quick merge
replaces the second one's waiting run, even when `cancel-in-progress` is false.
A repository whose CI needs fixed ports or other shared state on the runner
may keep one group per branch and accept that; it says so under Known traps.

## 4. One runtime version

Every exact Node pin in the repo is the same version: `.nvmrc`,
`.node-version`, `railpack.json`, `nixpacks.toml`, `Dockerfile` and the
`node-version` in CI. The version production builds with is the truth; CI
follows it. A range in `engines` is not a pin.

## 5. Deploy manifest: `.a14a/deploy.json`

Machine-readable facts about the deploy. Schema `a14a-deploy-manifest/1`:

```json
{
  "schema": "a14a-deploy-manifest/1",
  "repo": "a14a-org/example",
  "tier": "own-prod",
  "default_branch": "main",
  "apps": [
    {
      "name": "example:main",
      "platform": "coolify",
      "coolify_uuid": "…",
      "branch": "main",
      "build_method": "railpack",
      "serves_http": true,
      "production_urls": ["https://example.com"],
      "health": { "path": "/api/health", "expected_status": 200 },
      "version": { "path": "/version.json" }
    }
  ],
  "deploy": {
    "trigger": "Coolify deploys on push to main",
    "waits_for_ci": false,
    "start_runs_migrations": false
  },
  "smoke": {
    "base_url": "https://example.com",
    "paths": [
      { "path": "/", "expected_status": 200, "expected_text": "Example" },
      { "path": "/robots.txt", "expected_status": 200 },
      { "path": "/no-such-page.txt", "expected_status": 404 }
    ]
  },
  "rollback": { "method": "Redeploy the previous commit in Coolify", "owner_only": true }
}
```

- `tier`: `own-prod`, `non-prod`, `client` or `library`.
- `build_method`: `dockerfile`, `railpack`, `nixpacks`, `static`,
  `dockercompose` or `none`.
- An app with `"serves_http": false` (a worker) needs no URLs, health or
  version block. Say in a `note` how its version can be read.
- `waits_for_ci` and `start_runs_migrations`: `true`, `false` or `"unknown"`.
- `smoke.paths`: at least three, one of which must answer 404. Paths are
  requested without cookies and redirects are not followed, so a redirecting
  path is listed with its 301/302/307.
- Extra keys (`note`, `redirects`, `previews`, …) are allowed.
- No secrets, tokens or private hostnames. This file is read by tools.
- A public repository sets `"public_repo": true` and leaves `coolify_uuid` out;
  tools that need the identifier look it up by app name.

## 6. Version endpoint

Every app that serves HTTP answers `GET <version.path>` with status 200 and
JSON that contains the deployed commit:

```json
{ "commit": "<full 40-character sha>", "builtAt": "<iso time or null>" }
```

The commit comes from Coolify's `SOURCE_COMMIT`. Read it at request time:
on our Coolify the variable is set on the running container but does not reach
the build (seen on 12 Dec 2026 with a Dockerfile build and with a Railpack
static build). A site that is only static files has no request-time code; it
reports `"unknown"` until the Coolify app is set to pass the commit to the
build, which is an owner setting. A deploy
is done when the endpoint reports the merged commit and the smoke paths pass:
`contract_check.py --live --commit <sha>`. If the commit cannot be known the
endpoint says `"unknown"`, and the checker reports that as an error.
