#!/usr/bin/env python3
"""A pull request that touches sensitive files needs a filled-in security review in its description.

Usage in GitHub Actions: review_gate.py [--extra <regex>]   (checkout with fetch-depth: 0)
Locally: review_gate.py --base origin/main --body-file body.md
Standard library only. Exit 0: not needed or complete. 1: missing or incomplete.
See CI-CD-STANDARD.md, "Security checks".
"""
import argparse, json, os, re, subprocess, sys

SENSITIVE = [
    ('workflows', r'^\.github/(workflows|actions)/|(^|/)action\.ya?ml$'),
    ('docker', r'(^|/)(Dockerfile|Containerfile)([._-][^/]*)?$|\.dockerfile$|(^|/)(docker-)?compose[^/]*\.ya?ml$|(^|/)docker-entrypoint'),
    ('deploy settings', r'(^|/)(nixpacks\.toml|railpack\.json|nginx[^/]*\.conf|Caddyfile|fly\.toml|vercel\.json|wrangler\.(toml|jsonc?))$|^\.a14a/'),
    ('scanner settings', r'(^|/)(\.gitleaks\.toml|\.gitleaksignore|\.semgrepignore|osv-scanner\.toml|\.?zizmor\.ya?ml|\.hadolint\.ya?ml)$'),
    ('sign-in', r'(^|[/._-])(auth|oauth|oidc|saml|sso|login|signin|sign-in|signup|sign-up|session|sessions|jwt|password|passwords|mfa|totp|passkey|credentials|next-auth|better-auth)([/._-]|$)'),
    ('permissions', r'(^|[/._-])(permission|permissions|rbac|acl|role|roles|policy|policies|rls|authz|authorization|access-control|admin|middleware|proxy)([/._-]|$)'),
    ('payments', r'(^|[/._-])(payment|payments|billing|checkout|stripe|mollie|buckaroo|invoice|invoices|subscription|subscriptions|refund|refunds)([/._-]|$)'),
    ('webhooks', r'(^|[/._-])(webhook|webhooks)([/._-]|$)'),
    ('uploads', r'(^|[/._-])(upload|uploads|uploader|presign|presigned)([/._-]|$)'),
]
NOT_CODE = re.compile(r'\.(md|mdx|txt|png|jpe?g|svg|gif|webp|avif|ico|css|scss|woff2?|mp4|pdf)$', re.I)  # a word in the name of these is no risk
CODE_ONLY = {'sign-in', 'permissions', 'payments', 'webhooks', 'uploads'}
ITEMS = ['Access control', 'Input and injection', 'Secrets and data', 'Configuration and supply chain', 'Failure and logging']
TEMPLATE = """## Security review

Reviewed by: <name>
Reviewed commit: %s

- [ ] Access control: <who can reach this, what stops others; or why it does not apply>
- [ ] Input and injection: <where input comes from and how it is checked: SQL, shell, HTML, URLs, files>
- [ ] Secrets and data: <new secrets or personal data, where they go, what is logged>
- [ ] Configuration and supply chain: <new packages, actions, images, permissions, open ports>
- [ ] Failure and logging: <what happens when it fails, how we notice, how to roll back>
"""


def git(*a): return subprocess.run(['git', '-c', 'core.quotepath=off'] + list(a), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def out(*a):
    p = git(*a)
    if p.returncode: raise SystemExit('::error::git %s failed: %s' % (a[0], p.stderr.strip()[:300]))
    return p.stdout


def split_words(path): return re.sub(r'([a-z0-9])([A-Z])', r'\1-\2', path)  # stripeWebhook.ts -> stripe-Webhook.ts


def sensitive(paths, extra=''):
    """{path: reason} for the files that need a review."""
    rules = SENSITIVE + ([('repository rule', extra)] if extra else []); hit = {}
    for p in paths:
        for why, rx in rules:
            if why in CODE_ONLY and NOT_CODE.search(p): continue
            if re.search(rx, p) or re.search(rx, split_words(p), re.I): hit[p] = why; break
    return hit


def check_body(body):
    """(problems, reviewed commit)"""
    body = re.sub(r'<!--.*?-->', '', body or '', flags=re.S).replace('\r', ''); bad = []
    m = re.search(r'^##+\s*Security review\s*$(.*?)(?=^#{1,2}\s|\Z)', body, re.M | re.S | re.I)
    if not m: return ['the description has no "## Security review" section'], None
    sec = m.group(1)
    who = re.search(r'^Reviewed by:[ \t]*(.+)$', sec, re.M | re.I)
    if not who or '<' in who.group(1): bad.append('"Reviewed by:" is empty')
    sha = re.search(r'^Reviewed commit:[ \t]*`?([0-9a-f]{40})\b', sec, re.M | re.I)
    if not sha: bad.append('"Reviewed commit:" needs the full 40-character commit')
    for item in ITEMS:
        ln = re.search(r'^\s*[-*]\s*\[([ xX])\]\s*' + re.escape(item) + r'\s*:?[ \t]*(.*)$', sec, re.M | re.I)
        if not ln: bad.append('item "%s" is missing' % item)
        elif ln.group(1) == ' ': bad.append('item "%s" is not ticked' % item)
        elif len(ln.group(2).strip()) < 10 or ln.group(2).strip().startswith('<'): bad.append('item "%s" has no answer' % item)
    return bad, sha.group(1) if sha else None


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--extra', default=''); ap.add_argument('--base'); ap.add_argument('--body-file')
    a = ap.parse_args(); author = ''
    if a.base:
        base = a.base; head = out('rev-parse', 'HEAD').strip(); body = open(a.body_file, encoding='utf-8').read() if a.body_file else ''
    else:
        if os.environ.get('GITHUB_EVENT_NAME') != 'pull_request': print('Not a pull request: nothing to review.'); return 0
        with open(os.environ['GITHUB_EVENT_PATH'], encoding='utf-8') as f: pr = json.load(f)['pull_request']
        base, head, body, author = pr['base']['sha'], pr['head']['sha'], pr.get('body') or '', pr['user']['login']
    files = [f for f in out('diff', '--name-only', '--no-renames', '-z', base + '...' + head).split('\0') if f]
    hit = sensitive(files, a.extra); lines = []
    if not hit: lines = ['## Security review: not needed', '', 'No sensitive file changed.']; rc = 0
    elif author == 'a14a-renovate[bot]' and set(out('log', '--no-merges', '--format=%ae', base + '..' + head).split()) == {'283996935+a14a-renovate[bot]@users.noreply.github.com'}:
        lines = ['## Security review: not needed', '', 'Dependency update made only by Renovate; the security scan and the tests cover it.']; rc = 0
    else:
        bad, sha = check_body(body)
        if sha and not bad:
            if git('merge-base', '--is-ancestor', sha, head).returncode: bad.append('the reviewed commit %s is not part of this pull request (rebased?)' % sha[:10])
            else:
                later = [f for f in out('diff', '--name-only', '--no-renames', '-z', sha, head).split('\0') if f in hit]
                if later: bad.append('changed after the review: ' + ', '.join(later[:5]))
        rc = 1 if bad else 0
        safe = lambda s: re.sub(r'[\x00-\x1f\x7f`|<>]', ' ', s)
        lines = ['## Security review: ' + ('MISSING OR INCOMPLETE' if bad else 'complete'), '', 'Sensitive files in this pull request:', '']
        lines += ['- `%s` (%s)' % (safe(p), w) for p, w in sorted(hit.items())[:40]]
        if bad: lines += ['', 'To do:', ''] + ['- ' + safe(b) for b in bad] + ['', 'Put this in the description and fill it in; saving it runs the check again:', '', '```markdown', TEMPLATE % head, '```']
    text = '\n'.join(lines) + '\n'; print(text)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f: f.write(text)
    if rc: print('::error::This pull request touches sensitive files and needs a filled-in security review. See the job summary.')
    return rc


if __name__ == '__main__':
    sys.exit(main())
