#!/usr/bin/env python3
"""Check a repository checkout against the a14a agent contract (AGENT-CONTRACT.md).

Usage: contract_check.py <repo-dir> [--live | --live-only] [--commit <sha>] [--json]

Standard library only. Exit 0 when there are no errors, 1 when there are, 2 on bad usage.
--live also requests the production URLs in .a14a/deploy.json: the version endpoint and
every smoke path. With --commit the version endpoint must report exactly that commit.
--live-only checks nothing but the manifest and the live site; <repo-dir> then only needs .a14a/deploy.json.
"""
import json, os, re, sys, urllib.request, urllib.error

SECTIONS = ['Verify', 'Test environment', 'Deploy', 'Never without the owner', 'Known traps']
TIERS = {'own-prod', 'non-prod', 'client', 'library'}
BUILD = {'dockerfile', 'railpack', 'nixpacks', 'static', 'dockercompose', 'none'}


class Report:
    def __init__(self): self.items = []
    def add(self, level, rule, msg): self.items.append({'level': level, 'rule': rule, 'message': msg})
    def err(self, rule, msg): self.add('error', rule, msg)
    def warn(self, rule, msg): self.add('warning', rule, msg)
    def ok(self, rule, msg): self.add('ok', rule, msg)
    @property
    def errors(self): return [i for i in self.items if i['level'] == 'error']


def read(path):
    try:
        with open(path, encoding='utf-8') as f: return f.read()
    except OSError:
        return None


def check_agents(root, r):
    text = read(os.path.join(root, 'AGENTS.md'))
    if text is None:
        return r.err('agents-md', 'AGENTS.md is missing')
    heads = {m.group(1).strip().lower() for m in re.finditer(r'^##\s+(.+?)\s*$', text, re.M)}
    missing = [s for s in SECTIONS if s.lower() not in heads]
    if missing: r.err('agents-md', 'AGENTS.md lacks section(s): ' + ', '.join(missing))
    else: r.ok('agents-md', 'AGENTS.md has all required sections')
    if '.a14a/deploy.json' not in text:
        r.warn('agents-md', 'AGENTS.md does not point to .a14a/deploy.json')


def check_verify(root, r):
    pkg = read(os.path.join(root, 'package.json'))
    if pkg is not None:
        try: scripts = json.loads(pkg).get('scripts', {})
        except ValueError: return r.err('verify', 'package.json is not valid JSON')
        if 'verify' in scripts: r.ok('verify', 'package.json has a verify script')
        else: r.err('verify', 'package.json has no "verify" script')
        return
    mk = read(os.path.join(root, 'Makefile')) or ''
    if re.search(r'^verify:', mk, re.M): r.ok('verify', 'Makefile has a verify target')
    else: r.err('verify', 'no verify command: add a "verify" script (package.json) or target (Makefile)')


def parse_jobs(text):
    """Line-based read of a workflow: {job: block-text}. Returns None when the layout is not understood."""
    lines = text.split('\n'); jobs = {}; cur = None; inside = False; indent = None
    for ln in lines:
        if re.match(r'^jobs:\s*(#.*)?$', ln): inside = True; continue
        if not inside: continue
        if ln.strip() == '' or ln.lstrip().startswith('#'):
            if cur: jobs[cur].append(ln)
            continue
        if re.match(r'^\S', ln): break
        m = re.match(r'^(\s+)([A-Za-z0-9_-]+):\s*(#.*)?$', ln)
        if m and (indent is None or len(m.group(1)) == indent):
            indent = len(m.group(1)); cur = m.group(2); jobs[cur] = []; continue
        if cur is None: return None
        jobs[cur].append(ln)
    return {k: '\n'.join(v) for k, v in jobs.items()} if jobs else None


def needs_of(block):
    m = re.search(r'^\s+needs:\s*\[(.*?)\]', block, re.M | re.S)
    if m: return {x.strip().strip('\'"') for x in m.group(1).split(',') if x.strip()}
    m = re.search(r'^\s+needs:\s*([A-Za-z0-9_-]+)\s*$', block, re.M)
    if m: return {m.group(1)}
    m = re.search(r'^(\s+)needs:\s*\n((?:\1\s+-\s*.+\n?)+)', block, re.M)
    if m: return {x.strip().lstrip('-').strip().strip('\'"') for x in m.group(2).strip().split('\n')}
    return set()


def check_ci(root, r):
    wf_dir = os.path.join(root, '.github', 'workflows')
    path = next((os.path.join(wf_dir, n) for n in ('ci.yml', 'ci.yaml') if os.path.exists(os.path.join(wf_dir, n))), None)
    if not path:
        return r.err('ci', '.github/workflows/ci.yml is missing')
    text = read(path); jobs = parse_jobs(text)
    if jobs is None:
        return r.err('ci', 'could not read the jobs in ci.yml (unexpected layout)')
    if 'ci-ok' not in jobs:
        r.err('ci-ok', 'ci.yml has no job named ci-ok')
    else:
        blk = jobs['ci-ok']; others = set(jobs) - {'ci-ok'}; needs = needs_of(blk)
        if not re.search(r'^\s+if:\s*(\$\{\{\s*)?always\(\)', blk, re.M):
            r.err('ci-ok', 'ci-ok must run with `if: always()`, otherwise a failed job leaves it skipped and green')
        missing = sorted(others - needs)
        if missing: r.err('ci-ok', 'ci-ok does not need these jobs: ' + ', '.join(missing))
        elif not others: r.err('ci-ok', 'ci.yml has no job besides ci-ok')
        else: r.ok('ci-ok', 'ci-ok needs every other job (%s)' % ', '.join(sorted(others)))
        if 'needs.*.result' not in blk and 'needs.' not in blk:
            r.err('ci-ok', 'ci-ok does not read the results of the jobs it needs')
    head = text.split('\njobs:')[0]
    if not re.search(r'^permissions:', head, re.M): r.err('ci', 'no top-level permissions block in ci.yml')
    m = re.search(r'^concurrency:\s*\n((?:\s+.+\n?)+)', head, re.M)
    if not m: r.warn('ci', 'no concurrency block in ci.yml')
    else:
        c = re.search(r'cancel-in-progress:\s*(.+)', m.group(1))
        if c and c.group(1).strip().strip('\'"') == 'true':
            r.err('ci-concurrency', 'cancel-in-progress is always true: runs on the default branch get cancelled, '
                  'so a merged commit can end without a CI result. Use `${{ github.event_name == \'pull_request\' }}`')
        else: r.ok('ci-concurrency', 'default-branch runs are not cancelled')
    for name, blk in jobs.items():
        if 'timeout-minutes:' not in blk and not re.search(r'^\s+uses:\s*\S+\.ya?ml', blk, re.M):
            r.warn('ci', 'job %s has no timeout-minutes' % name)


SHARED = 'a14a-org/.github/.github/workflows/'


def check_security(root, r):
    """The shared security workflows (CI-CD-STANDARD.md, section 10). Missing is a warning while they roll out;
    a call that is not pinned, or that ci-ok would not see, is an error."""
    wf_dir = os.path.join(root, '.github', 'workflows')
    files = {n: read(os.path.join(wf_dir, n)) or '' for n in sorted(os.listdir(wf_dir))} if os.path.isdir(wf_dir) else {}
    for wf, home in (('security.yml', 'ci.yml'), ('security-review.yml', None)):
        calls = [(n, m.group(1)) for n, t in files.items()
                 for m in re.finditer(r'^\s+uses:\s*[\'"]?(?:%s|\./\.github/workflows/)%s(\S*)' % (re.escape(SHARED), re.escape(wf)), t, re.M)]
        if not calls: r.warn('security', 'no workflow calls the shared %s' % wf); continue
        loose = [n for n, ref in calls if ref.strip('\'"') and not re.match(r'^@[0-9a-f]{40}$', ref.strip('\'"'))]
        if loose: r.err('security', '%s calls the shared %s without a full commit SHA' % (', '.join(loose), wf))
        elif home and not any(n in (home, 'ci.yaml') for n, _ in calls): r.err('security', 'the shared %s must be a job in ci.yml, so that ci-ok waits for it' % wf)
        else: r.ok('security', 'calls the shared ' + wf)


PIN_SOURCES = [
    ('.nvmrc', r'^v?(\d+\.\d+\.\d+)\s*$'), ('.node-version', r'^v?(\d+\.\d+\.\d+)\s*$'),
    ('railpack.json', r'"node"\s*:\s*"(\d+\.\d+\.\d+)"'), ('nixpacks.toml', r'NODE_VERSION\s*=\s*"?(\d+\.\d+\.\d+)'),
    ('.github/workflows/ci.yml', r'node-version:\s*[\'"]?(\d+\.\d+\.\d+)'),
]


def check_pins(root, r):
    pins = {}
    for rel, rx in PIN_SOURCES:
        t = read(os.path.join(root, rel))
        if t:
            for v in set(re.findall(rx, t, re.M)): pins.setdefault(v, []).append(rel)
    for n in os.listdir(root):
        if n == 'Dockerfile' or n.startswith('Dockerfile.'):
            for v in set(re.findall(r'^FROM\s+(?:\S+/)?node:(\d+\.\d+\.\d+)', read(os.path.join(root, n)) or '', re.M)):
                pins.setdefault(v, []).append(n)
    if len(pins) > 1:
        r.err('node-pins', 'Node versions disagree: ' + '; '.join('%s in %s' % (v, ', '.join(sorted(set(f)))) for v, f in sorted(pins.items())))
    elif pins: r.ok('node-pins', 'one Node version everywhere: ' + next(iter(pins)))


def check_manifest(root, r):
    raw = read(os.path.join(root, '.a14a', 'deploy.json'))
    if raw is None:
        r.err('manifest', '.a14a/deploy.json is missing'); return None
    try: m = json.loads(raw)
    except ValueError as e:
        r.err('manifest', '.a14a/deploy.json is not valid JSON: %s' % e); return None
    bad = []
    def need(cond, msg):
        if not cond: bad.append(msg)
    need(m.get('schema') == 'a14a-deploy-manifest/1', 'schema must be "a14a-deploy-manifest/1"')
    need(re.match(r'^[\w.-]+/[\w.-]+$', str(m.get('repo', ''))), 'repo must be "owner/name"')
    need(m.get('tier') in TIERS, 'tier must be one of ' + ', '.join(sorted(TIERS)))
    need(isinstance(m.get('default_branch'), str) and m.get('default_branch'), 'default_branch is required')
    apps = m.get('apps')
    need(isinstance(apps, list), 'apps must be a list (empty when nothing is deployed)')
    for i, a in enumerate(apps if isinstance(apps, list) else []):
        p = 'apps[%d].' % i
        need(isinstance(a.get('name'), str) and a.get('name'), p + 'name is required')
        need(a.get('platform') in ('coolify', 'other'), p + 'platform must be coolify or other')
        need(a.get('build_method') in BUILD, p + 'build_method must be one of ' + ', '.join(sorted(BUILD)))
        need(isinstance(a.get('branch'), str), p + 'branch is required')
        need(isinstance(a.get('serves_http'), bool), p + 'serves_http must be true or false')
        need(isinstance(a.get('production_urls'), list), p + 'production_urls must be a list')
        if a.get('platform') == 'coolify' and not m.get('public_repo'):
            need(isinstance(a.get('coolify_uuid'), str) and a.get('coolify_uuid'), p + 'coolify_uuid is required for Coolify apps')
        if m.get('public_repo'):
            need('coolify_uuid' not in a, p + 'coolify_uuid must be left out in a public repository')
        if a.get('serves_http'):
            need(a.get('production_urls'), p + 'production_urls is empty although the app serves HTTP')
            h = a.get('health') or {}
            need(isinstance(h.get('path'), str) and h.get('path', '').startswith('/'), p + 'health.path is required')
            need(isinstance(h.get('expected_status'), int), p + 'health.expected_status must be a number')
            v = a.get('version') or {}
            need(isinstance(v.get('path'), str) and v.get('path', '').startswith('/'), p + 'version.path is required')
    d = m.get('deploy') or {}
    need(isinstance(d.get('trigger'), str), 'deploy.trigger is required')
    need(d.get('waits_for_ci') in (True, False, 'unknown'), 'deploy.waits_for_ci must be true, false or "unknown"')
    need(d.get('start_runs_migrations') in (True, False, 'unknown'), 'deploy.start_runs_migrations must be true, false or "unknown"')
    rb = m.get('rollback') or {}
    need(isinstance(rb.get('method'), str), 'rollback.method is required')
    need(isinstance(rb.get('owner_only'), bool), 'rollback.owner_only must be true or false')
    s = m.get('smoke')
    if any(a.get('serves_http') for a in (apps if isinstance(apps, list) else [])):
        need(isinstance(s, dict) and isinstance(s.get('base_url'), str), 'smoke.base_url is required')
        paths = (s or {}).get('paths') or []
        need(len(paths) >= 3, 'smoke.paths needs at least three paths')
        need(any(p.get('expected_status') == 404 for p in paths), 'smoke.paths needs one path that must answer 404')
        for i, p in enumerate(paths):
            need(isinstance(p.get('path'), str) and str(p.get('path', '')).startswith('/'), 'smoke.paths[%d].path is required' % i)
            need(isinstance(p.get('expected_status'), int), 'smoke.paths[%d].expected_status must be a number' % i)
    if bad:
        for b in bad: r.err('manifest', b)
        return None
    r.ok('manifest', '.a14a/deploy.json is a valid a14a-deploy-manifest/1')
    return m


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None


def fetch(url):
    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, headers={'User-Agent': 'contract-check/1'})
    try:
        with opener.open(req, timeout=20) as resp: return resp.status, resp.read(400000).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read(400000).decode('utf-8', 'replace')
    except Exception as e:
        return 0, str(e)


def check_live(m, r, commit):
    for a in m['apps']:
        if not a.get('serves_http'): continue
        base = a['production_urls'][0].rstrip('/')
        st, body = fetch(base + a['health']['path'])
        (r.ok if st == a['health']['expected_status'] else r.err)('live-health', '%s%s answered %s' % (base, a['health']['path'], st))
        st, body = fetch(base + a['version']['path'])
        try: got = json.loads(body).get('commit') if st == 200 else None
        except ValueError: got = None
        if not got or not re.match(r'^[0-9a-f]{40}$', str(got)):
            r.err('live-version', '%s%s does not report a commit (status %s, commit %r)' % (base, a['version']['path'], st, got))
        elif commit and got != commit:
            r.err('live-version', '%s runs %s, expected %s' % (base, got, commit))
        else: r.ok('live-version', '%s runs %s' % (base, got))
    s = m.get('smoke') or {}
    for p in s.get('paths', []):
        st, body = fetch(s['base_url'].rstrip('/') + p['path'])
        txt = p.get('expected_text')
        if st != p['expected_status']: r.err('live-smoke', '%s answered %s, expected %s' % (p['path'], st, p['expected_status']))
        elif txt and txt not in body: r.err('live-smoke', '%s lacks the expected text %r' % (p['path'], txt))
        else: r.ok('live-smoke', '%s answered %s' % (p['path'], st))


def main(argv):
    args = [a for a in argv[1:] if not a.startswith('--')]
    if len(args) < 1 or not os.path.isdir(args[0]):
        print(__doc__); return 2
    root = args[0]; live = '--live' in argv; as_json = '--json' in argv
    commit = argv[argv.index('--commit') + 1] if '--commit' in argv else None
    if commit and commit in args: args.remove(commit)
    r = Report()
    if '--live-only' in argv: live = True      # only the manifest and the live site (used right after a deploy)
    else:
        check_agents(root, r); check_verify(root, r); check_ci(root, r); check_security(root, r); check_pins(root, r)
    m = check_manifest(root, r)
    if live and m: check_live(m, r, commit)
    elif live: r.err('live', 'live check skipped: no valid manifest')
    if as_json: print(json.dumps({'errors': len(r.errors), 'items': r.items}, indent=1))
    else:
        for i in r.items: print('%-7s %-15s %s' % (i['level'].upper(), i['rule'], i['message']))
        print('\n%d error(s), %d warning(s)' % (len(r.errors), len([i for i in r.items if i['level'] == 'warning'])))
    return 1 if r.errors else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
