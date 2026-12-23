#!/usr/bin/env python3
"""Shared security scan: report what is there, fail on what this change adds.

Usage: scan.py [--repo <dir>] [--rules <semgrep-rules checkout>] [--base <rev>] [--head <rev>] [--only a,b]

In GitHub Actions base and head come from the event. Locally: --base origin/main.
Standard library only; the scanners must be on PATH (install.sh puts them there).

How "added by this change" is decided. Two copies are written: head (every tracked file) and
base (only the files the change touches, as they were before it). Each scanner reads both.
A finding is NEW when head has it more often than base. It is compared on rule + file + the
text of the flagged lines, so moved lines and renamed files stay known; for packages on
package + advisory, so bumping an already vulnerable package stays known. A finding in a
file the change does not touch is always EXISTING. Secrets are also searched in every
commit of the change, so adding one and removing it later still counts as new.

Exit 0: nothing new that blocks. 1: blocked. 2: a scanner failed (never a silent pass).
"""
import argparse, collections, concurrent.futures, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
HADOLINT_SKIP = {'DL3008', 'DL3018'}  # pin apt/apk versions: distributions delete old versions, so pins break builds
HADOLINT_BLOCK = {'DL3002', 'DL3004', 'DL3006', 'DL3007'}  # root user, sudo, no tag, :latest; plus level error
DOCKERFILE = re.compile(r'(^|/)((Dockerfile|Containerfile)(\.[^/]+)?|[^/]+\.Dockerfile)$', re.I)
Finding = collections.namedtuple('Finding', 'tool rule path line block key note')


class ScanError(Exception): pass


def run(cmd, cwd=None, ok=(0,), env=None):
    p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode not in ok:
        raise ScanError('%s ended with %d: %s' % (cmd[0], p.returncode, p.stderr.decode('utf-8', 'replace')[-1500:]))
    return p.stdout.decode('utf-8', 'surrogateescape')


def git(repo, *args, **kw):
    # no LFS downloads, and links become plain files so a link cannot point a scanner outside the copy
    cfg = ['-c', 'filter.lfs.smudge=', '-c', 'filter.lfs.process=', '-c', 'filter.lfs.required=false', '-c', 'core.symlinks=false']
    return run(['git', '-C', repo] + cfg + list(args), **kw)


def has_commit(repo, rev):
    return subprocess.run(['git', '-C', repo, 'cat-file', '-e', rev + '^{commit}'], stderr=subprocess.DEVNULL).returncode == 0


def range_from_event(repo, name, event):
    """(base, head). A pull request is checked out as its merge commit: parent 1 is the target branch,
    so base..head is exactly what merging would add."""
    if name == 'pull_request':
        if not has_commit(repo, 'HEAD^2'): raise ScanError('expected the pull request merge commit; check out with fetch-depth: 0 and no ref')
        return 'HEAD^1', 'HEAD'
    if name == 'push':
        before = event.get('before') or ''
        if re.match(r'^[0-9a-f]{40}$', before) and before.strip('0') and has_commit(repo, before):
            return git(repo, 'merge-base', before, 'HEAD').strip(), 'HEAD'
        return ('HEAD^1' if has_commit(repo, 'HEAD^1') else EMPTY_TREE), 'HEAD'
    return 'HEAD', 'HEAD'  # schedule, manual run: report only


def changes(repo, base, head):
    """{old path or None: new path or None} of the files that differ."""
    out = git(repo, 'diff', '--name-status', '-M', '-z', base, head).split('\0'); i = 0; pairs = []
    while i < len(out) - 1:
        st = out[i][0]
        if st in 'RC': pairs.append((out[i + 1], out[i + 2])); i += 3
        else: pairs.append((None if st == 'A' else out[i + 1], None if st == 'D' else out[i + 1])); i += 2
    return pairs


def copy_tree(repo, rev, dest, tmp, only=None):
    os.makedirs(dest); env = dict(os.environ, GIT_INDEX_FILE=os.path.join(tmp, os.path.basename(dest) + '.idx'))
    git(repo, 'read-tree', rev, env=env)
    if only is None: git(repo, 'checkout-index', '-a', '-q', '--prefix=' + dest + '/', env=env)
    else:
        for i in range(0, len(only), 200):
            git(repo, 'checkout-index', '-q', '--prefix=' + dest + '/', '--', *only[i:i + 200], env=env)


def text_key(root, path, start, end):
    """Hash of the flagged lines without indentation. Only the hash is kept: the lines can hold a secret."""
    try:
        with open(os.path.join(root, path), encoding='utf-8', errors='replace') as f: lines = f.read().split('\n')
    except OSError: return '%s-%s' % (start, end)
    return hashlib.sha256('\n'.join(x.strip() for x in lines[max(start - 1, 0):end]).encode()).hexdigest()


def rel(p): return os.path.normpath(p)


def gitleaks_config(root):
    p = os.path.join(root, '.gitleaks.toml')
    return ['--config', p] if os.path.exists(p) else []


def gitleaks_items(raw): return json.loads(raw) if raw.strip() else []


def secrets_tree(root, ctx):
    out = run(['gitleaks', 'dir', '.', '--redact=100', '--no-banner', '-l', 'error', '-f', 'json', '-r', '-', '--exit-code', '0']
              + gitleaks_config(ctx['head_dir']), cwd=root)
    return [Finding('gitleaks', x['RuleID'], rel(x['File']), x['StartLine'], True,
                    (x['RuleID'], rel(x['File']), text_key(root, x['File'], x['StartLine'], x['EndLine'])), 'secret')
            for x in gitleaks_items(out)]


def secrets_commits(ctx):
    if ctx['base_sha'] == ctx['head_sha']: return []
    rng = ctx['head_sha'] if ctx['base_sha'] == EMPTY_TREE else '%s..%s' % (ctx['base_sha'], ctx['head_sha'])
    out = run(['gitleaks', 'git', ctx['repo'], '--log-opts=' + rng, '--redact=100', '--no-banner', '-l', 'error', '-f', 'json',
               '-r', '-', '--exit-code', '0'] + gitleaks_config(ctx['head_dir']))
    return [Finding('gitleaks', x['RuleID'], x['File'], x['StartLine'], True, None, 'secret, in commit ' + x['Commit'][:10])
            for x in gitleaks_items(out)]


def packages(root, ctx):
    out = run(['osv-scanner', 'scan', 'source', '-r', '--no-ignore', '--no-resolve', '--allow-no-lockfiles', '--format', 'json', '.'],
              cwd=root, ok=(0, 1))
    res = []
    for s in json.loads(out).get('results') or []:
        path = s['source']['path']; path = os.path.relpath(path, os.path.realpath(root)) if os.path.isabs(path) else rel(path)
        for p in s.get('packages') or []:
            sev = {v['id']: str((v.get('database_specific') or {}).get('severity', '')).upper() for v in p.get('vulnerabilities') or []}
            for g in p.get('groups') or []:
                ids = sorted(g['ids']); score = float(g.get('max_severity') or 0)
                malicious = any(i.startswith('MAL-') for i in ids + (g.get('aliases') or []))
                high = malicious or score >= 7 or (not score and any(sev.get(i) in ('HIGH', 'CRITICAL') for i in ids))
                pk = p['package']; names = sorted(set(ids + (g.get('aliases') or [])))
                for_key = next((n for n in names if n.startswith('CVE-')), names[0])
                res.append(Finding('osv-scanner', ids[0], path, 1, high, (pk['ecosystem'], pk['name'], for_key),
                                   '%s %s, %s' % (pk['name'], pk['version'], 'MALICIOUS' if malicious else 'score %s' % (g.get('max_severity') or 'unknown'))))
    return res


def code(root, ctx):
    rules = ctx['semgrep_rules']
    out = run(['semgrep', 'scan', '--metrics=off', '--disable-version-check', '--no-git-ignore', '--quiet', '--json', '--jobs', '4',
               '--timeout', '20', '--max-memory', '3000', '--config', rules, '.'], cwd=root)
    data = json.loads(out); res = []
    for e in data.get('errors') or []:
        if e.get('level') == 'error': raise ScanError('semgrep: ' + str(e.get('type')) + ' ' + str(e.get('message'))[:300])
    if data.get('errors'): ctx['notes'].append('semgrep could not fully read %d file(s) or rule(s)' % len(data['errors']))
    for x in data['results']:
        cwe = x['extra']['metadata'].get('cwe') or ['']; cwe = cwe if isinstance(cwe, str) else cwe[0]
        rid = x['check_id'].split('.')[-1]; p = rel(x['path'])
        res.append(Finding('semgrep', rid, p, x['start']['line'], '.rules.block.' in '.' + x['check_id'],
                           (rid, p, text_key(root, p, x['start']['line'], x['end']['line'])), cwe))
    return res


def workflows(root, ctx):
    if not (os.path.isdir(os.path.join(root, '.github')) or any(f in ('action.yml', 'action.yaml') for f in os.listdir(root))): return []
    out = run(['zizmor', '--offline', '--no-exit-codes', '--format', 'json', '--quiet', '.'], cwd=root, ok=(0, 3))  # 3: nothing to audit
    res = []
    for x in json.loads(out) if out.strip() else []:
        d = x['determinations']
        if d['severity'] not in ('High', 'Medium') or d['confidence'] == 'Low': continue
        loc = next((l for l in x['locations'] if l['symbolic'].get('kind') == 'Primary'), x['locations'][0])
        p = rel(loc['symbolic']['key']['Local']['verbatim_path'])
        a, b = loc['concrete']['location']['start_point']['row'] + 1, loc['concrete']['location']['end_point']['row'] + 1
        feature = re.sub(r'\s+', ' ', loc['concrete'].get('feature') or '').strip()
        res.append(Finding('zizmor', x['ident'], p, a, d['severity'] == 'High', (x['ident'], p, feature or text_key(root, p, a, b)), x['desc']))
    return res


def dockerfiles(root, ctx):
    files = [os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs]
    files = sorted(f for f in files if DOCKERFILE.search(f) and not f.endswith('.dockerignore'))
    if not files: return []
    out = run(['hadolint', '--no-fail', '-f', 'json', '--'] + files, cwd=root)
    return [Finding('hadolint', x['code'], rel(x['file']), x['line'],
                    x['code'] in HADOLINT_BLOCK or x['level'] == 'error' and x['code'] != 'DL1000',  # DL1000: hadolint cannot parse the file
                    (x['code'], rel(x['file']), text_key(root, x['file'], x['line'], x['line'])), x['message'][:140])
            for x in json.loads(out or '[]') if x['level'] in ('error', 'warning') and x['code'] not in HADOLINT_SKIP]


SCANNERS = {'gitleaks': secrets_tree, 'osv-scanner': packages, 'semgrep': code, 'zizmor': workflows, 'hadolint': dockerfiles}


def split_new(head, base, renamed):
    """Findings of head that base does not have. renamed: {old path: new path}."""
    known = collections.Counter()
    for f in base:
        k = f.key
        if len(k) == 3 and k[1] in renamed and f.tool != 'osv-scanner': k = (k[0], renamed[k[1]], k[2])
        known[k] += 1
    new, old, seen = [], [], set()
    for f in head:
        if f.tool == 'osv-scanner':  # one advisory in several lockfiles or versions is one problem
            (old if known[f.key] else new).append(f) if (f.key, f.path) not in seen else None
            seen.add((f.key, f.path))
        elif known[f.key]: known[f.key] -= 1; old.append(f)
        else: new.append(f)
    return new, old


def build_rules(src, dest):
    """Copy the listed rules to dest/block and dest/report, keeping their folders: Semgrep builds the rule id
    from the folder, and two rules with the same id silently hide each other at random."""
    seen = {}
    def add(tier, path, target):
        target = os.path.join(dest, tier, target); os.makedirs(os.path.dirname(target), exist_ok=True); shutil.copy(path, target)
        with open(path, encoding='utf-8') as f: ids = re.findall(r'^\s*- id:\s*(\S+)', f.read(), re.M)
        for i in ids:
            k = (os.path.dirname(target), i)
            if k in seen: raise ScanError('rule id %s is used twice: %s and %s' % (i, seen[k], path))
            seen[k] = path
        if not ids: raise ScanError('no rule found in ' + path)
    with open(os.path.join(HERE, 'semgrep-rules.txt'), encoding='utf-8') as f:
        for ln in f:
            ln = ln.split('#')[0].split()
            if ln: add(ln[0], os.path.join(src, ln[1]), ln[1])
    for tier in ('block', 'report'): add(tier, os.path.join(HERE, 'a14a-%s.yaml' % tier), 'a14a/rules.yaml')


def clean(s): return re.sub(r'[\x00-\x1f\x7f|`<>]', ' ', str(s).encode('utf-8', 'replace').decode())[:200]


def scan(repo, base, head, rules_src, only, public):
    t0 = time.time(); tmp = tempfile.mkdtemp(prefix='sec-', dir=os.environ.get('RUNNER_TEMP')); times = {}
    try:
        sha = lambda r: r if r == EMPTY_TREE else git(repo, 'rev-parse', r + '^{commit}').strip()
        ctx = {'repo': repo, 'base_sha': sha(base), 'head_sha': sha(head), 'notes': []}
        pairs = changes(repo, base, head); head_dir, base_dir = os.path.join(tmp, 'head'), os.path.join(tmp, 'base')
        copy_tree(repo, head, head_dir, tmp); copy_tree(repo, base, base_dir, tmp, [o for o, _ in pairs if o])
        ctx['head_dir'] = head_dir; ctx['semgrep_rules'] = os.path.join(tmp, 'rules')
        if 'semgrep' in only: build_rules(rules_src, ctx['semgrep_rules'])
        touched = {n for _, n in pairs if n}; renamed = {o: n for o, n in pairs if o and n and o != n}

        def one(name):
            t = time.time(); h = SCANNERS[name](head_dir, ctx)
            b = SCANNERS[name](base_dir, ctx) if os.listdir(base_dir) else []
            lost = [f.path for f in h if not os.path.lexists(os.path.join(head_dir, f.path))]
            if lost: raise ScanError('%s reported a path that is not in the repository: %s' % (name, lost[0]))
            changed = [f for f in h if f.path in touched]; same = [f for f in h if f.path not in touched]
            new, old = split_new(changed, b, renamed); old += same
            if name == 'gitleaks':
                seen = {(f.rule, f.path, f.line) for f in new}
                new += [f for f in secrets_commits(ctx) if (f.rule, f.path, f.line) not in seen]
            times[name] = time.time() - t
            return new, old
        with concurrent.futures.ThreadPoolExecutor(1 if os.environ.get('SCAN_SERIAL') else len(only)) as ex:
            results = dict(zip(only, ex.map(one, only)))
        return report(results, ctx, times, time.time() - t0, public)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def table(rows):
    out = ['| Scanner | Rule | Where | What |', '|---|---|---|---|']
    out += ['| %s | %s | %s:%s | %s |' % (f.tool, clean(f.rule), clean(f.path), f.line, clean(f.note)) for f in rows[:60]]
    return out + (['', '%d more not shown.' % (len(rows) - 60)] if len(rows) > 60 else [])


def report(results, ctx, times, total, public):
    new = [f for n, _ in results.values() for f in n]; old = [f for _, o in results.values() for f in o]
    blocking = [f for f in new if f.block]; other = [f for f in new if not f.block]
    old.sort(key=lambda f: (not f.block, f.tool, f.path))
    md = ['## Security scan: ' + ('BLOCKED, this change adds %d problem(s)' % len(blocking) if blocking else 'passed'), '',
          'Compared `%s` with `%s`.' % (ctx['head_sha'][:10], ctx['base_sha'][:10]), '',
          '| Scanner | New, blocking | New, reported | Already there (high) | Seconds |', '|---|---|---|---|---|']
    for name, (n, o) in results.items():
        md.append('| %s | %d | %d | %d (%d) | %.0f |' % (name, sum(f.block for f in n), sum(not f.block for f in n), len(o), sum(f.block for f in o), times[name]))
    if blocking: md += ['', '### Added by this change: fix before merging', ''] + table(blocking)
    if other: md += ['', '### Added by this change: reported, not blocking', ''] + table(other)
    if old:
        md += ['', '### Already there: not caused by this change', '']
        # logs and summaries of a public repository can be read by anyone
        md += ['Details are left out because this repository is public. Run the scan locally to see them.'] if public else \
              ['<details><summary>%d finding(s)</summary>' % len(old), ''] + table(old) + ['', '</details>']
    md += [''] + ['Note: ' + clean(n) for n in sorted(set(ctx['notes']))] + ['', 'Total %.0f s. Secret values are never shown.' % total]
    text = '\n'.join(md) + '\n'; print(text)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f: f.write(text)
        esc = lambda s: clean(s).replace('%', '%25').replace(':', '%3A').replace(',', '%2C')
        for f in blocking[:20]: print('::error file=%s,line=%s::%s %s %s' % (esc(f.path), f.line, f.tool, esc(f.rule), esc(f.note)))
    return 1 if blocking else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--repo', default='.'); ap.add_argument('--rules', default=''); ap.add_argument('--base'); ap.add_argument('--head', default='HEAD')
    ap.add_argument('--only', default=','.join(SCANNERS)); a = ap.parse_args()
    only = a.only.split(','); repo = os.path.abspath(a.repo)
    if set(only) - set(SCANNERS): ap.error('unknown scanner in --only')
    if 'semgrep' in only and not os.path.isdir(a.rules): ap.error('--rules must be a checkout of semgrep/semgrep-rules')
    try:
        event = {}
        if a.base: base, head = a.base, a.head
        else:
            if os.environ.get('GITHUB_EVENT_PATH'):
                with open(os.environ['GITHUB_EVENT_PATH'], encoding='utf-8') as f: event = json.load(f)
            base, head = range_from_event(repo, os.environ.get('GITHUB_EVENT_NAME', ''), event)
        public = (event.get('repository') or {}).get('private') is False
        return scan(repo, base, head, os.path.abspath(a.rules) if a.rules else '', only, public)
    except (ScanError, OSError, ValueError, KeyError) as e:
        print('::error::the security scan could not finish, so it cannot pass: ' + clean(e)); print(str(e), file=sys.stderr); return 2


if __name__ == '__main__':
    sys.exit(main())
