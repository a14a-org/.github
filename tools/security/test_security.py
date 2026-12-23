"""Tests for scan.py and review_gate.py. Each scan test builds a small git repository and scans one change.
Scan tests need the scanners on PATH and SEMGREP_RULES; without them they are skipped (REQUIRE_SCANNERS=1 forbids that)."""
import json, os, pathlib, shutil, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); sys.dont_write_bytecode = True
import review_gate, scan

RULES = os.environ.get('SEMGREP_RULES', '')
READY = bool(RULES) and all(shutil.which(t) for t in scan.SCANNERS)
FAKE_KEY = 'gh' + 'p_' + 'x7Kq2LmN9pRsT4vWyZ1aBcD3eFgH5jK8uQ6i'  # not a real token; split so scanners skip this file
SHA = '3d3c42e5aac5ba805825da76410c181273ba90b1'
WF = 'on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: %s\n'
INJECT = WF % 'echo "${{ github.event.pull_request.title }}"'
LOCK = '{"name":"x","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"%s"}},"node_modules/lodash":{"version":"%s"}}}'


class Repo:
    def __init__(self):
        self.dir = tempfile.mkdtemp(); self.git('init', '-q', '-b', 'main'); self.git('config', 'user.email', 't@example.com'); self.git('config', 'user.name', 't')
        self.commit({'README.md': 'x\n'})
    def git(self, *a): return subprocess.run(['git', '-C', self.dir, '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null'] + list(a), check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    def commit(self, files):
        for p, t in files.items():
            f = os.path.join(self.dir, p)
            if t is None: os.remove(f); continue
            os.makedirs(os.path.dirname(f), exist_ok=True); pathlib.Path(f).write_text(t)
        self.git('add', '-A'); self.git('commit', '-q', '--allow-empty', '-m', 'c'); return self.git('rev-parse', 'HEAD')
    def close(self): shutil.rmtree(self.dir)


def cli(script, repo, env=None, *args):
    e = {k: v for k, v in os.environ.items() if not k.startswith('GITHUB_')}; e.update(env or {})
    p = subprocess.run([sys.executable, os.path.join(HERE, script)] + list(args), cwd=repo.dir, env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p.returncode, p.stdout


class Base(unittest.TestCase):
    def setUp(self): self.r = Repo(); self.addCleanup(self.r.close)


class Scan(Base):
    def setUp(self):
        if not READY:
            if os.environ.get('REQUIRE_SCANNERS'): self.fail('scanners missing')
            self.skipTest('scanners not on PATH')
        super().setUp()
    def scan(self, only, base='HEAD^1'): return cli('scan.py', self.r, None, '--rules', RULES, '--base', base, '--only', only)
    def expect(self, code, only, base='HEAD^1', text=''):
        rc, out = self.scan(only, base); self.assertEqual(rc, code, out); self.assertIn(text, out); self.assertNotIn(FAKE_KEY, out); return out

    def test_new_secret_blocks(self):
        self.r.commit({'a.ts': 'const t = "%s"\n' % FAKE_KEY}); self.expect(1, 'gitleaks', text='github-pat')
    def test_secret_added_and_removed_in_one_change_blocks(self):
        self.r.commit({'a.ts': 'const t = "%s"\n' % FAKE_KEY}); self.r.commit({'a.ts': 'const t = 1\n'}); self.expect(1, 'gitleaks', 'HEAD~2', 'in commit')
    def test_old_secret_in_an_edited_file_is_only_reported(self):
        self.r.commit({'a.ts': 'const t = "%s"\n' % FAKE_KEY}); self.r.commit({'a.ts': '// moved down\nconst t = "%s"\n' % FAKE_KEY}); self.expect(0, 'gitleaks', text='github-pat')
    def test_old_secret_in_history_is_ignored(self):
        self.r.commit({'a.ts': 'const t = "%s"\n' % FAKE_KEY}); self.r.commit({'a.ts': None}); self.r.commit({'b.ts': 'x\n'}); self.expect(0, 'gitleaks')

    def test_new_vulnerable_package_blocks(self):
        self.r.commit({'package-lock.json': LOCK % ('4.17.4', '4.17.4')}); self.expect(1, 'osv-scanner', text='lodash')
    def test_known_vulnerable_package_is_only_reported(self):
        self.r.commit({'package-lock.json': LOCK % ('4.17.4', '4.17.4')}); self.r.commit({'package-lock.json': LOCK % ('4.17.5', '4.17.5')}); self.expect(0, 'osv-scanner', text='lodash')
    def test_same_package_in_a_second_lockfile_blocks(self):
        self.r.commit({'package-lock.json': LOCK % ('4.17.4', '4.17.4')}); self.r.commit({'b/package-lock.json': LOCK % ('4.17.4', '4.17.4')}); self.expect(1, 'osv-scanner')

    def test_workflow_injection_blocks(self):
        self.r.commit({'.github/workflows/a.yml': INJECT}); self.expect(1, 'zizmor', text='template-injection')
    def test_unpinned_action_blocks(self):
        self.r.commit({'.github/workflows/a.yml': (WF % 'true').replace('run: true', 'uses: foo/bar@v1')}); self.expect(1, 'zizmor', text='unpinned-uses')
    def test_known_injection_in_an_edited_workflow_is_only_reported(self):
        self.r.commit({'.github/workflows/a.yml': INJECT}); self.r.commit({'.github/workflows/a.yml': '# note\n' + INJECT}); self.expect(0, 'zizmor', text='template-injection')
    def test_second_copy_of_a_known_injection_blocks(self):
        self.r.commit({'.github/workflows/a.yml': INJECT}); self.r.commit({'.github/workflows/a.yml': INJECT + '      - run: echo "${{ github.event.pull_request.title }}"\n'}); self.expect(1, 'zizmor')

    def test_dockerfile(self):
        self.r.commit({'Dockerfile': 'FROM alpine:latest\nUSER nobody\n', 'Dockerfile.dockerignore': '*\n'}); self.expect(1, 'hadolint', text='DL3007')
        self.r.commit({'Dockerfile': 'FROM alpine:latest\nUSER nobody\nWORKDIR /x\n'}); self.expect(0, 'hadolint')

    CODE = {
        'sql': 'export const f = (id: string) => db.execute(sql.raw(`select * from t where id = ${id}`))\n',
        'unsafe': """export const f = (id: string) => client.unsafe("select * from t where id = '" + id + "'")\n""",
        'request': 'app.get("/", async (c) => { const o = c.req.query("order"); return client.unsafe(`select * from t order by ${o}`) })\n',
        'shell': 'import { execSync } from "node:child_process"\nexport const f = (x: string) => execSync(`git clone ${x}`)\n',
        'env': 'export const k = process.env.NEXT_PUBLIC_STRIPE_SECRET\n',
        'jwt': 'import jwt from "jsonwebtoken"\nexport const v = (t: string) => jwt.verify(t, "x", { algorithms: ["none"] })\n',
        'tls': 'import https from "node:https"\nexport const a = new https.Agent({ rejectUnauthorized: false })\n',
    }
    def test_code_blocks(self):
        self.r.commit({n + '.ts': c for n, c in self.CODE.items()}); out = self.expect(1, 'semgrep')
        top = out.split('Added by this change: reported')[0]
        for n in self.CODE: self.assertIn('%s.ts:' % n, top)
        for rule in ('a14a-jwt-none', 'hardcoded-jwt-secret'): self.assertIn(rule, top)
    def test_safe_code_passes(self):
        self.r.commit({'a.ts': 'import { execFile } from "node:child_process"\nexport const f = (id: string) => db.execute(sql`select ${id}`)\nexport const g = (x: string) => execFile("git", ["clone", x])\nexport const h = /a/.exec("b" + g)\nexport const u = process.env.NEXT_PUBLIC_URL\n'}); self.expect(0, 'semgrep')
    def test_table_names_in_raw_sql_are_only_reported(self):
        self.r.commit({'a.ts': 'export const f = (table: string) => client.unsafe(`create table ${table} (id text)`)\nexport const g = () => client.unsafe(`select 1 where s = ${SCHEMA}`)\n'}); self.expect(0, 'semgrep', text='a14a-sql-raw-interpolated')
    def test_renamed_file_keeps_known_findings(self):
        self.r.commit({'a.ts': self.CODE['sql'] + '// pad\n' * 20}); self.r.git('mv', 'a.ts', 'b.ts'); self.r.commit({}); self.expect(0, 'semgrep', text='a14a-sql-raw-value')

    def test_unrelated_change_passes_everywhere(self):
        self.r.commit({'a.ts': self.CODE['sql'] + 'const t = "%s"\n' % FAKE_KEY, '.github/workflows/a.yml': INJECT, 'package-lock.json': LOCK % ('4.17.4', '4.17.4')})
        self.r.commit({'README.md': 'new words\n'}); self.expect(0, ','.join(scan.SCANNERS), text='Already there')
    def test_a_failing_scanner_is_not_a_pass(self):
        self.r.commit({'.gitleaks.toml': 'this is not toml ['}); rc, out = self.scan('gitleaks'); self.assertEqual(rc, 2, out)
    def test_link_out_of_the_repository_is_not_followed(self):
        os.symlink('/etc', os.path.join(self.r.dir, 'l')); self.r.commit({}); self.expect(0, 'gitleaks,semgrep')
    def test_public_repository_hides_existing_details(self):
        self.r.commit({'a.ts': 'const t = "%s"\n' % FAKE_KEY}); before = self.r.git('rev-parse', 'HEAD'); self.r.commit({'b.ts': 'x\n'})
        ev = os.path.join(self.r.dir, '.git', 'ev.json'); pathlib.Path(ev).write_text(json.dumps({'before': before, 'repository': {'private': False}}))
        rc, out = cli('scan.py', self.r, {'GITHUB_EVENT_NAME': 'push', 'GITHUB_EVENT_PATH': ev}, '--only', 'gitleaks')
        self.assertEqual(rc, 0, out); self.assertNotIn('a.ts', out); self.assertIn('public', out)


class Rules(unittest.TestCase):
    def test_two_rules_with_one_id_are_refused(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d); src = pathlib.Path(d, 'src')
        for ln in pathlib.Path(HERE, 'semgrep-rules.txt').read_text().splitlines():
            ln = ln.split('#')[0].split()
            if ln: p = src / ln[1]; p.parent.mkdir(parents=True, exist_ok=True); p.write_text('rules:\n- id: same\n')
        with self.assertRaisesRegex(scan.ScanError, 'used twice'): scan.build_rules(str(src), os.path.join(d, 'rules'))


class Range(Base):
    def test_pull_request_uses_the_merge_commit(self):
        r = self.r; r.git('checkout', '-q', '-b', 'pr'); r.commit({'p': '1'}); r.git('checkout', '-q', 'main'); m = r.commit({'m': '1'}); r.git('merge', '-q', '--no-ff', '--no-edit', 'pr')
        base, head = scan.range_from_event(r.dir, 'pull_request', {}); self.assertEqual(r.git('rev-parse', base), m)
        self.assertEqual(scan.changes(r.dir, base, head), [(None, 'p')])
    def test_pull_request_without_merge_commit_is_an_error(self):
        with self.assertRaises(scan.ScanError): scan.range_from_event(self.r.dir, 'pull_request', {})
    def test_push(self):
        first = self.r.git('rev-parse', 'HEAD'); self.r.commit({'a': '1'}); self.r.commit({'b': '1'})
        self.assertEqual(scan.range_from_event(self.r.dir, 'push', {'before': first}), (first, 'HEAD'))
        self.assertEqual(scan.range_from_event(self.r.dir, 'push', {'before': '0' * 40}), ('HEAD^1', 'HEAD'))
        self.assertEqual(scan.range_from_event(self.r.dir, 'push', {'before': 'a' * 40}), ('HEAD^1', 'HEAD'))
    def test_first_commit(self): self.assertEqual(scan.range_from_event(self.r.dir, 'push', {}), (scan.EMPTY_TREE, 'HEAD'))


def body(sha, **change):
    ans = {i: 'checked, only staff can reach it' for i in review_gate.ITEMS}; ans.update(change)
    return '## Security review\n\nReviewed by: Sam\nReviewed commit: %s\n\n' % sha + '\n'.join('- [x] %s: %s' % kv for kv in ans.items()) + '\n'


class Gate(Base):
    def gate(self, text, author='someone', base=None):
        ev = os.path.join(self.r.dir, '.git', 'ev.json')
        pathlib.Path(ev).write_text(json.dumps({'pull_request': {'base': {'sha': base or self.base}, 'head': {'sha': self.r.git('rev-parse', 'HEAD')}, 'body': text, 'user': {'login': author}}}))
        return cli('review_gate.py', self.r, {'GITHUB_EVENT_NAME': 'pull_request', 'GITHUB_EVENT_PATH': ev})
    def setUp(self): super().setUp(); self.base = self.r.git('rev-parse', 'HEAD')

    def test_paths(self):
        yes = ['.github/workflows/ci.yml', 'Dockerfile', 'app/api/stripeWebhook.ts', 'src/lib/auth.ts', 'app/(auth)/login/page.tsx', 'middleware.ts', 'src/routes/uploads.ts',
               'db/rls.sql', 'nginx.conf', 'docker-compose.prod.yml', '.a14a/deploy.json', 'lib/session.ts', '.gitleaks.toml', 'src/payments/mollie.ts', 'app/api/webhooks/route.ts', 'src/userRole.ts']
        no = ['README.md', 'src/author.ts', 'components/authors-list.tsx', 'docs/auth.md', 'app/page.tsx', 'public/upload.png', 'src/controller.ts', 'package.json', 'bun.lock', 'styles/login.css']
        self.assertEqual(sorted(review_gate.sensitive(yes)), sorted(yes)); self.assertEqual(review_gate.sensitive(no), {})
        self.assertEqual(list(review_gate.sensitive(['src/kyc/x.ts'], '^src/kyc/')), ['src/kyc/x.ts'])
    def test_unrelated_change_needs_no_review(self): self.r.commit({'src/a.ts': '1'}); self.assertEqual(self.gate(None)[0], 0)
    def test_sensitive_change_without_review_fails(self):
        self.r.commit({'src/auth.ts': '1'}); rc, out = self.gate('hello'); self.assertEqual(rc, 1); self.assertIn('## Security review', out)
    def test_untouched_template_fails(self): sha = self.r.commit({'src/auth.ts': '1'}); self.assertEqual(self.gate(review_gate.TEMPLATE % sha)[0], 1)
    def test_ticked_without_answer_fails(self): sha = self.r.commit({'src/auth.ts': '1'}); self.assertEqual(self.gate(body(sha, **{'Access control': 'ok'}))[0], 1)
    def test_complete_review_passes(self): sha = self.r.commit({'src/auth.ts': '1'}); rc, out = self.gate(body(sha)); self.assertEqual(rc, 0, out)
    def test_review_goes_stale_only_when_a_sensitive_file_changes(self):
        sha = self.r.commit({'src/auth.ts': '1'}); self.r.commit({'src/a.ts': '1'}); self.assertEqual(self.gate(body(sha))[0], 0)
        self.r.commit({'src/auth.ts': '2'}); rc, out = self.gate(body(sha)); self.assertEqual(rc, 1); self.assertIn('changed after the review', out)
    def test_deleting_a_sensitive_file_counts(self):
        self.r.commit({'src/auth.ts': '1'}); self.base = self.r.git('rev-parse', 'HEAD'); self.r.commit({'src/auth.ts': None}); self.assertEqual(self.gate('')[0], 1)
    def test_renovate_is_exempt_only_with_its_own_commits(self):
        self.r.git('config', 'user.email', '283996935+a14a-renovate[bot]@users.noreply.github.com'); self.r.commit({'Dockerfile': 'FROM a:1\n'}); self.assertEqual(self.gate('', 'a14a-renovate[bot]')[0], 0)
        self.assertEqual(self.gate('', 'someone')[0], 1)
        self.r.git('config', 'user.email', 't@example.com'); self.r.commit({'Dockerfile': 'FROM a:2\n'}); self.assertEqual(self.gate('', 'a14a-renovate[bot]')[0], 1)


if __name__ == '__main__': unittest.main()
