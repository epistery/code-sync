// The boot must not hang on a remote that does not answer (2026-12-19: a GitHub TLS
// stall held console from listening for five minutes). A real checkout whose origin
// is a local server that accepts the connection and never replies — the same stall.
//   npm test   (node --test "test/*.test.mjs")
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import net from 'node:net';
import { syncCheckout, reconcile } from '../index.mjs';

const git = (cwd, ...args) => execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], { cwd, stdio: 'pipe' }).toString().trim();
let root, origin, seed, box, silent, silentUrl;

before(async () => {
  root = mkdtempSync(join(tmpdir(), 'code-sync-boot-'));
  origin = join(root, 'origin.git'); seed = join(root, 'seed'); box = join(root, 'box');
  git(root, 'init', '-q', '--bare', '-b', 'main', origin);
  git(root, 'clone', '-q', origin, seed);
  writeFileSync(join(seed, 'package.json'), '{"name":"t","version":"1.0.0"}\n');
  writeFileSync(join(seed, 'package-lock.json'), '{"name":"t","lockfileVersion":3,"packages":{}}\n');
  git(seed, 'add', '.'); git(seed, 'commit', '-q', '-m', 'one'); git(seed, 'push', '-q', 'origin', 'HEAD:main');
  git(root, 'clone', '-q', '-b', 'main', origin, box);
  // A remote that accepts the connection and never answers.
  silent = net.createServer(() => {}).listen(0, '127.0.0.1');
  await new Promise((ok) => silent.once('listening', ok));
  silentUrl = `http://127.0.0.1:${silent.address().port}/console.git`;
});
after(() => { silent?.close(); rmSync(root, { recursive: true, force: true }); });

test('a fetch from a remote that never answers gives up at its timeout, not later', async () => {
  git(box, 'remote', 'set-url', 'origin', silentUrl);
  const t0 = Date.now();
  await assert.rejects(syncCheckout({ dir: box, fetchTimeoutMs: 1500, install: 'never' }), /timed out after 1\.5s/);
  assert.ok(Date.now() - t0 < 6000, 'bounded');
});

test('at boot, an unreachable origin boots the checkout as it stands, and says why it did not move', async () => {
  git(box, 'remote', 'set-url', 'origin', silentUrl);
  const head = git(box, 'rev-parse', 'HEAD');
  const res = await reconcile({ dir: box, fetchTimeoutMs: 1500, installer: ['--version'] });
  assert.equal(res.advanced, false);
  assert.equal(res.before, head);
  assert.equal(res.after, head);
  assert.match(res.offline, /timed out/);
});

test('with origin reachable, the boot still advances to it', async () => {
  git(box, 'remote', 'set-url', 'origin', origin);
  writeFileSync(join(seed, 'note.txt'), 'two\n');
  git(seed, 'add', '.'); git(seed, 'commit', '-q', '-m', 'two'); git(seed, 'push', '-q', 'origin', 'HEAD:main');
  const res = await reconcile({ dir: box, fetchTimeoutMs: 5000, installer: ['--version'] });
  assert.equal(res.advanced, true);
  assert.equal(res.offline, null);
  assert.equal(res.after, git(seed, 'rev-parse', 'HEAD'));
});

test('deps that do not match the lock and cannot be installed still refuse the boot, origin or not', async () => {
  git(box, 'remote', 'set-url', 'origin', silentUrl);
  rmSync(join(box, 'node_modules'), { recursive: true, force: true });   // no install marker → deps not reconciled
  await assert.rejects(reconcile({ dir: box, fetchTimeoutMs: 1500, installer: ['run', 'no-such-script'] }), /npm run no-such-script failed/);
});
