import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeRunnerModel, normalizeRunnerSpeed, buildRunnerArgs } from '../portable/oddjob.mjs';

const portable = fileURLToPath(new URL('../portable/oddjob.mjs', import.meta.url));
const nodeCLI = [process.execPath, portable];
const windows = process.platform === 'win32';
const read = file => fs.readFileSync(file, 'utf8');
const write = fs.writeFileSync;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const probeSize = 9437184;
const chunkSize = 4 * 1024 * 1024;

function run(command, args, env, cwd, expected = 0) {
  const r = spawnSync(command, args, { env, cwd, encoding: 'utf8', timeout: 120000, windowsHide: true });
  if (r.error) throw r.error;
  assert.equal(r.status, expected, `${command} ${args.join(' ')}\n${r.stdout}\n${r.stderr}`);
  return r.stdout.trim();
}

function git(cwd, ...args) {
  return run('git', args, process.env, cwd);
}

async function waitFor(file) {
  const deadline = Date.now() + 30000;
  while (!fs.existsSync(file)) {
    assert(Date.now() < deadline, `Timed out waiting for ${file}`);
    await new Promise(resolve => setTimeout(resolve, 50));
  }
}

function mesh() {
  const json = JSON.stringify({ asset: { version: '2.0' }, buffers: [{ byteLength: 4 }] });
  const padded = Buffer.from(json.padEnd(Math.ceil(json.length / 4) * 4));
  const glb = Buffer.alloc(32 + padded.length);
  glb.writeUInt32LE(1179937895, 0);
  glb.writeUInt32LE(2, 4);
  glb.writeUInt32LE(glb.length, 8);
  glb.writeUInt32LE(padded.length, 12);
  glb.writeUInt32LE(0x4e4f534a, 16);
  padded.copy(glb, 20);
  glb.writeUInt32LE(4, glb.length - 12);
  glb.writeUInt32LE(0x004e4942, glb.length - 8);
  glb.writeUInt32LE(0xff008001, glb.length - 4);
  return glb;
}

async function fakeCodex() {
  const root = process.env.TEST_ROOT;
  const mode = read('tracked');
  if (mode !== 'patch') assert.equal(read('draft'), 'untracked draft');
  assert(['auto', 'explicit', 'conflict', 'patch', 'swift'].includes(mode));
  if (mode === 'conflict') {
    write(path.join(root, 'ready'), '');
    await waitFor(path.join(root, 'edited'));
  }
  write('tracked', mode + ' remote');
  if (mode === 'patch' || mode === 'swift') {
    write('created', 'remote-only file\n');
    fs.mkdirSync('.verify');
    write('.verify/out_mesh.glb', mesh());
    try {
      fs.symlinkSync(path.join(root, 'secret'), '.verify/leak', 'file');
    } catch (e) {
      if (!windows || !['EPERM', 'EACCES'].includes(e.code)) throw e;
      write(path.join(root, mode + '-skip'), e.code);
    }
    write(path.join(process.env.ODDJOB_OUT_DIR, 'chunk_probe.bin'), Buffer.alloc(probeSize, Buffer.from([0, 255, 42])));
  } else {
    git('.', 'add', 'tracked', 'draft');
    git('.', 'commit', '-m', 'worker commit');
  }
  const output = process.argv.indexOf('-o');
  assert(output > 0);
  write(process.argv[output + 1], 'done');
}

function checkArgs() {
  assert.equal(normalizeRunnerModel('codex', '6.3-astra'), 'gpt-6.3-astra');
  assert.equal(normalizeRunnerSpeed('codex', 'fast'), 'priority');
  assert.equal(normalizeRunnerSpeed('codex', 'standard'), 'default');
  assert.throws(() => normalizeRunnerSpeed('claude', 'fast'), /--speed/);
  for (const isRepair of [false, true]) {
    const { args } = buildRunnerArgs('codex', { worktree: '.', model: '6.3-astra', speed: 'fast' },
      { jobDir: '.', promptFile: 'prompt', outputPath: 'reply', isRepair, codexThreadId: 'thread' });
    assert.equal(args[0], 'exec');
    assert.equal(args[1] === 'resume', isRepair);
    assert(args.some((a, i) => a === '-m' && args[i + 1] === 'gpt-6.3-astra'));
    assert(args.some((a, i) => a === '-c' && args[i + 1] === 'service_tier="priority"'));
  }
}

function checkFiles(root, mode, wt, job) {
  assert.equal(read(path.join(wt, 'created')), 'remote-only file\n');
  assert.equal(sha(fs.readFileSync(path.join(wt, '.verify/out_mesh.glb'))), sha(mesh()));
  const bytes = fs.readFileSync(path.join(job, 'out/chunk_probe.bin'));
  assert.equal(bytes.length, probeSize);
  assert.equal(sha(bytes), sha(Buffer.alloc(probeSize, Buffer.from([0, 255, 42]))));
  const manifest = JSON.parse(read(path.join(job, 'deliverables.json')));
  assert.equal(manifest.chunk_size, chunkSize);
  assert.equal(manifest.chunk_count, 3);
  assert.deepEqual(manifest.files.map(f => f.path).sort(), ['.verify/out_mesh.glb', 'chunk_probe.bin']);
  for (const part of ['deliverables.part0000', 'deliverables.part0001', 'deliverables.part0002']) {
    assert(!fs.existsSync(path.join(job, part)));
  }
  const skip = path.join(root, mode + '-skip');
  if (fs.existsSync(skip)) console.log('Skipped symlink creation:', read(skip));
}

async function main() {
  checkArgs();
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'oj-')));
  const bin = path.join(root, 'bin');
  const children = [];
  async function start(home, ...args) {
    const child = spawn(process.execPath, [portable, ...args], {
      env: { ...process.env, ODDJOB_HOME: path.join(root, home) },
      stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true,
    });
    children.push(child);
    let line = '';
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('No ready line: ' + args[0])), 30000);
      child.once('error', reject);
      child.once('exit', code => {
        clearTimeout(timer);
        reject(new Error(args[0] + ' exited: ' + code));
      });
      child.stdout.on('data', chunk => {
        if (line.includes('\n')) return;
        line += chunk;
        if (line.includes('\n')) {
          clearTimeout(timer);
          try { resolve(JSON.parse(line.split('\n')[0])); } catch (e) { reject(e); }
        }
      });
    });
  }

  try {
    fs.mkdirSync(bin);
    write(path.join(root, 'secret'), 'outside worktree');
    write(path.join(root, 'prompt'), 'check draft');
    const self = fileURLToPath(import.meta.url);
    if (windows) {
      write(path.join(bin, 'codex.cmd'), `@"${process.execPath}" "${self}" --fake %*\r\n`);
    } else {
      write(path.join(bin, 'codex'), `#!${process.execPath}\nimport(${JSON.stringify(import.meta.url)});\n`, { mode: 0o755 });
    }
    delete process.env.ODDJOB_OUT_DIR;
    delete process.env.ODDJOB_TARGETS_FILE;
    Object.assign(process.env, {
      TEST_ROOT: root, PATH: bin + path.delimiter + process.env.PATH,
      GIT_CONFIG_GLOBAL: path.join(root, 'gitconfig'), GIT_CONFIG_NOSYSTEM: '1',
      GIT_AUTHOR_NAME: 'Test', GIT_COMMITTER_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.org', GIT_COMMITTER_EMAIL: 'test@example.org',
    });
    const { port } = await start('relay', 'relay-serve', '--bind', '127.0.0.1:0');
    const relay = ['--relay', 'http://127.0.0.1:' + port, '--bind', 'none'];
    const clients = [nodeCLI];
    if (process.argv[2]) clients.push([path.resolve(process.argv[2])]);
    for (const [exe, ...prefix] of clients) {
      const swift = exe !== process.execPath;
      const env = { ...process.env, ODDJOB_HOME: path.join(root, swift ? 'swift-client' : 'client') };
      const cli = (args, code) => run(exe, [...prefix, ...args], env, root, code);
      const { pair_code } = await start('worker', 'worker', 'pair', ...relay, '--ttl', '60');
      cli(['target', 'pair', pair_code, '--name', 'box']);
      if (!swift) await start('worker', 'worker-serve', ...relay);
      for (const mode of swift ? ['swift'] : ['patch', 'auto', 'explicit', 'conflict']) {
        const repo = path.join(root, mode);
        fs.mkdirSync(repo);
        git(repo, 'init');
        write(path.join(repo, '.gitignore'), '.verify/\n');
        // Exercise inbound patches independently of outbound dirty forwarding.
        const dirty = mode !== 'patch';
        write(path.join(repo, 'tracked'), dirty ? 'base' : mode);
        git(repo, 'add', '.');
        git(repo, 'commit', '-m', 'base');
        const base = git(repo, 'rev-parse', 'HEAD');
        if (dirty) {
          write(path.join(repo, 'tracked'), mode);
          write(path.join(repo, 'draft'), 'untracked draft');
        }
        const patch = mode === 'patch' || swift;
        const launch = ['launch', '--job-id', 'check-' + mode, '--repo', repo,
          ...(mode === 'auto' || patch ? ['--new-worktree'] : ['--worktree', repo]),
          ...(dirty ? ['--include-dirty'] : []), '--prompt-file', path.join(root, 'prompt'),
          '--target', 'box', '--runner', 'codex', '--return-to', 'wait'];
        if (mode === 'patch' || swift) {
          for (const bad of ['../escape', '/etc/passwd', 'C:\\Windows\\win.ini']) {
            const r = spawnSync(exe, [...prefix, ...launch, '--collect', bad], { env, encoding: 'utf8', timeout: 15000 });
            assert(r.status > 0, `expected failure for --collect ${bad}`);
            assert.match(r.stderr, /--collect/);
          }
        }
        if (patch) launch.push('--collect', '.verify/**');
        const { worktree: wt, job_dir: job } = JSON.parse(cli(launch));
        const conflict = mode === 'conflict';
        if (conflict) {
          await waitFor(path.join(root, 'ready'));
          write(path.join(repo, 'tracked'), 'local edit');
          write(path.join(root, 'edited'), '');
        }
        const brief = JSON.parse(cli(['wait', '--brief', job]));
        const result = JSON.parse(read(path.join(job, 'result.json')));
        assert.equal(brief.exit_code, conflict ? 1 : 0);
        if (dirty) assert.equal(read(path.join(wt, 'draft')), 'untracked draft');
        assert.equal(read(path.join(wt, 'tracked')), conflict ? 'local edit' : mode + ' remote');
        const head = git(wt, 'rev-parse', 'HEAD');
        if (conflict) {
          assert.equal(result.integration_conflict, true);
          assert.equal(head, base);
          assert(fs.existsSync(path.join(job, 'changes.bundle')));
        } else if (patch) {
          assert.equal(head, base);
          assert.equal(result.uncommitted_applied, true);
          assert(fs.statSync(path.join(job, 'uncommitted.patch')).size > 0);
          checkFiles(root, mode, wt, job);
        } else {
          assert.equal(head, result.head_sha);
          assert.equal(git(wt, 'rev-parse', 'HEAD^'), base);
          assert.equal(git(wt, 'status', '--porcelain'), '');
        }
        console.log('Passed:', mode);
      }
    }
  } finally {
    await Promise.all(children.map(child => new Promise(resolve => {
      if (child.exitCode !== null || child.signalCode || !child.pid) return resolve();
      child.once('exit', resolve);
      child.kill('SIGKILL');
    })));
    await fs.promises.rm(root, { recursive: true, force: true, maxRetries: 10 });
  }
}

if (process.argv[2] === '--fake' || path.basename(process.argv[1]) === 'codex') await fakeCodex();
else await main();
