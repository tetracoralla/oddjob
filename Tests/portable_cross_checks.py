#!/usr/bin/env python3
"""
End-to-end & protocol verification suite for portable/oddjob.mjs:
  1. RFC 8410 DER keys, base64url, device_id, OJE1 exact binary layout, tamper/replay/skew rejection
  2. MITM-proof oj1: pairing crypto (slot_id, HKDF K_offer/K_accept, AAD isolation, Ed25519 sig)
  3. Blind relay server security (health, poll Ed25519 auth 401, OJE1 recipient validation 400, 404)
  4. Full pairing + relay-only worker (--bind none) + git bundle + verify/auto-repair + wait --brief
  5. Full LAN-first pairing + LAN->Relay failover + live cancel during active job + private IP guard
  6. Legacy Bearer token compatibility (--token-file)
  7. Worker install/status/uninstall dry-run + Windows cross-platform helper unit checks
"""

import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORTABLE = ROOT / "portable" / "oddjob.mjs"


def run_cli(args, env=None, cwd=None, timeout=60, check=True):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    res = subprocess.run(
        ["node", str(PORTABLE)] + args,
        env=merged_env,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise AssertionError(
            f"CLI failed (rc={res.returncode}): oddjob.mjs {' '.join(args)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def start_daemon(args, env=None, procs=None):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.Popen(
        ["node", str(PORTABLE)] + args,
        env=merged_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    if procs is not None:
        procs.append(proc)
    line = proc.stdout.readline()
    if not line:
        err = proc.stderr.read()
        raise AssertionError(f"Daemon exited before ready line: {' '.join(args)}\nSTDERR:\n{err}")
    return proc, json.loads(line)


def stop_proc(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=3)
        except Exception:
            pass


def http_req(url, method="GET", data=None, headers=None, timeout=10):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def check_mode_0600(path: Path):
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o600, f"Expected 0600 on {path}, got {oct(mode)}"


def test_1_crypto_and_wire_protocol(tmp: Path):
    print("[1/7] Crypto primitives, RFC 8410 DER, OJE1 wire layout, tamper/replay/skew, oj1 pairing...")
    tmp_a = tmp / "crypto-a"
    tmp_b = tmp / "crypto-b"
    tmp_a.mkdir(parents=True, exist_ok=True)
    tmp_b.mkdir(parents=True, exist_ok=True)
    script = f"""
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as oj from {json.dumps(PORTABLE.as_uri())};

// 1. Base64url padded & unpadded
const sample = Buffer.from([0xfb, 0xff, 0x00, 0x10, 0x20]);
const enc = oj.b64uEncode(sample);
assert(!enc.includes('=') && !enc.includes('+') && !enc.includes('/'));
assert(oj.b64uDecode(enc).equals(sample));
assert(oj.b64uDecode(enc + '==').equals(sample));

// 2. Identity & RFC 8410 raw key round-trip
const tmpA = {json.dumps(str(tmp_a))};
const tmpB = {json.dumps(str(tmp_b))};
const idA = oj.loadOrCreateIdentity(tmpA);
const idB = oj.loadOrCreateIdentity(tmpB);
assert.equal(idA.device_id.length, 32);
assert.match(idA.device_id, /^[0-9a-f]{{32}}$/);
const rawEdPubA = oj.b64uDecode(idA.sign_pub);
const rawEdPrivA = oj.b64uDecode(idA.sign_priv);
const rawXPubB = oj.b64uDecode(idB.enc_pub);
const rawXPrivB = oj.b64uDecode(idB.enc_priv);
assert.equal(rawEdPubA.length, 32);
assert.equal(rawEdPrivA.length, 32);
assert.equal(rawXPubB.length, 32);
assert.equal(rawXPrivB.length, 32);
assert(oj.exportRawPublic(oj.ed25519PubFromRaw(rawEdPubA)).equals(rawEdPubA));
assert(oj.exportRawPrivate(oj.ed25519PrivFromRaw(rawEdPrivA)).equals(rawEdPrivA));
assert(oj.exportRawPublic(oj.x25519PubFromRaw(rawXPubB)).equals(rawXPubB));
assert(oj.exportRawPrivate(oj.x25519PrivFromRaw(rawXPrivB)).equals(rawXPrivB));
const expectedDevId = crypto.createHash('sha256').update(rawEdPubA).digest().subarray(0, 16).toString('hex');
assert.equal(idA.device_id, expectedDevId);

// 3. OJE1 exact byte layout + independent verification
const frame = oj.packInnerFrame({{ v: 1, kind: 'req', method: 'GET', path: '/v1/ping', query: {{ a: '1' }} }}, Buffer.from('binary-body-\\x00\\xff', 'latin1'));
const nowSec = Math.floor(Date.now() / 1000);
const packet = oj.sealOJE1({{
  senderIdentity: idA,
  recipientDeviceId: idB.device_id,
  recipientEncPubRaw: rawXPubB,
  plaintextBuf: frame,
  timestampSec: nowSec,
}});
assert(packet.length >= 184);
assert.equal(packet.subarray(0, 4).toString('ascii'), 'OJE1');
assert.equal(packet.subarray(4, 20).toString('hex'), idA.device_id);
assert.equal(packet.subarray(20, 36).toString('hex'), idB.device_id);
assert.equal(Number(packet.readBigInt64BE(36)), nowSec);
const sigInput = Buffer.concat([packet.subarray(0, 104), crypto.createHash('sha256').update(packet.subarray(168)).digest()]);
assert.equal(sigInput.length, 136);
assert.equal(oj.ed25519Verify(rawEdPubA, sigInput, packet.subarray(104, 168)), true);

// Open & verify
const replay = new oj.ReplayCache();
const lookupA = (id) => (id === idA.device_id ? idA : null);
const opened = oj.openOJE1({{ packetBuf: packet, localIdentity: idB, lookupSender: lookupA, replayCache: replay, nowSec }});
assert.equal(opened.senderId, idA.device_id);
assert.equal(opened.header.path, '/v1/ping');
assert.equal(opened.header.query.a, '1');
assert(opened.body.equals(Buffer.from('binary-body-\\x00\\xff', 'latin1')));

// 4. Replay rejection
assert.throws(() => oj.openOJE1({{ packetBuf: packet, localIdentity: idB, lookupSender: lookupA, replayCache: replay, nowSec }}), /replay/i);

// 5. Tamper rejection (ciphertext bit flip, header bit flip, signature bit flip)
for (const offset of [10, 70, 110, 170, packet.length - 1]) {{
  const tampered = Buffer.from(packet);
  tampered[offset] ^= 0x01;
  assert.throws(() => oj.openOJE1({{ packetBuf: tampered, localIdentity: idB, lookupSender: lookupA, replayCache: new oj.ReplayCache(), nowSec }}));
}}

// 6. Skew rejection (>300s)
const stale = oj.sealOJE1({{
  senderIdentity: idA,
  recipientDeviceId: idB.device_id,
  recipientEncPubRaw: rawXPubB,
  plaintextBuf: frame,
  timestampSec: nowSec - 305,
}});
assert.throws(() => oj.openOJE1({{ packetBuf: stale, localIdentity: idB, lookupSender: lookupA, replayCache: new oj.ReplayCache(), nowSec }}), /timestamp/i);

// 7. Unauthorized sender rejection
assert.throws(() => oj.openOJE1({{ packetBuf: packet, localIdentity: idB, lookupSender: () => null, replayCache: new oj.ReplayCache(), nowSec }}), /Unauthorized/i);

// 8. Wrong recipient rejection
assert.throws(() => oj.openOJE1({{ packetBuf: packet, localIdentity: idA, lookupSender: lookupA, replayCache: new oj.ReplayCache(), nowSec }}), /recipient mismatch/i);

// 9. Pairing crypto & AAD separation
const kPair = crypto.randomBytes(16);
const {{ slotId, kOffer, kAccept }} = oj.derivePairMaterials(kPair);
assert.match(slotId, /^[0-9a-f]{{24}}$/);
const sealedOffer = oj.sealPairOffer(slotId, kOffer, {{ v: 1, device_id: idB.device_id }});
assert.deepEqual(oj.openPairOffer(slotId, kOffer, sealedOffer), {{ v: 1, device_id: idB.device_id }});
// Cannot open offer as accept or with wrong slotId
assert.throws(() => oj.openPairAccept(slotId, kAccept, sealedOffer));
assert.throws(() => oj.openPairOffer('0'.repeat(24), kOffer, sealedOffer));
const sig = oj.signPairAccept(rawEdPrivA, slotId, idB.device_id, idA.device_id);
assert.equal(oj.verifyPairAccept(rawEdPubA, slotId, idB.device_id, idA.device_id, sig), true);
assert.equal(oj.verifyPairAccept(rawEdPubA, slotId, idA.device_id, idB.device_id, sig), false);

// 10. Poll auth header verification
const pollHdr = oj.buildPollAuthHeader(idB, nowSec);
assert.equal(oj.verifyPollAuthHeader(idB.device_id, pollHdr, nowSec), true);
assert.equal(oj.verifyPollAuthHeader(idA.device_id, pollHdr, nowSec), false);
assert.equal(oj.verifyPollAuthHeader(idB.device_id, pollHdr, nowSec + 400), false);

console.log('CRYPTO_OK');
"""
    res = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True)
    if res.returncode != 0 or "CRYPTO_OK" not in res.stdout:
        raise AssertionError(f"Crypto test failed:\nSTDOUT:{res.stdout}\nSTDERR:{res.stderr}")
    print("  OK")


def test_2_blind_relay_security(procs):
    print("[2/7] Blind relay health, poll Ed25519 auth enforcement, OJE1 recipient validation...")
    relay_proc, ready = start_daemon(["relay-serve", "--bind", "127.0.0.1:0"], procs=procs)
    assert ready["status"] == "listening"
    assert ready["service"] == "oddjob-blind-relay"
    assert ready["protocol"] == 1
    relay_url = f"http://127.0.0.1:{ready['port']}"

    # Health
    st, _, body = http_req(f"{relay_url}/v1/relay/health")
    assert st == 200
    h = json.loads(body)
    assert h == {"ok": True, "protocol": 1, "service": "oddjob-blind-relay"}

    # Poll without auth -> 401
    fake_dev = "a" * 32
    st, _, _ = http_req(f"{relay_url}/v1/relay/poll?device={fake_dev}&wait=1")
    assert st == 401, f"Expected 401 for missing poll auth, got {st}"

    # Poll with forged auth -> 401
    st, _, _ = http_req(
        f"{relay_url}/v1/relay/poll?device={fake_dev}&wait=1",
        headers={"X-Oddjob-Poll-Auth": "AAAA.1700000000.BBBB"},
    )
    assert st == 401, f"Expected 401 for forged poll auth, got {st}"

    # Call with non-OJE1 body -> 400
    st, _, _ = http_req(
        f"{relay_url}/v1/relay/call?to={fake_dev}&req={'b' * 32}&wait=1",
        method="POST",
        data=b"not-oje1-payload",
        headers={"Content-Type": "application/x-oddjob-e2ee"},
    )
    assert st == 400, f"Expected 400 for non-OJE1 body, got {st}"

    # Call with OJE1 magic but wrong recipient_id -> 400
    bad_pkt = bytearray(200)
    bad_pkt[0:4] = b"OJE1"
    bad_pkt[20:36] = bytes.fromhex("c" * 32)
    st, _, _ = http_req(
        f"{relay_url}/v1/relay/call?to={fake_dev}&req={'b' * 32}&wait=1",
        method="POST",
        data=bytes(bad_pkt),
        headers={"Content-Type": "application/x-oddjob-e2ee"},
    )
    assert st == 400, f"Expected 400 for recipient mismatch, got {st}"

    # Unknown result -> 404
    st, _, _ = http_req(f"{relay_url}/v1/relay/result?req={'d' * 32}&wait=1")
    assert st == 404, f"Expected 404 for unknown req, got {st}"

    print(f"  OK (relay on port {ready['port']})")
    return relay_proc, relay_url


def make_fake_codex(bin_dir: Path):
    bin_dir.mkdir(parents=True, exist_ok=True)
    script_body = """#!/usr/bin/env python3
import json, os, subprocess, sys, time

args = sys.argv[1:]
prompt = sys.stdin.read()

# Find -o output path and notify command
out_path = None
notify_cmd = None
for i, a in enumerate(args):
    if a == "-o" and i + 1 < len(args):
        out_path = args[i + 1]
    if a == "-c" and i + 1 < len(args) and args[i + 1].startswith("notify="):
        notify_cmd = json.loads(args[i + 1][len("notify="):])

if "SLEEP_FOREVER" in prompt:
    if out_path:
        with open(out_path, "w") as f:
            f.write("sleeping...\\n")
    time.sleep(60)
    sys.exit(0)

if "UNTRACKED_LATIN1" in prompt:
    with open("untracked_notes.txt", "wb") as f:
        f.write(b"caf\\xe9 untracked\\n")
    if out_path:
        with open(out_path, "w") as f:
            f.write("created untracked latin1 file\\n")
    sys.exit(0)

if "SIMPLE_COMMIT" in prompt:
    with open("remote_change.txt", "w") as f:
        f.write("remote commit\\n")
    subprocess.run(["git", "config", "user.email", "worker@oddjob.test"], check=True)
    subprocess.run(["git", "config", "user.name", "Oddjob Worker"], check=True)
    subprocess.run(["git", "add", "remote_change.txt"], check=True)
    subprocess.run(["git", "commit", "-m", "feat: remote change"], check=True)
    if out_path:
        with open(out_path, "w") as f:
            f.write("committed remote_change.txt\\n")
    sys.exit(0)

is_resume = len(args) >= 2 and args[0] == "exec" and args[1] == "resume"

def git(*gargs):
    subprocess.run(["git"] + list(gargs), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

if not is_resume:
    # Initial run: write v1 so --verify fails once, fire codex-notify with thread-id
    with open("feature.txt", "w") as f:
        f.write("v1\\n")
    git("config", "user.email", "worker@oddjob.test")
    git("config", "user.name", "Oddjob Worker")
    git("add", "feature.txt")
    git("commit", "-m", "feat: initial v1")
    if notify_cmd:
        payload = json.dumps({"thread-id": "11111111-2222-3333-4444-555555555555"})
        subprocess.run(notify_cmd + [payload], check=True)
    if out_path:
        with open(out_path, "w") as f:
            f.write("wrote v1\\n")
else:
    # Warm resume repair: verify thread-id was passed, upgrade feature.txt to v2
    assert "11111111-2222-3333-4444-555555555555" in args, f"Missing resumed thread-id in {args}"
    with open("feature.txt", "w") as f:
        f.write("v2\\n")
    git("add", "feature.txt")
    git("commit", "-m", "fix: upgrade to v2")
    if out_path:
        with open(out_path, "w") as f:
            f.write("repaired to v2\\n")
"""
    if os.name == "nt":
        py_impl = bin_dir / "fake_codex.py"
        py_impl.write_text(script_body, encoding="utf-8")
        codex_path = bin_dir / "codex.cmd"
        codex_path.write_text(f'@echo off\r\n"{sys.executable}" "{py_impl}" %*\r\n', encoding="utf-8")
        return codex_path
    codex_path = bin_dir / "codex"
    codex_path.write_text(script_body, encoding="utf-8")
    codex_path.chmod(0o755)
    return codex_path


def init_sample_repo(repo_dir: Path):
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "dev@oddjob.test"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Oddjob Dev"], cwd=repo_dir, check=True)
    (repo_dir / "README.md").write_text("# Sample Repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()


def test_3_and_4_relay_pair_and_e2e_job(tmp: Path, relay_url: str, procs):
    print("[3/7] End-to-end MITM-proof pairing over blind relay + relay-only worker (--bind none)...")
    worker_home = tmp / "worker-relay-home"
    client_home = tmp / "client-home"
    fake_bin = tmp / "fake-bin"
    make_fake_codex(fake_bin)

    worker_env = {
        "ODDJOB_HOME": str(worker_home),
        "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
    }
    client_env = {"ODDJOB_HOME": str(client_home)}

    # Start worker pair (relay-only)
    pair_proc, waiting = start_daemon(
        ["worker", "pair", "--relay", relay_url, "--bind", "none", "--slots", "2", "--tags", "gpu,portable", "--ttl", "60"],
        env=worker_env,
        procs=procs,
    )
    assert waiting["status"] == "waiting"
    pair_code = waiting["pair_code"]
    assert pair_code.startswith("oj1:")

    # Client accepts pairing
    c_res = run_cli(["target", "pair", pair_code, "--name", "relay-worker"], env=client_env)
    c_receipt = json.loads(c_res.stdout.strip())
    assert c_receipt["status"] == "paired"
    assert c_receipt["name"] == "relay-worker"
    assert c_receipt["relay_url"] == relay_url

    # Worker finishes pairing
    final_line = pair_proc.stdout.readline()
    pair_proc.wait(timeout=10)
    assert pair_proc.returncode == 0, f"worker pair failed: {pair_proc.stderr.read()}"
    w_receipt = json.loads(final_line)
    assert w_receipt["status"] == "paired"

    # Verify 0600 permissions on state files
    check_mode_0600(worker_home / "identity.json")
    check_mode_0600(worker_home / "authorized_peers.json")
    check_mode_0600(client_home / "identity.json")
    check_mode_0600(client_home / "targets.json")

    # Start relay-only worker-serve (--bind none)
    worker_proc, w_ready = start_daemon(
        ["worker-serve", "--bind", "none", "--relay", relay_url, "--slots", "2"],
        env=worker_env,
        procs=procs,
    )
    assert w_ready["status"] == "listening"
    assert w_ready["bind"] == "none"
    assert w_ready["port"] == 0
    assert w_ready["relay"] == relay_url

    # Give poller a moment to attach to relay
    time.sleep(0.3)

    # Client lists targets -> online via relay
    t_res = run_cli(["targets"], env=client_env)
    targets = json.loads(t_res.stdout)
    assert len(targets) == 1
    assert targets[0]["name"] == "relay-worker"
    assert targets[0]["online"] is True
    assert targets[0]["transport"] == "relay"
    assert "codex" in targets[0]["runners"]
    print("  OK (paired & online over blind relay)")

    print("[4/7] Full E2EE job over blind relay: git bundle, --verify + warm repair, artifacts, wait --brief...")
    repo_dir = tmp / "sample-repo"
    base_sha = init_sample_repo(repo_dir)
    prompt_file = tmp / "prompt.txt"
    prompt_file.write_text("Implement feature.txt and make verify pass.\n", encoding="utf-8")

    launch_res = run_cli(
        [
            "launch",
            "--job-id", "relay-job-1",
            "--repo", str(repo_dir),
            "--new-worktree",
            "--prompt-file", str(prompt_file),
            "--target", "tag:gpu",
            "--runner", "codex",
            "--verify", "git grep -q v2 -- feature.txt",
            "--verify-retries", "1",
            "--return-to", "wait",
        ],
        env=client_env,
    )
    receipt = json.loads(launch_res.stdout)
    assert receipt["status"] == "dispatched"
    assert receipt["target"] == "relay-worker"
    assert receipt["created_worktree"] is True
    job_dir = Path(receipt["job_dir"])
    worktree = Path(receipt["worktree"])

    wait_res = run_cli(["wait", "--brief", str(job_dir)], env=client_env, timeout=90)
    brief = json.loads(wait_res.stdout)
    assert brief["job_id"] == "relay-job-1"
    assert brief["exit_code"] == 0, f"Expected exit_code 0, got {brief}"
    assert brief["verify_status"] == "passed", f"Expected verify passed, got {brief}"
    assert brief["verify_attempts"] == 1, f"Expected 1 repair attempt, got {brief}"
    assert brief["commits"] == 2, f"Expected 2 commits (v1 + v2), got {brief}"
    assert brief["dirty"] is False
    assert brief["target"] == "relay-worker"
    assert brief["head_sha"] != base_sha

    # Verify local worktree received the commits from remote changes.bundle!
    local_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=worktree, text=True).strip()
    assert local_head == brief["head_sha"]
    assert (worktree / "feature.txt").read_text(encoding="utf-8").strip() == "v2"

    # Verify artifacts & callback receipt
    assert (job_dir / "changes.bundle").exists()
    assert (job_dir / "changes.diff").exists()
    assert (job_dir / "verify.log").exists()
    assert (job_dir / "last_message.txt").exists()
    assert "[wait] collected" in (job_dir / "callback.log").read_text(encoding="utf-8")

    # Verify remote worktree cleaned up (eventual check because result.json is persisted before DELETE)
    cleanup_deadline = time.time() + 5.0
    while time.time() < cleanup_deadline:
        if (
            not (worker_home / "worker" / "worktrees" / "relay-job-1").exists()
            and not (worker_home / "worker" / "runs" / "relay-job-1").exists()
        ):
            break
        time.sleep(0.05)
    assert not (worker_home / "worker" / "worktrees" / "relay-job-1").exists()
    assert not (worker_home / "worker" / "runs" / "relay-job-1").exists()

    stop_proc(worker_proc)
    print("  OK (full E2EE relay job + warm repair + bundle fetch verified)")
    return client_env, fake_bin, repo_dir


def test_5_lan_pair_failover_cancel_and_private_guard(tmp: Path, relay_url: str, client_env: dict, fake_bin: Path, repo_dir: Path, procs):
    print("[5/7] LAN-first pairing, private IP guard, live cancel over E2EE, LAN->Relay failover, target remove...")
    worker2_home = tmp / "worker-lan-home"
    worker2_env = {
        "ODDJOB_HOME": str(worker2_home),
        "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
    }

    # Private network guard MUST refuse public / wildcard bind
    for bad_bind in ["8.8.8.8:47621", "0.0.0.0:47621", "[::]:47621"]:
        bad = run_cli(["worker-serve", "--bind", bad_bind], env=worker2_env, check=False)
        assert bad.returncode != 0, f"worker-serve should have rejected {bad_bind}"

    # Start worker2 with BOTH LAN (127.0.0.1:0) and Relay
    w2_proc, w2_ready = start_daemon(
        ["worker-serve", "--bind", "127.0.0.1:0", "--relay", relay_url, "--slots", "2"],
        env=worker2_env,
        procs=procs,
    )
    lan_port = w2_ready["port"]
    assert lan_port > 0

    # Pair while worker-serve is ALREADY running on lan_port (uses shared pair_slots/)
    pair_proc, waiting = start_daemon(
        ["worker", "pair", "--bind", f"127.0.0.1:{lan_port}", "--relay", relay_url, "--ttl", "60"],
        env=worker2_env,
        procs=procs,
    )
    pair_code = waiting["pair_code"]

    c_res = run_cli(["pair", pair_code, "--name", "lan-worker", "--tags", "lan,fast"], env=client_env)
    c_receipt = json.loads(c_res.stdout)
    assert c_receipt["status"] == "paired"
    assert f"http://127.0.0.1:{lan_port}" in c_receipt["lan_urls"]

    pair_proc.stdout.readline()
    pair_proc.wait(timeout=10)
    assert pair_proc.returncode == 0

    # Targets should prefer LAN transport!
    t_res = run_cli(["targets"], env=client_env)
    rows = {r["name"]: r for r in json.loads(t_res.stdout)}
    assert rows["lan-worker"]["online"] is True
    assert rows["lan-worker"]["transport"] == "lan"

    # Launch long-running job & cancel it live
    sleep_prompt = tmp / "sleep_prompt.txt"
    sleep_prompt.write_text("SLEEP_FOREVER\n", encoding="utf-8")
    l_res = run_cli(
        [
            "launch",
            "--job-id", "cancel-job-1",
            "--repo", str(repo_dir),
            "--new-worktree",
            "--prompt-file", str(sleep_prompt),
            "--target", "lan-worker",
            "--runner", "codex",
            "--return-to", "wait",
        ],
        env=client_env,
    )
    l_rec = json.loads(l_res.stdout)
    job_dir = Path(l_rec["job_dir"])

    # Wait until remote_state.json exists so job is live on worker
    deadline = time.time() + 15
    while not (job_dir / "remote_state.json").exists() and time.time() < deadline:
        time.sleep(0.1)
    assert (job_dir / "remote_state.json").exists(), "remote_state.json did not appear"

    st_res = run_cli(["status", str(job_dir)], env=client_env)
    st_obj = json.loads(st_res.stdout)
    assert st_obj["status"] == "running"

    cancel_res = run_cli(["cancel", str(job_dir)], env=client_env)
    cancel_obj = json.loads(cancel_res.stdout)
    assert cancel_obj["state"] == "cancelled"

    wait_res = run_cli(["wait", "--brief", str(job_dir)], env=client_env, timeout=30)
    brief = json.loads(wait_res.stdout)
    assert brief["exit_code"] == 130, f"Expected exit_code 130 after cancel, got {brief}"

    # LAN -> Relay failover test: mutate lan_urls in targets.json to dead port, keep relay_url live
    targets_path = Path(client_env["ODDJOB_HOME"]) / "targets.json"
    tdata = json.loads(targets_path.read_text(encoding="utf-8"))
    tdata["targets"]["lan-worker"]["lan_urls"] = ["http://127.0.0.1:1"]
    targets_path.write_text(json.dumps(tdata, indent=2), encoding="utf-8")

    t_res2 = run_cli(["targets"], env=client_env)
    rows2 = {r["name"]: r for r in json.loads(t_res2.stdout)}
    assert rows2["lan-worker"]["online"] is True, f"Failover to relay failed: {rows2['lan-worker']}"
    assert rows2["lan-worker"]["transport"] == "relay"

    # target remove
    rm_res = run_cli(["target", "remove", "lan-worker"], env=client_env)
    assert json.loads(rm_res.stdout)["status"] == "removed"
    tdata_after = json.loads(targets_path.read_text(encoding="utf-8"))
    assert "lan-worker" not in tdata_after["targets"]

    stop_proc(w2_proc)

    # Standalone LAN-only pairing (temporary HTTP listener started by `worker pair --bind 127.0.0.1:0`)
    worker3_home = tmp / "worker-temp-lan-home"
    pair3_proc, waiting3 = start_daemon(
        ["worker", "pair", "--bind", "127.0.0.1:0", "--ttl", "60"],
        env={"ODDJOB_HOME": str(worker3_home)},
        procs=procs,
    )
    assert waiting3["status"] == "waiting"
    c3 = json.loads(
        run_cli(["target", "pair", waiting3["pair_code"], "--name", "temp-lan"], env=client_env).stdout
    )
    assert c3["status"] == "paired"
    assert len(c3["lan_urls"]) == 1 and c3["lan_urls"][0].startswith("http://127.0.0.1:")
    assert c3["relay_url"] == ""
    w3_final = json.loads(pair3_proc.stdout.readline())
    pair3_proc.wait(timeout=10)
    assert pair3_proc.returncode == 0 and w3_final["status"] == "paired"
    run_cli(["target", "remove", "temp-lan"], env=client_env)
    print("  OK")


def test_6_legacy_bearer_compat(tmp: Path, procs):
    print("[6/7] Legacy Bearer --token-file compatibility...")
    home = tmp / "legacy-worker-home"
    key_file = tmp / "worker.key"
    secret = "super-secret-legacy-token-1234567890"
    key_file.write_text(secret + "\n", encoding="utf-8")

    proc, ready = start_daemon(
        ["worker-serve", "--bind", "127.0.0.1:0", "--token-file", str(key_file)],
        env={"ODDJOB_HOME": str(home)},
        procs=procs,
    )
    base = f"http://127.0.0.1:{ready['port']}"

    st, _, _ = http_req(f"{base}/v1/ping")
    assert st == 401
    st, _, _ = http_req(f"{base}/v1/ping", headers={"Authorization": "Bearer wrong-token"})
    assert st == 401
    st, _, body = http_req(f"{base}/v1/ping", headers={"Authorization": f"Bearer {secret}"})
    assert st == 200
    assert json.loads(body)["ok"] is True

    stop_proc(proc)
    print("  OK")


def test_7_service_install_and_win_helpers(tmp: Path):
    print("[7/7] Worker install/status/uninstall dry-run & Windows helper unit checks...")
    svc_home = tmp / "svc-home"
    env = {"ODDJOB_HOME": str(svc_home)}

    ins = json.loads(
        run_cli(
            ["worker", "install", "--bind", "private:47621", "--relay", "https://relay.example.com", "--slots", "4", "--tags", "win,gpu", "--dry-run"],
            env=env,
        ).stdout
    )
    assert ins["status"] == "configured_dry_run"
    assert ins["config"]["slots"] == 4
    assert ins["config"]["tags"] == ["win", "gpu"]
    assert (svc_home / "worker_config.json").exists()

    st = json.loads(run_cli(["worker", "status"], env=env).stdout)
    assert st["device_id"] == ins["device_id"]
    assert st["config"]["relay_url"] == "https://relay.example.com"

    un = json.loads(run_cli(["worker", "uninstall", "--dry-run"], env=env).stdout)
    assert un["status"] == "uninstalled_dry_run"

    # Windows helpers selftest
    win = json.loads(run_cli(["--selftest-win-helpers"]).stdout)
    assert win["ok"] is True
    assert win["foundCodex"] == "C:\\Users\\alice\\AppData\\Roaming\\npm\\codex.cmd"
    assert win["foundGit"] == "C:\\Program Files\\Git\\cmd\\git.exe"
    assert win["foundClaude"] == "C:\\Users\\alice\\.local\\bin\\claude.bat"
    assert win["cmdSpawn"]["command"].lower().endswith("cmd.exe")
    assert win["cmdSpawn"]["args"][:3] == ["/d", "/s", "/c"]
    assert win["cmdSpawn"]["options"]["windowsVerbatimArguments"] is True
    assert win["exeSpawn"]["command"] == "C:\\Program Files\\Git\\cmd\\git.exe"
    assert win["killWin"] == {"kind": "taskkill", "command": "taskkill", "args": ["/PID", "4321", "/T", "/F"]}
    assert win["killPosix"]["kind"] == "posix-pgroup"
    assert win["killPosix"]["pgid"] == -4321
    assert win["verifyWin"]["command"].lower().endswith("cmd.exe")
    assert win["verifyPosix"]["command"] == "/bin/sh"
    assert "CODEX_THREAD_ID" not in win["strippedWinEnv"]
    assert "CLAUDECODE" not in win["strippedWinEnv"]
    assert "OPENCODE_SESSION_ID" not in win["strippedWinEnv"]
    assert "ANTIGRAVITY_CONVERSATION_ID" not in win["strippedWinEnv"]
    assert win["strippedWinEnv"]["NORMAL_VAR"] == "keep-me"
    assert win["winStateRoot"] == "C:\\Users\\alice\\AppData\\Local\\Oddjob"
    assert win["winSvc"]["kind"] == "schtasks"
    assert "/TN" in win["winSvc"]["installArgs"] and "OddjobWorker" in win["winSvc"]["installArgs"]
    assert any("wscript.exe" in a and "run-worker.vbs" in a for a in win["winSvc"]["installArgs"]), win["winSvc"]
    assert "--state-root" in win["winSvc"]["vbsContent"] and "--log-file" in win["winSvc"]["vbsContent"], win["winSvc"]
    print("  OK")


def test_8_audit_regressions(tmp: Path, relay_url: str, fake_bin: Path, repo_dir: Path, procs):
    print("[8/8] Audit regressions (P0-1 conflict guard, P0-2/P1-11 untracked+raw patch, P1-4 Unicode ID, P1-8 corrupt identity, P2-1/5/6/7/8/9/10)...")
    # 8a. Unit checks via Node ESM: P1-8, P2-1, P2-7, P2-8, P2-10
    unit_script = f"""
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import * as oj from {json.dumps(PORTABLE.as_uri())};

// P1-8: Corrupt identity.json must throw without overwriting
const badIdDir = {json.dumps(str(tmp / 'bad-id'))};
fs.mkdirSync(badIdDir, {{ recursive: true }});
const badIdPath = path.join(badIdDir, 'identity.json');
fs.writeFileSync(badIdPath, '{{truncated');
assert.throws(() => oj.loadOrCreateIdentity(badIdDir), /Corrupted identity\\.json/);
assert.equal(fs.readFileSync(badIdPath, 'utf8'), '{{truncated');

// P2-1: Pre-aborted AbortSignal must reject cleanly (no uncaught error)
const ac = new AbortController();
ac.abort();
await assert.rejects(() => oj.httpRequest('http://127.0.0.1:1/test', {{ signal: ac.signal }}), /aborted/);

// P2-8: Claude runner must pass prompt via stdin (-p without CLI prompt text)
const claudeBuilt = oj.buildRunnerArgs('claude', {{ worktree: '/tmp', model: '', effort: '', extra_dirs: [] }}, {{
  jobDir: '/tmp/job',
  promptText: 'Explain %TEMP% literally',
  promptFile: '/tmp/job/prompt.txt',
  outputPath: '/tmp/job/last.txt',
}});
assert.equal(claudeBuilt.stdinPath, '/tmp/job/prompt.txt');
assert(!claudeBuilt.args.includes('Explain %TEMP% literally'), 'Claude prompt must not be on CLI');

// P2-10: ensureDirSecure must preserve existing directory permissions
if (process.platform !== 'win32') {{
  const sharedDir = {json.dumps(str(tmp / 'shared-dir'))};
  fs.mkdirSync(sharedDir, {{ mode: 0o755 }});
  fs.chmodSync(sharedDir, 0o755);
  oj.ensureDirSecure(sharedDir);
  assert.equal(fs.statSync(sharedDir).mode & 0o777, 0o755);
}}
console.log('AUDIT_UNIT_OK');
"""
    u_res = subprocess.run(["node", "--input-type=module", "-e", unit_script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    assert "AUDIT_UNIT_OK" in u_res.stdout

    # 8b. P2-6: worker install --bind private:47621 --relay ... followed by worker pair --relay ... preserves LAN URLs
    p26_home = tmp / "p26-worker"
    p26_client = tmp / "p26-client"
    run_cli(["worker", "install", "--bind", "127.0.0.1:47629", "--relay", relay_url, "--dry-run"], env={"ODDJOB_HOME": str(p26_home)})
    p26_proc, p26_wait = start_daemon(["worker", "pair", "--relay", relay_url, "--ttl", "60"], env={"ODDJOB_HOME": str(p26_home)}, procs=procs)
    p26_c = json.loads(run_cli(["target", "pair", p26_wait["pair_code"], "--name", "p26-box"], env={"ODDJOB_HOME": str(p26_client)}).stdout)
    assert "http://127.0.0.1:47629" in p26_c["lan_urls"], f"Expected saved bind LAN URL, got {p26_c}"
    p26_proc.wait(timeout=10)

    # 8c. P0-1 (local dirty conflict protection) + P0-2/P1-11 (untracked non-UTF-8 file preserved) + P2-9 (custom --jobs-dir lookup by ID)
    w_home = tmp / "reg-worker"
    c_home = tmp / "reg-client"
    w_env = {"ODDJOB_HOME": str(w_home), "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"}
    c_env = {"ODDJOB_HOME": str(c_home)}

    w_proc, w_ready = start_daemon(["worker-serve", "--bind", "127.0.0.1:0", "--slots", "2"], env=w_env, procs=procs)
    w_port = w_ready["port"]
    p_proc, p_wait = start_daemon(["worker", "pair", "--bind", f"127.0.0.1:{w_port}", "--ttl", "60"], env=w_env, procs=procs)
    run_cli(["target", "pair", p_wait["pair_code"], "--name", "reg-box"], env=c_env)
    p_proc.wait(timeout=10)

    # Untracked Latin-1 file test (P0-2 + P1-11)
    prompt_u = tmp / "prompt-untracked.txt"
    prompt_u.write_text("UNTRACKED_LATIN1\n", encoding="utf-8")
    custom_jobs_dir = tmp / "custom-jobs"
    custom_jobs_dir.mkdir(mode=0o755)
    if os.name == "posix":
        os.chmod(custom_jobs_dir, 0o755)
    l_u = json.loads(run_cli([
        "launch", "--job-id", "reg-untracked-1", "--repo", str(repo_dir), "--new-worktree",
        "--prompt-file", str(prompt_u), "--target", "reg-box", "--runner", "codex",
        "--jobs-dir", str(custom_jobs_dir), "--return-to", "wait",
    ], env=c_env).stdout)
    # P2-10: custom --jobs-dir permissions must not be clobbered to 0700
    if os.name == "posix":
        assert stat.S_IMODE(custom_jobs_dir.stat().st_mode) == 0o755
    # P2-9: wait & status by bare job ID (resolved through registry)
    w_u = json.loads(run_cli(["wait", "--brief", "reg-untracked-1"], env=c_env).stdout)
    assert w_u["exit_code"] == 0, w_u
    patch_file = Path(l_u["job_dir"]) / "uncommitted.patch"
    assert patch_file.is_file(), "Missing uncommitted.patch for untracked worker file!"
    patch_bytes = patch_file.read_bytes()
    assert b"untracked_notes.txt" in patch_bytes and b"caf\xe9 untracked" in patch_bytes, patch_bytes
    assert b"\xef\xbf\xbd" not in patch_bytes, "Non-UTF-8 byte corrupted to U+FFFD!"

    # P0-1: Local edit in worktree during remote job must NOT be destroyed by git reset --hard
    prompt_c = tmp / "prompt-conflict.txt"
    prompt_c.write_text("SIMPLE_COMMIT\n", encoding="utf-8")
    conflict_wt = tmp / "conflict-wt"
    subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", str(conflict_wt), "-b", "exp/reg-conflict-1"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Dirty local file BEFORE launching (or while running) so integration sees dirty tree
    local_file = conflict_wt / "README.md"
    local_file.write_text("# Locally Edited - Must Survive!\n", encoding="utf-8")
    l_c = json.loads(run_cli([
        "launch", "--job-id", "reg-conflict-1", "--repo", str(repo_dir), "--worktree", str(conflict_wt),
        "--prompt-file", str(prompt_c), "--target", "reg-box", "--runner", "codex", "--return-to", "wait",
    ], env=c_env).stdout)
    w_c = json.loads(run_cli(["wait", "--brief", l_c["job_dir"]], env=c_env, check=False).stdout)
    assert local_file.read_text(encoding="utf-8") == "# Locally Edited - Must Survive!\n", "Local edits were destroyed!"
    res_c = json.loads((Path(l_c["job_dir"]) / "result.json").read_text(encoding="utf-8"))
    assert res_c.get("integration_conflict") is True and res_c["exit_code"] == 1, res_c
    assert (Path(l_c["job_dir"]) / "changes.bundle").is_file(), "changes.bundle must be preserved on conflict!"
    subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(conflict_wt)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "branch", "-D", "exp/reg-conflict-1"], check=True)

    stop_proc(w_proc)

    # 8d. Optional Swift interop check when Swift CLI path is passed as argv[1] (P1-4 Unicode job ID + P2-5 pair_slots seconds)
    if len(sys.argv) > 1 and Path(sys.argv[1]).is_file():
        swift_cli = sys.argv[1]
        sw_home = tmp / "swift-worker"
        sw_env = os.environ.copy()
        sw_env["ODDJOB_HOME"] = str(sw_home)
        sw_env["PATH"] = f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"
        sw_proc = subprocess.Popen(
            [swift_cli, "worker-serve", "--bind", "127.0.0.1:0", "--slots", "2"],
            env=sw_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        procs.append(sw_proc)
        sw_ready = json.loads(sw_proc.stdout.readline())
        sw_port = sw_ready["port"]
        # Pair using portable worker pair against Swift worker-serve via shared pair_slots (tests P2-5 seconds unit!)
        sp_proc, sp_wait = start_daemon(
            ["worker", "pair", "--bind", f"127.0.0.1:{sw_port}", "--ttl", "60"],
            env={"ODDJOB_HOME": str(sw_home)}, procs=procs,
        )
        run_cli(["target", "pair", sp_wait["pair_code"], "--name", "swift-box"], env=c_env)
        sp_proc.wait(timeout=10)

        # P1-4: Dispatch Unicode job ID from portable Node client to Swift worker!
        l_uni = json.loads(run_cli([
            "launch", "--job-id", "测试-unicode-1", "--repo", str(repo_dir), "--new-worktree",
            "--prompt-file", str(prompt_c), "--target", "swift-box", "--runner", "codex", "--return-to", "wait",
        ], env=c_env).stdout)
        w_uni = json.loads(run_cli(["wait", "--brief", l_uni["job_dir"]], env=c_env).stdout)
        assert w_uni["exit_code"] == 0, f"Unicode job ID Node->Swift failed: {w_uni}"
        assert (Path(l_uni["worktree"]) / "remote_change.txt").read_text(encoding="utf-8").strip() == "remote commit"
        stop_proc(sw_proc)

    print("  OK")


def test_9_windows_real_machine_adaptations(tmp: Path, repo_dir: Path, procs):
    print("[9/9] Windows real-machine adaptations (npm .cmd unwrap, Git Bash verify, autocrlf=false, WSL IPv4 ordering, defaults)...")
    script = f"""
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import * as oj from {json.dumps(PORTABLE.as_uri())};

const winFiles = new Map([
  ['C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\npm\\\\codex.cmd',
   '@ECHO off\\r\\n"%_prog%"  "%dp0%\\\\node_modules\\\\@openai\\\\codex\\\\bin\\\\codex.js" %*\\r\\n'],
  ['C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\npm\\\\node_modules\\\\@openai\\\\codex\\\\bin\\\\codex.js', '// codex'],
  ['C:\\\\Program Files\\\\nodejs\\\\node.exe', 'MZ'],
  ['C:\\\\Program Files\\\\Git\\\\cmd\\\\git.exe', 'MZ'],
  ['C:\\\\Program Files\\\\Git\\\\bin\\\\bash.exe', 'MZ'],
]);
const winEnv = {{
  PATH: 'C:\\\\Program Files\\\\nodejs;C:\\\\Windows\\\\System32',
  PATHEXT: '.COM;.EXE;.BAT;.CMD',
  ProgramFiles: 'C:\\\\Program Files',
  APPDATA: 'C:\\\\Users\\\\alice\\\\AppData\\\\Roaming',
  LOCALAPPDATA: 'C:\\\\Users\\\\alice\\\\AppData\\\\Local',
}};
const existsFn = (p) => winFiles.has(p);
const readFileFn = (p) => winFiles.get(p);

const notifyArg = 'notify=["C:\\\\\\\\Program Files\\\\\\\\nodejs\\\\\\\\node.exe","C:\\\\\\\\oddjob.mjs","codex-notify","C:\\\\\\\\job"]';
const spec = oj.buildSpawnSpec(
  'C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\npm\\\\codex.cmd',
  ['exec', '-c', notifyArg, '-c', 'model_reasoning_effort="high"', '-p', 'line1\\n%TEMP%\\nline2'],
  {{ platform: 'win32', env: winEnv, homeDir: 'C:\\\\Users\\\\alice', existsFn, readFileFn }}
);
assert.equal(spec.command, 'C:\\\\Program Files\\\\nodejs\\\\node.exe');
assert.equal(spec.args[0], 'C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\npm\\\\node_modules\\\\@openai\\\\codex\\\\bin\\\\codex.js');
assert.equal(spec.args[3], notifyArg);
assert.equal(spec.args[5], 'model_reasoning_effort="high"');
assert.equal(spec.args[7], 'line1\\n%TEMP%\\nline2');
assert.equal(spec.options.windowsHide, true);
assert(!spec.options.windowsVerbatimArguments);

assert.equal(
  oj.findExecutable('git', {{ platform: 'win32', env: winEnv, homeDir: 'C:\\\\Users\\\\alice', existsFn }}),
  'C:\\\\Program Files\\\\Git\\\\cmd\\\\git.exe'
);

const shSpec = oj.buildVerifySpawnSpec('./Tools/verify.sh', {{
  platform: 'win32', env: winEnv, homeDir: 'C:\\\\Users\\\\alice', existsFn
}});
assert.equal(shSpec.command, 'C:\\\\Program Files\\\\Git\\\\bin\\\\bash.exe');
assert.deepEqual(shSpec.args, ['-lc', './Tools/verify.sh']);
const npmSpec = oj.buildVerifySpawnSpec('npm test', {{
  platform: 'win32', env: winEnv, homeDir: 'C:\\\\Users\\\\alice', existsFn
}});
assert(npmSpec.command.toLowerCase().endsWith('cmd.exe'));

const ordered = oj.discoverPrivateIPv4s({{
  interfaces: {{
    'vEthernet (WSL)': [{{ family: 'IPv4', internal: false, address: '172.24.16.1' }}],
    'vEthernet (Default Switch)': [{{ family: 'IPv4', internal: false, address: '172.28.0.1' }}],
    'Ethernet': [{{ family: 'IPv4', internal: false, address: '192.168.0.55' }}],
    'Tailscale': [{{ family: 'IPv4', internal: false, address: '100.88.1.2' }}],
  }},
}});
assert.equal(ordered[0], '192.168.0.55', JSON.stringify(ordered));
assert.equal(ordered[ordered.length - 1].startsWith('172.'), true, JSON.stringify(ordered));

const fakeHome = {json.dumps(str(tmp / 'win-defaults-home'))};
fs.mkdirSync(path.join(fakeHome, '.codex'), {{ recursive: true }});
fs.mkdirSync(path.join(fakeHome, '.claude'), {{ recursive: true }});
fs.mkdirSync(path.join(fakeHome, '.kimi-code'), {{ recursive: true }});
fs.writeFileSync(path.join(fakeHome, '.codex', 'config.toml'), 'model = "gpt-win-codex"\\nmodel_reasoning_effort = "high"\\n\\n[profiles.x]\\nmodel = "ignored"\\n');
fs.writeFileSync(path.join(fakeHome, '.claude', 'settings.json'), JSON.stringify({{ model: 'claude-win', effortLevel: 'max' }}));
fs.writeFileSync(path.join(fakeHome, '.kimi-code', 'config.toml'), 'default_model = "kimi-win"\\n[other]\\ndefault_model = "ignored"\\n');
assert.deepEqual(oj.resolveClientDefaults('codex', {{ homeDir: fakeHome, env: {{}} }}), {{ model: 'gpt-win-codex', effort: 'high' }});
assert.deepEqual(oj.resolveClientDefaults('claude', {{ homeDir: fakeHome, env: {{}} }}), {{ model: 'claude-win', effort: 'max' }});
assert.deepEqual(oj.resolveClientDefaults('kimi', {{ homeDir: fakeHome, env: {{}} }}), {{ model: 'kimi-win', effort: '' }});
console.log('WIN_ADAPT_UNIT_OK');
"""
    subprocess.run(["node", "--input-type=module", "-e", script], check=True)

    bundle_file = tmp / "autocrlf-live.bundle"
    subprocess.run(["git", "-C", str(repo_dir), "bundle", "create", str(bundle_file), "HEAD"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    eng_script = f"""
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {{ execFileSync }} from 'node:child_process';
import * as oj from {json.dumps(PORTABLE.as_uri())};
const engRoot = {json.dumps(str(tmp / 'autocrlf-live-root'))};
const engState = {json.dumps(str(tmp / 'autocrlf-live-state'))};
const engine = new oj.WorkerEngine({{ root: engRoot, stateRoot: engState }});
const res = await engine.handleUploadBundle('demo-repo', fs.readFileSync({json.dumps(str(bundle_file))}));
assert.equal(res.status, 200);
const val = execFileSync('git', ['-C', path.join(engRoot, 'repos', 'demo-repo.git'), 'config', '--get', 'core.autocrlf'], {{ encoding: 'utf8' }}).trim();
assert.equal(val, 'false');
console.log('AUTOCRLF_OK');
"""
    subprocess.run(["node", "--input-type=module", "-e", eng_script], check=True)
    print("  OK")


def test_10_agent_friendly_self_hosted_relay(tmp: Path, procs):
    print("[10/10] Agent-friendly self-hosted relay (cloudflared supervision + SIGTERM cleanup, Cloudflare Worker DO export, target set-relay)...")
    # 10a. Mock cloudflared child supervision & SIGTERM cleanup (Node portable + optional Swift CLI)
    mock_bin = tmp / "mock-cf-bin"
    mock_bin.mkdir(parents=True, exist_ok=True)
    cf_pid_file = tmp / "mock-cf.pid"
    mock_cf = mock_bin / "cloudflared"
    mock_cf.write_text(
        f"#!/bin/sh\necho $$ > {shlex.quote(str(cf_pid_file))}\n"
        f"echo 'INF +--------------------------------------------------------------------------------------------+' >&2\n"
        f"echo 'INF |  Your quick Tunnel has been created! Visit it at:                                          |' >&2\n"
        f"echo 'INF |  https://unit-test-tunnel.trycloudflare.com                                                |' >&2\n"
        f"sleep 60\n",
        encoding="utf-8",
    )
    os.chmod(mock_cf, 0o755)

    def verify_tunnel_lifecycle(cmd_args, home_dir: Path):
        if cf_pid_file.exists():
            cf_pid_file.unlink()
        env = os.environ.copy()
        env["ODDJOB_HOME"] = str(home_dir)
        env["PATH"] = f"{mock_bin}{os.pathsep}{env.get('PATH', '')}"
        p = subprocess.Popen(cmd_args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        procs.append(p)
        ready_line = p.stdout.readline()
        ready = json.loads(ready_line)
        assert ready["status"] == "listening" and ready.get("tunnel") == "cloudflared", ready

        state_file = home_dir / "relay-state.json"
        deadline = time.time() + 10
        state_obj = None
        while time.time() < deadline:
            if state_file.is_file():
                try:
                    cand = json.loads(state_file.read_text(encoding="utf-8"))
                    if cand.get("public_url") == "https://unit-test-tunnel.trycloudflare.com":
                        state_obj = cand
                        break
                except Exception:
                    pass
            time.sleep(0.1)
        assert state_obj is not None, f"relay-state.json missing public_url: {state_file.read_text() if state_file.exists() else 'missing'}"
        cf_pid = int(cf_pid_file.read_text(encoding="utf-8").strip())
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=10)
        # Ensure mock cloudflared child was terminated cleanly (no orphan)
        dead_deadline = time.time() + 5
        alive = True
        while time.time() < dead_deadline:
            try:
                os.kill(cf_pid, 0)
                time.sleep(0.1)
            except OSError:
                alive = False
                break
        assert not alive, f"cloudflared child PID {cf_pid} survived SIGTERM!"
        assert not state_file.exists(), "relay-state.json should be cleaned up on SIGTERM"

    verify_tunnel_lifecycle(
        ["node", str(PORTABLE), "relay-serve", "--bind", "127.0.0.1:0", "--tunnel", "cloudflared"],
        tmp / "node-tunnel-home",
    )

    # Node relay install/status/uninstall dry-run
    dry_env = {"ODDJOB_HOME": str(tmp / "node-relay-dry")}
    ri = json.loads(run_cli(["relay", "install", "--bind", "127.0.0.1:47622", "--tunnel", "cloudflared", "--dry-run"], env=dry_env).stdout)
    assert ri["status"] == "configured_dry_run" and ri["tunnel"] == "cloudflared"
    rs = json.loads(run_cli(["relay", "status"], env=dry_env).stdout)
    assert rs["running"] is False
    ru = json.loads(run_cli(["relay", "uninstall", "--dry-run"], env=dry_env).stdout)
    assert ru["status"] == "uninstalled_dry_run"

    # 10b. Cloudflare Workers Free-Tier Durable Object export + real protocol execution test
    cf_dir = tmp / "cf-relay-node"
    exp = json.loads(run_cli(["relay", "export-cloudflare", "--dir", str(cf_dir), "--name", "test-oddjob-relay"]).stdout)
    assert exp["status"] == "exported"
    assert "new_sqlite_classes = [\"OddjobRelayDO\"]" in (cf_dir / "wrangler.toml").read_text(encoding="utf-8")
    cf_test_script = f"""
import assert from 'node:assert/strict';
import {{ OddjobRelayDO }} from {json.dumps((cf_dir / 'src' / 'index.mjs').as_uri())};
import * as oj from {json.dumps(PORTABLE.as_uri())};

const relay = new OddjobRelayDO({{}}, {{}});
const h = await relay.fetch(new Request('https://relay.test/v1/relay/health'));
assert.equal(h.status, 200);
assert.equal((await h.json()).ok, true);

// Pairing slot round-trip
const slotId = '0123456789abcdef01234567';
const p1 = await relay.fetch(new Request(`https://relay.test/v1/pair/slots/${{slotId}}/offer`, {{
  method: 'POST', body: JSON.stringify({{ sealed_offer: 'abc123', ttl_sec: 60 }})
}}));
assert.equal(p1.status, 200);
const g1 = await relay.fetch(new Request(`https://relay.test/v1/pair/slots/${{slotId}}/offer`));
assert.equal((await g1.json()).sealed_offer, 'abc123');
const p2 = await relay.fetch(new Request(`https://relay.test/v1/pair/slots/${{slotId}}/accept`, {{
  method: 'POST', body: JSON.stringify({{ sealed_accept: 'def456' }})
}}));
assert.equal(p2.status, 200);
const g2 = await relay.fetch(new Request(`https://relay.test/v1/pair/slots/${{slotId}}/accept`));
assert.equal((await g2.json()).sealed_accept, 'def456');

// Real OJE1 + Ed25519 poll auth round-trip
const alice = oj.loadOrCreateIdentity({json.dumps(str(tmp / 'cf-alice'))});
const bob = oj.loadOrCreateIdentity({json.dumps(str(tmp / 'cf-bob'))});
const reqId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const envBuf = oj.sealOJE1({{
  senderIdentity: alice,
  recipientDeviceId: bob.device_id,
  recipientEncPubRaw: oj.b64uDecode(bob.enc_pub),
  plaintextBuf: Buffer.from(JSON.stringify({{ op: 'ping' }})),
}});
const callProm = relay.fetch(new Request(`https://relay.test/v1/relay/call?to=${{bob.device_id}}&req=${{reqId}}&wait=5`, {{
  method: 'POST', body: envBuf
}}));
const badPoll = await relay.fetch(new Request(`https://relay.test/v1/relay/poll?device=${{bob.device_id}}&wait=0`, {{
  headers: {{ 'x-oddjob-poll-auth': 'v1.0.bad.bad' }}
}}));
assert.equal(badPoll.status, 401);
const goodPoll = await relay.fetch(new Request(`https://relay.test/v1/relay/poll?device=${{bob.device_id}}&wait=2`, {{
  headers: {{ 'x-oddjob-poll-auth': oj.buildPollAuthHeader(bob) }}
}}));
assert.equal(goodPoll.status, 200);
assert.equal(goodPoll.headers.get('x-oddjob-req-id'), reqId);
const polledBuf = Buffer.from(await goodPoll.arrayBuffer());
assert.deepEqual(polledBuf, envBuf);

const replyBuf = oj.sealOJE1({{
  senderIdentity: bob,
  recipientDeviceId: alice.device_id,
  recipientEncPubRaw: oj.b64uDecode(alice.enc_pub),
  plaintextBuf: Buffer.from(JSON.stringify({{ ok: true }})),
}});
const repRes = await relay.fetch(new Request(`https://relay.test/v1/relay/reply?req=${{reqId}}`, {{
  method: 'POST', body: replyBuf
}}));
assert.equal(repRes.status, 200);
const callRes = await callProm;
assert.equal(callRes.status, 200);
assert.deepEqual(Buffer.from(await callRes.arrayBuffer()), replyBuf);
console.log('CF_DO_RELAY_OK');
"""
    cf_run = subprocess.run(["node", "--input-type=module", "-e", cf_test_script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    assert "CF_DO_RELAY_OK" in cf_run.stdout

    # 10c. target set-relay preserves cryptographic keys (Node + Swift)
    sr_home = tmp / "set-relay-home"
    sr_home.mkdir(parents=True, exist_ok=True)
    (sr_home / "targets.json").write_text(json.dumps({
        "targets": {
            "win": {
                "url": "http://192.168.1.10:47621",
                "lan_urls": ["http://192.168.1.10:47621"],
                "relay_url": "https://old.trycloudflare.com",
                "device_id": "11111111111111111111111111111111",
                "sign_pub": "SIGNPUB_KEEP",
                "enc_pub": "ENCPUB_KEEP",
                "slots": 2,
                "tags": ["win32"],
            }
        }
    }), encoding="utf-8")
    sr_res = json.loads(run_cli(["target", "set-relay", "win", "https://new-node.trycloudflare.com/"], env={"ODDJOB_HOME": str(sr_home)}).stdout)
    assert sr_res["status"] == "updated" and sr_res["relay_url"] == "https://new-node.trycloudflare.com"
    t_after = json.loads((sr_home / "targets.json").read_text(encoding="utf-8"))["targets"]["win"]
    assert t_after["relay_url"] == "https://new-node.trycloudflare.com"
    assert t_after["sign_pub"] == "SIGNPUB_KEEP" and t_after["enc_pub"] == "ENCPUB_KEEP"

    if len(sys.argv) > 1 and Path(sys.argv[1]).is_file():
        swift_cli = sys.argv[1]
        verify_tunnel_lifecycle(
            [swift_cli, "relay-serve", "--bind", "127.0.0.1:0", "--tunnel", "cloudflared"],
            tmp / "swift-tunnel-home",
        )
        sw_cf_dir = tmp / "cf-relay-swift"
        sw_exp = json.loads(subprocess.run([swift_cli, "relay", "export-cloudflare", "--dir", str(sw_cf_dir)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True).stdout)
        assert sw_exp["status"] == "exported" and (sw_cf_dir / "src" / "index.mjs").is_file()
        subprocess.run(["node", "--check", str(sw_cf_dir / "src" / "index.mjs")], check=True)
        sw_env = os.environ.copy()
        sw_env["ODDJOB_HOME"] = str(sr_home)
        sw_sr = json.loads(subprocess.run([swift_cli, "target", "set-relay", "win", "https://new-swift.trycloudflare.com"], env=sw_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True).stdout)
        assert sw_sr["status"] == "updated" and sw_sr["relay_url"] == "https://new-swift.trycloudflare.com"
        t_sw = json.loads((sr_home / "targets.json").read_text(encoding="utf-8"))["targets"]["win"]
        assert t_sw["relay_url"] == "https://new-swift.trycloudflare.com" and t_sw["sign_pub"] == "SIGNPUB_KEEP"

    print("  OK")


def main():
    procs = []
    tmp = Path(tempfile.mkdtemp(prefix="oddjob-portable-checks-"))
    try:
        test_1_crypto_and_wire_protocol(tmp)
        relay_proc, relay_url = test_2_blind_relay_security(procs)
        client_env, fake_bin, repo_dir = test_3_and_4_relay_pair_and_e2e_job(tmp, relay_url, procs)
        test_5_lan_pair_failover_cancel_and_private_guard(tmp, relay_url, client_env, fake_bin, repo_dir, procs)
        test_6_legacy_bearer_compat(tmp, procs)
        test_7_service_install_and_win_helpers(tmp)
        test_8_audit_regressions(tmp, relay_url, fake_bin, repo_dir, procs)
        test_9_windows_real_machine_adaptations(tmp, repo_dir, procs)
        test_10_agent_friendly_self_hosted_relay(tmp, procs)
        stop_proc(relay_proc)
        print("\nALL 10 PORTABLE CROSS-PLATFORM CHECKS PASSED!")
    finally:
        for p in reversed(procs):
            stop_proc(p)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
