"""Black-box checks using local, inert substitutes for external CLIs."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

PACKAGED_CLI = Path(sys.argv[1]).absolute()
STUB = '''#!/usr/bin/python3
import json, os, pathlib, subprocess, sys, time
root = pathlib.Path(__file__).resolve().parents[2]
tool = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
def value(flag):
    return args[args.index(flag) + 1]
if tool == "codex" and args[0] == "queue":
    assert "--resume" in args and "--last" not in args and "CODEX_THREAD_ID" not in os.environ
    thread = value("--thread")
    with (root / "queues").open("a") as f:
        print(json.dumps([thread, value("--message")]), file=f)
    if (root / "reject").exists():
        print("Unknown thread", file=sys.stderr)
        sys.exit(1)
    if not (root / "unknown").exists():
        print("Queued message test-id for thread " + thread + ".")
    if (root / "warning").exists():
        print("Warning: message was queued, but could not resume thread " + thread, file=sys.stderr)
    sys.exit()
if tool == "opencode" and args[0] == "api":
    assert args[:2] == ["api", "post"] and args[2] == "/api/session/ses_aw_test/synthetic"
    assert not any(k.startswith("OPENCODE") for k in os.environ)
    with (root / "posts").open("a") as output:
        print(json.dumps(json.loads(value("--data")), ensure_ascii=False), file=output)
    if (root / "delay").exists():
        time.sleep(1)
    if (root / "fail").exists():
        print("not delivered: rc=0", file=sys.stderr)
        sys.exit(2)
    print('{"ok":true}')
    sys.exit()
assert not any(k.startswith("OPENCODE") for k in os.environ)
assert not any(k.startswith("ANTIGRAVITY_") for k in os.environ)
assert all(k not in os.environ for k in ["CODEX_THREAD_ID","CODEX_SESSION_ID","CLAUDECODE","CLAUDE_CODE_ENTRYPOINT","CLAUDE_CODE_SESSION_ID","DSH_SESSION_ID","KIMI_CODE_SESSION_ID","AGY_CONVERSATION_ID"])
assert os.getcwd() == str(root / "sample repo") or pathlib.Path(os.getcwd()).parent in (
    root / "sample repo-worktrees",
    root / "remote-worker-root/worktrees",
    root / "portable-worker-root/worktrees",
    root / "swift-relay-worker-root/worktrees",
    root / "dual-worker-root/worktrees",
)
if tool not in ("codex", "agy"):
    (root / (tool + ".args")).write_text(json.dumps(args))
    if tool == "mcode":
        assert args[0] == "exec" and value("--input") == "-"
        assert pathlib.Path(value("--cwd")).samefile(os.getcwd())
        stdin_text = sys.stdin.read()
        if "--continue" in args:
            assert "自动验收命令未通过" in stdin_text
            (root / "mcode.repair_args").write_text(json.dumps(args))
            if (root / "fix_on_repair").exists():
                (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
            pathlib.Path(value("--output-last-message")).write_text("mcode repaired")
        else:
            assert stdin_text == "test-only prompt"
            pathlib.Path(value("--output-last-message")).write_text("mcode finished")
    else:
        if tool == "opencode":
            assert args[0] == "run" and args[-2] == "--"
            if "--continue" in args:
                assert "自动验收命令未通过" in args[-1]
                (root / "opencode.repair_args").write_text(json.dumps(args))
                if (root / "fix_on_repair").exists():
                    (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
                print("opencode repaired")
                sys.exit()
            assert args[-1] == "test-only prompt"
        elif tool == "claude":
            assert "--dangerously-skip-permissions" in args and value("--output-format") == "text"
            if "--continue" in args:
                assert "自动验收命令未通过" in value("-p")
                (root / "claude.repair_args").write_text(json.dumps(args))
                if (root / "fix_on_repair").exists():
                    (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
                print("claude repaired")
                sys.exit()
            assert value("-p") == "test-only prompt"
        elif tool == "dsh":
            assert value("--profile") == "headless" and value("--permission-mode") == "workspace-write"
            assert value("--approval-policy") == "never" and args[-1] == "-"
            stdin_text = sys.stdin.read()
            if "自动验收命令未通过" in stdin_text:
                (root / "dsh.repair_args").write_text(json.dumps(args))
                if (root / "fix_on_repair").exists():
                    (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
                print("dsh repaired")
                sys.exit()
            assert stdin_text == "test-only prompt"
        elif tool == "zcode":
            assert value("--mode") == "build" and pathlib.Path(value("--cwd")).samefile(os.getcwd())
            if "--continue" in args:
                assert "自动验收命令未通过" in value("--prompt")
                (root / "zcode.repair_args").write_text(json.dumps(args))
                if (root / "fix_on_repair").exists():
                    (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
                print("zcode repaired")
                sys.exit()
            assert value("--prompt") == "test-only prompt"
        else:
            assert tool == "kimi" and value("--output-format") == "text"
            if "-S" in args:
                assert value("-S") == "session_kimi_abc123"
                assert "自动验收命令未通过" in value("-p")
                (root / "kimi.repair_args").write_text(json.dumps(args))
                if (root / "fix_on_repair").exists():
                    (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
                print("kimi repaired")
                sys.exit()
            if "--continue" in args:
                assert "自动验收命令未通过" in value("-p")
                (root / "kimi.continue_repair_args").write_text(json.dumps(args))
                if (root / "fix_on_repair").exists():
                    (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
                print("kimi continued")
                sys.exit()
            assert value("-p") == "test-only prompt"
            if not (root / "kimi_no_stderr_sid").exists():
                print("To resume run: kimi -r session_kimi_abc123", file=sys.stderr)
        print(tool + " finished")
    sys.exit()
job = pathlib.Path(value("-o" if tool == "codex" else "--log-file")).parent
if tool == "codex" and len(args) >= 2 and args[0] == "exec" and args[1] == "resume":
    assert "-C" not in args and "--add-dir" not in args and "--json" not in args
    assert args[-2] == "13d3fdc8-9729-497b-92f5-0000000000aa" and args[-1] == "-"
    assert "自动验收命令未通过" in sys.stdin.read()
    (job / "resume_args.json").write_text(json.dumps(args))
    if (root / "fix_on_repair").exists():
        (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
    pathlib.Path(value("-o")).write_text("Codex repaired")
    sys.exit(0)
if tool == "agy" and "--continue" in args:
    assert "自动验收命令未通过" in value("-p")
    (root / "agy.repair_args").write_text(json.dumps(args))
    if (root / "fix_on_repair").exists():
        (pathlib.Path(os.getcwd()) / "verify_ok.flag").write_text("fixed\\n")
    print("AGY repaired")
    sys.exit(0)
(job / "arguments.json").write_text(json.dumps(args))
if tool == "codex":
    assert "--json" not in args
    assert sys.stdin.read() == "test-only prompt"
    notify = json.loads(next(a for a in args if a.startswith("notify=")).split("=", 1)[1])
    subprocess.run(notify + ['{"type":"agent-turn-complete","thread-id":"13d3fdc8-9729-497b-92f5-0000000000aa"}'], check=True)
    msg = ("Codex finished " + ("x" * 2400)) if (root / "long_msg").exists() else "Codex finished"
    if (root / "make_file_commit").exists():
        (pathlib.Path(os.getcwd()) / "committed.txt").write_text("from-remote\\n")
        subprocess.run(["/usr/bin/git", "add", "committed.txt"], cwd=os.getcwd(), check=True)
        subprocess.run(["/usr/bin/git", "-c", "user.name=Check", "-c", "user.email=check@example.invalid",
                        "commit", "-qm", "remote codex change"], cwd=os.getcwd(), check=True)
    pathlib.Path(value("-o")).write_text(msg)
else:
    assert tool == "agy" and value("-p") == "test-only prompt"
    print("AGY finished")
if (root / "spawn_grandchild").exists():
    pid1 = os.fork()
    if pid1 == 0:
        pid2 = os.fork()
        if pid2 == 0:
            (root / "grandchild.pid").write_text(str(os.getpid()))
            os.execv("/bin/sleep", ["/bin/sleep", "60"])
        os._exit(0)
    os.waitpid(pid1, 0)
while (root / "hold").exists():
    time.sleep(.03)
sys.exit(3 if (root / "exit3").exists() else 0)
'''


def setup(root):
    tools = root / ".local/bin"
    tools.mkdir(parents=True)
    for tool in ["codex", "claude", "dsh", "agy", "opencode", "kimi", "mcode", "zcode"]:
        path = tools / tool
        path.write_text(STUB)
        path.chmod(0o755)
    repo = root / "sample repo"
    repo.mkdir()
    env = dict(HOME=str(root), CFFIXED_USER_HOME=str(root), OPENCODE_SESSION_ID="ses_aw_test",
               PATH=f"{tools}:/usr/bin:/bin:/usr/sbin:/sbin", TMPDIR=f"{root}/")
    for cmd in [["init", "-q", "-b", "main"], ["-c", "user.name=Check", "-c", "user.email=check@example.invalid",
                                               "commit", "--allow-empty", "-qm", "base"]]:
        subprocess.run(["/usr/bin/git", *cmd], cwd=repo, env=env, check=True)
    prompt = root / "prompt.txt"
    prompt.write_text("test-only prompt")
    return env, ["--repo", str(repo), "--worktree", str(repo), "--prompt-file", str(prompt)]


def wait_for(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError(f"Timed out: {predicate}")
        time.sleep(.06)


def check(root):
    env, common = setup(root)
    CLI = root / ".local/bin/oddjob"
    shutil.copy2(PACKAGED_CLI, CLI)

    def run(*args, fail=False, timeout=8, data=None):
        proc = subprocess.run([CLI, *args], env=env, input=data, capture_output=True, text=True, timeout=timeout)
        assert (proc.returncode != 0) == fail, (args, proc.returncode, proc.stdout, proc.stderr)
        return proc.stderr if fail else json.loads(proc.stdout)

    def posts():
        return [json.loads(line) for line in (root / "posts").read_text().splitlines()]

    def launch(name, *args):
        result = run("launch", "--job-id", name, *common, *args, timeout=4)
        assert result["status"] == "dispatched" and result["job_id"] == name
        return Path(result["job_dir"]), result["supervisor_pid"]

    def read(job, name):
        return json.loads((job / name).read_text())

    # Reject invalid jobs before writing anything or starting a helper.
    for args in [["--job-id", "../bad"], ["--job-id", "bad", "--session-id", "not/a/session"],
                 ["--job-id", "bad", "--runner", "unknown"], ["--job-id", "bad", "--runner", "agy"],
                 ["--job-id", "bad", "--worktree", str(root / "absent")], ["--job-id", "bad", "--unknown"],
                 ["--job-id", "bad", "--secondary-repo", common[1]]]:
        run("launch", *common, *args, fail=True)
    assert not any((root / f).exists() for f in ["queues","posts"])
    assert not (root / ".local/state/oddjob").exists()
    (root / "hold").touch()
    (root / "fail").touch()
    try:
        job, pid = launch("first", "--model", "local-test", "--effort", "high", "--extra-dir", str(root))
        assert job.parent.samefile(root / ".local/state/oddjob/runs"), job
        assert job.stat().st_mode & 0o077 == 0
        wait_for(lambda: (job / "codex_notify.json").exists())
        assert int((job / "supervisor.pid").read_text()) == pid
        assert os.getsid(pid) == pid
        assert read(job, "codex_notify.json")["payload"]["type"] == "agent-turn-complete"
        args = read(job, "arguments.json")
        assert args[0] == "exec" and args[-1] == "-" and "local-test" in args and Path(args[args.index("--add-dir") + 1]).samefile(root)
        # Parse the exact -c values with the installed Codex, offline. The inert worker
        # parses JSON and therefore accepts some escapes that TOML rejects.
        config = [value for i, value in enumerate(args) if i > 0 and args[i - 1] == "-c"]
        codex = shutil.which("codex")
        if codex:
            scratch = Path(__file__).resolve().parents[1] / ".verify"
            scratch.mkdir(exist_ok=True)
            with tempfile.TemporaryDirectory(dir=scratch) as config_home:
                subprocess.run([codex, *(v for entry in config for v in ("-c", entry)), "features", "list"],
                               cwd=root, env={**env, "CODEX_HOME": config_home}, stdout=subprocess.DEVNULL,
                               timeout=10, check=True)
        else:
            print("Codex unavailable: offline config validation skipped", file=sys.stderr)
        running = run("status", job)
        assert running["status"] == "running"
        assert "子进程" not in running["activity"], running["activity"]
        active = [r for r in run("list") if r.get("job_dir") == str(job) or r.get("model") == "local-test"]
        assert len(active) == 1 and "prompt" not in str(active)
        run("launch", "--job-id", "first", *common, fail=True)
        run("retry", job, fail=True)
        assert not (root / "posts").exists()
    finally:
        (root / "hold").unlink()
    wait_for(lambda: (job / "callback.log").exists() and "rc=2" in (job / "callback.log").read_text())
    assert run("status", job)["status"] == "notifying"
    assert "发送中" in run("retry", job, fail=True)
    (root / "fail").unlink()
    wait_for(lambda: run("status", job)["status"] == "delivered")
    assert read(job, "result.json")["codex_notify_fired"]
    assert len(posts()) == 2 and posts()[0] == posts()[1]
    body = posts()[0]
    assert body["resume"] and body["delivery"] == "queue" and "Codex finished" in body["text"]
    assert "[AGENT-HOOK-WAKEUP]" in body["text"]
    assert "test-only prompt" not in str(body)
    assert "已送达" in run("retry", job, fail=True)
    run("launch", "--job-id", "first", *common, fail=True)
    assert len(posts()) == 2
    assert not any(item.get("job_dir") == str(job) for item in run("list"))
    assert any(item.get("job_dir") == str(job) for item in run("list", "--all"))

    # wait-idle gates on shared supervisor/callback flock: --fail-if-busy exits 75, default blocks.
    idle_now = subprocess.run([CLI, "wait-idle"], env=env, capture_output=True, text=True, timeout=4)
    assert idle_now.returncode == 0, idle_now.stderr
    (root / "hold").touch()
    idle_job = None
    try:
        idle_job, _ = launch("idle-gate", "--runner", "codex", "--return-to", "wait")
        wait_for(lambda: (idle_job / "codex.pid").exists())
        busy = subprocess.run([CLI, "wait-idle", "--fail-if-busy"], env=env, capture_output=True, text=True, timeout=4)
        assert busy.returncode == 75, (busy.returncode, busy.stdout, busy.stderr)
        assert "暂缓热更新" in busy.stderr
        waiter_idle = subprocess.Popen([CLI, "wait-idle"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.2)
        assert waiter_idle.poll() is None
    finally:
        (root / "hold").unlink(missing_ok=True)
    w_out, w_err = waiter_idle.communicate(timeout=8)
    assert waiter_idle.returncode == 0, w_err
    idle_again = subprocess.run([CLI, "wait-idle", "--fail-if-busy"], env=env, capture_output=True, text=True, timeout=4)
    assert idle_again.returncode == 0, idle_again.stderr
    run("wait", idle_job)
    print("wait-idle checks PASS (fail-if-busy exit 75, blocking flock until idle)")

    (root / "exit3").touch()
    agy, _ = launch("second", "--runner=agy", "--model", "local-high", "--jobs-dir", str(root / "custom path"))
    wait_for(lambda: (root / "posts").read_text().count("\n") == 3)
    wait_for(lambda: run("status", agy)["callback_delivered"])
    assert read(agy, "result.json")["exit_code"] == 3
    assert run("status", agy)["executor"] == "Antigravity CLI"
    assert run("status", agy)["status"] == "failed" and "--effort" not in read(agy, "arguments.json")
    assert "AGY finished" in posts()[2]["text"] and "exit_code: 3" in posts()[2]["text"]
    run("retry", agy, fail=True)
    assert len(posts()) == 3

    # Existing result with a failed callback and a recycled live PID. A misleading stderr
    # substring must not count as a receipt. Race two independent retry callers.
    old = root / "old"
    old.mkdir()
    (old / "meta.json").write_text(json.dumps({"job_id": "old", "session_id": "ses_aw_test"}))
    (old / "result.json").write_text(json.dumps({"job_id": "old", "exit_code": 0}))
    (old / "codex.pid").write_text(str(os.getpid()))
    (old / "callback.log").write_text("[attempt 1] rc=2\nstderr=rc=0\n")
    assert run("status", old)["status"] == "callbackMissing"
    (root / "delay").touch()
    retries = [subprocess.Popen([CLI, "retry", old], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
               for _ in range(2)]
    for proc in retries:
        proc.communicate(timeout=6)
    assert sorted(p.returncode for p in retries) == [0, 1]
    assert len(posts()) == 4 and run("status", old)["status"] == "delivered"
    assert (old / "callback.log").read_text().startswith("[attempt 1] rc=2")
    assert "已送达" in run("retry", old, fail=True)
    assert len(posts()) == 4
    (agy / "result.json").write_text("{broken")
    run("status", agy, fail=True)
    run("retry", agy, fail=True)
    all_items = run("list", "--all")
    assert any(item["job_id"] == "second" and item["status"] == "failed" for item in all_items)
    assert any(item.get("job_dir") == str(job) and item["status"] == "delivered" for item in all_items)
    assert len(posts()) == 4
    (root / "delay").unlink()
    (root / "exit3").unlink()
    env.update(CODEX_SESSION_ID="parent", KIMI_CODE_SESSION_ID="parent", AGY_CONVERSATION_ID="parent")
    assert run("status",job)["executor"] == "Codex"
    for runner in ("opencode", "kimi", "mcode", "zcode"):
        flags = ["--runner", runner]
        if runner != "zcode":
            flags += ["--model", "test/model"]
        if runner == "mcode":
            flags += ["--effort", "high"]
        if runner == "kimi":
            flags += ["--extra-dir", str(root)]
        worker, _ = launch("worker-" + runner, *flags)
        wait_for(lambda: run("status", worker)["callback_delivered"])
        assert read(worker, "result.json")["exit_code"] == 0, (runner, (worker / "codex_stderr.log").read_text(), read(worker, "result.json"))
        post_text = posts()[-1]["text"]
        assert runner + " finished" in post_text
        args = json.loads((root / (runner + ".args")).read_text())
        assert ("--model" in args) == (runner != "zcode")
        assert ("--effort" in args) == (runner == "mcode")
        assert ("--add-dir" in args) == (runner == "kimi")
    for runner, option in [("kimi","--effort"),("zcode","--model"),("opencode","--extra-dir")]:
        run("launch", *common, "--job-id", "bad-flags", "--runner", runner, option, str(root), fail=True)
    print("Dispatch checks PASS (six official runners, session isolation, retry)")
    # Codex can report exit 0 even if the daemon did not resume the session.
    thread = "13d3fdc8-9729-497b-92f5-000000000001"
    env["CODEX_THREAD_ID"] = thread
    run("launch", *common, "--job-id", "ambiguous", fail=True)
    del env["OPENCODE_SESSION_ID"]
    for args in [("--return-to", "unknown"), ("--return-to", "codex", "--session-id", "last"),
                 ("--return-to", "codex", "--session-id", thread[:-1] + "2"),
                 ("--return-to", "wait", "--session-id", thread), ("--return-to", "codex", "--return-to", "wait")]:
        run("launch", *common, "--job-id", "bad-route", *args, fail=True)
    target, _ = launch("codex-parent", "--runner", "kimi")
    wait_for(lambda: run("status", target)["callback_delivered"])
    first = json.loads((root / "queues").read_text())
    assert first[0] == thread and "AGENT-HOOK-WAKEUP" in first[1] and "codex-parent" in first[1]
    assert "test-only prompt" not in first[1] and "kimi finished" not in first[1]
    run("wait", target, fail=True)
    run("retry", target, fail=True)
    for flag, receipt in [("warning","queued"), ("unknown","uncertain"), ("reject","pending")]:
        (root / flag).touch()
        target, _ = launch("codex-" + flag, "--runner", "kimi", "--return-to", "codex")
        wait_for(lambda: (target / "callback.log").exists() and run("status", target)["status"] == "callbackMissing")
        info = run("status", target)
        assert not info["callback_delivered"] and info["receipt"] == receipt, info
        assert info["can_retry"] == (flag == "reject")
        (root / flag).unlink()
        run("retry", target, fail=(flag != "reject"))
    assert run("status", target)["callback_delivered"]
    assert len((root / "queues").read_text().splitlines()) == 5
    (target / "callback.log").write_text("[codex] sending\n")
    assert run("status", target)["receipt"] == "uncertain"
    run("retry", target, fail=True)
    print("Codex checks PASS (UUID, queue, warning despite exit 0, replay protection, retry)")

    del env["CODEX_THREAD_ID"]
    (root / ".local/bin/opencode").unlink()
    # A live Antigravity host supplies its own scoped API. Never store or forward its capabilities.
    flags = ["--runner","kimi","--return-to","antigravity"]
    run("launch", *common, "--job-id", "no-host", *flags, fail=True)
    env.update(ANTIGRAVITY_CONVERSATION_ID=thread, ANTIGRAVITY_LS_ADDRESS="isolated",
               ANTIGRAVITY_CSRF_TOKEN="fixture-never-persist")
    for folder, binary in [("antigravity","/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
                           ("antigravity-cli","/Applications/Gemini.app/Contents/Helpers/agy")]:
        env["ANTIGRAVITY_AGENTAPI_EXE"] = binary
        api = root/".gemini"/folder/"bin/agentapi"
        api.parent.mkdir(parents=True)
        api.write_text('''#!/usr/bin/python3
import json, os, pathlib, sys
root=pathlib.Path(os.environ["HOME"])
assert os.environ["ANTIGRAVITY_CSRF_TOKEN"] == "fixture-never-persist"
assert sys.argv[2] == os.environ["ANTIGRAVITY_CONVERSATION_ID"]
if sys.argv[1] == "get-conversation-metadata":
    print(json.dumps({"response":{"conversationMetadata":{"metadata":{}}}}))
else:
    assert sys.argv[1] == "send-message" and len(sys.argv)==4
    assert "AGENT-HOOK-WAKEUP" in sys.argv[3] and "kimi finished" not in sys.argv[3]
    target = "wrong" if (root/"wrong").exists() else sys.argv[2]
    print(json.dumps({"response":{"sendMessage":{"recipientId":target,"content":sys.argv[3]}}}))
''')
        api.chmod(0o700)
        run("launch", *common, "--job-id", "redirect", *flags, "--session-id",thread, fail=True)
        target, _ = launch("return-" + folder, *flags)
        wait_for(lambda: run("status", target)["callback_delivered"])
        assert read(target, "result.json")["exit_code"] == 0
        assert not any(b"fixture-never-persist" in f.read_bytes() for f in target.iterdir() if f.is_file())
        run("retry", target, fail=True)
    (root/"wrong").touch()
    target, _ = launch("wrong-recipient", *flags)
    wait_for(lambda: (target/"callback.log").exists() and run("status",target)["status"] == "callbackMissing")
    assert run("status", target)["receipt"] == "uncertain" and not run("status",target)["can_retry"]
    run("retry", target, fail=True)
    for key in list(env):
        if key.startswith("ANTIGRAVITY_"):
            del env[key]
    print("Antigravity checks PASS (origin binding, receipt match, scoped environment)")

    # The host owns wait. It may interrupt and restart the command without killing the worker.
    (root / "hold").touch()
    (root / "exit3").touch()
    target, _ = launch("host-task", "--return-to", "wait")
    waiter = subprocess.Popen([CLI,"wait",target], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_for(lambda: (target / "codex_notify.json").exists())
        assert waiter.poll() is None and run("status", target)["status"] == "running"
        waiter.terminate()
        waiter.communicate(timeout=2)
        assert not (target / "callback.log").exists()
        resumed = subprocess.Popen([CLI,"wait",target], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(.2)
        assert resumed.poll() is None
    finally:
        (root / "hold").unlink()
    output, errors = resumed.communicate(timeout=5)
    (root / "exit3").unlink()
    assert resumed.returncode == 0, errors
    reply = json.loads(output)
    assert reply["exit_code"] == 3 and "Codex finished" in reply["text"]
    assert run("wait",target) == reply and (target / "callback.log").read_text().count("collected") == 1
    assert run("status",target)["status"] == "failed"
    run("retry",target,fail=True)
    done, _ = launch("done", "--runner", "zcode", "--return-to", "wait")
    wait_for(lambda: (done / "result.json").exists())
    info = run("status",done)
    assert not info["can_retry"] and info["status"] == "callbackMissing"
    run("retry",done,fail=True)
    assert "zcode finished" in run("wait",done)["text"]
    info = run("status",done)
    assert info["receipt"] == "collected" and not info["callback_delivered"] and info["status"] == "delivered"
    (done / "result.json").unlink()
    assert "进程中断" in run("wait",done,fail=True)
    assert len((root / "queues").read_text().splitlines()) == 5 and len(posts()) == 8
    print("Wait checks PASS (blocking, interrupt, reattach, late result, failed worker, no replay)")

    # Cancel live local CLI jobs cleanly (both push-route and wait-route, by JOB_DIR and JOB_ID).
    env["CODEX_THREAD_ID"] = thread
    queues = root / "queues"
    before_cancel_queues = queues.read_text()
    (root / "hold").touch()
    try:
        c_push, _ = launch("cancel-local-push", "--runner", "codex", "--return-to", "codex")
        wait_for(lambda: (c_push / "codex.pid").exists())
        cancelled_push = run("cancel", c_push)
        assert cancelled_push["state"] == "cancelled" and cancelled_push["job_id"] == "cancel-local-push"
        assert read(c_push, "result.json")["exit_code"] == 130
        assert read(c_push, "result.json")["cancelled"] is True
        info_push = run("status", c_push)
        assert info_push["status"] == "cancelled" and not info_push["can_retry"]
        run("retry", c_push, fail=True)
        assert queues.read_text() == before_cancel_queues
        assert not any(item.get("job_dir") == str(c_push) for item in run("list"))

        c_wait, _ = launch("cancel-local-wait", "--runner", "codex", "--return-to", "wait")
        wait_for(lambda: (c_wait / "codex.pid").exists())
        waiter_cancel = subprocess.Popen([CLI, "wait", c_wait], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.15)
        assert waiter_cancel.poll() is None
        cancelled_wait = run("cancel", "cancel-local-wait")
        assert cancelled_wait["state"] == "cancelled" and cancelled_wait["job_id"] == "cancel-local-wait"
        w_out, w_err = waiter_cancel.communicate(timeout=5)
        assert waiter_cancel.returncode == 0, w_err
        w_reply = json.loads(w_out)
        assert w_reply["exit_code"] == 130 and w_reply["job_id"] == "cancel-local-wait"
        assert run("status", c_wait)["status"] == "cancelled"
        assert not any(item.get("job_dir") == str(c_wait) for item in run("list"))
    finally:
        (root / "hold").unlink(missing_ok=True)
    print("Local cancel checks PASS (dir + job_id, exit 130, no push callback, wait unblocks)")

    # Multi-job barrier wait: upfront validation fails fast; multiple concurrent jobs return 1 JSON array.
    (root / "hold").touch()
    (root / "exit3").touch()
    try:
        mw1, _ = launch("multi-wait-1", "--runner", "codex", "--return-to", "wait")
        wait_for(lambda: (mw1 / "codex.pid").exists())
        run("wait", mw1, c_push, fail=True, timeout=3)
        assert not (mw1 / "callback.log").exists()
        mw2, _ = launch("multi-wait-2", "--runner", "zcode", "--return-to", "wait")
        wait_for(lambda: (mw2 / "result.json").exists())
        barrier = subprocess.Popen([CLI, "wait", mw1, mw2], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.15)
        assert barrier.poll() is None
    finally:
        (root / "hold").unlink(missing_ok=True)
    b_out, b_err = barrier.communicate(timeout=5)
    (root / "exit3").unlink(missing_ok=True)
    assert barrier.returncode == 0, b_err
    b_results = json.loads(b_out)
    assert isinstance(b_results, list) and len(b_results) == 2
    assert b_results[0]["job_id"] == "multi-wait-1" and b_results[0]["exit_code"] == 3 and "Codex finished" in b_results[0]["text"]
    assert b_results[1]["job_id"] == "multi-wait-2" and b_results[1]["exit_code"] == 0 and "zcode finished" in b_results[1]["text"]
    assert run("status", mw1)["receipt"] == "collected"
    assert run("status", mw2)["receipt"] == "collected"
    print("Multi-job barrier wait checks PASS (fail-fast validation, ordered JSON array, both collected)")

    # Direct SIGTERM to supervisor cleanly reaps worker and writes cancelled/130 instead of leaving headless orphan.
    (root / "hold").touch()
    try:
        sig_job, sig_sup_pid = launch("sigterm-sup", "--runner", "codex", "--return-to", "wait")
        wait_for(lambda: (sig_job / "codex.pid").exists())
        os.kill(sig_sup_pid, 15)
        wait_for(lambda: (sig_job / "result.json").exists(), timeout=8)
        assert read(sig_job, "result.json")["exit_code"] == 130
        assert read(sig_job, "result.json")["cancelled"] is True
        assert run("status", sig_job)["status"] == "cancelled"
        assert not any(item.get("job_dir") == str(sig_job) for item in run("list"))
    finally:
        (root / "hold").unlink(missing_ok=True)

    # CLI ack and idempotent cancel archive dead failed jobs out of active list.
    dead_ack = root / ".local/state/oddjob/runs/dead-ack-job"
    dead_ack.mkdir(parents=True)
    (dead_ack / "meta.json").write_text(json.dumps({
        "job_id": "dead-ack-job", "repo": common[1], "worktree": common[3],
        "runner": "kimi", "return_to": "wait", "session_id": "", "started_at": time.time() - 60,
    }))
    (root / ".local/state/oddjob/jobs/dead-ack-job.json").write_text(json.dumps({
        "job_id": "dead-ack-job", "job_dir": str(dead_ack), "started_at": time.time() - 60,
    }))
    assert run("status", dead_ack)["status"] == "failed"
    assert run("ack", "dead-ack-job")["state"] == "acknowledged"
    assert run("status", dead_ack)["status"] == "delivered"
    assert not any(item.get("job_dir") == str(dead_ack) for item in run("list"))

    dead_cancel = root / ".local/state/oddjob/runs/dead-cancel-job"
    dead_cancel.mkdir(parents=True)
    (dead_cancel / "meta.json").write_text(json.dumps({
        "job_id": "dead-cancel-job", "repo": common[1], "worktree": common[3],
        "runner": "kimi", "return_to": "wait", "session_id": "", "started_at": time.time() - 60,
    }))
    assert run("status", dead_cancel)["status"] == "failed"
    assert run("cancel", dead_cancel)["state"] == "acknowledged"
    assert run("status", dead_cancel)["status"] == "delivered"
    print("Orphan closure checks PASS (SIGTERM supervisor reap, CLI ack, idempotent cancel archive)")

    # --timeout circuit breaker reaps entire POSIX process group including reparented grandchildren.
    run("launch", *common, "--job-id", "bad-timeout", "--timeout", "0", fail=True)
    run("launch", *common, "--job-id", "bad-timeout-2", "--timeout", "abc", fail=True)
    (root / "hold").touch()
    (root / "spawn_grandchild").touch()
    gc_pid_file = root / "grandchild.pid"
    gc_pid_file.unlink(missing_ok=True)
    gc_pid = None
    try:
        to_job, _ = launch("timeout-pgroup", "--runner", "codex", "--return-to", "wait", "--timeout", "1")
        wait_for(lambda: gc_pid_file.exists() and gc_pid_file.read_text().strip().isdigit(), timeout=4)
        gc_pid = int(gc_pid_file.read_text().strip())
        os.kill(gc_pid, 0)  # alive before timeout
        to_reply = run("wait", to_job, timeout=8)
        assert to_reply["exit_code"] == 124, to_reply
        to_result = read(to_job, "result.json")
        assert to_result["exit_code"] == 124 and to_result.get("timed_out") is True, to_result
        assert (to_job / "timed_out.json").exists()
        to_status = run("status", to_job)
        assert to_status["status"] == "failed" and to_status.get("timed_out") is True, to_status
        assert "运行超时已自动熔断" in to_status["activity"], to_status
        # Wait briefly for OS teardown and confirm reparented grandchild in same pgid is dead.
        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        assert not alive, f"Grandchild PID {gc_pid} survived --timeout process-group kill!"
    finally:
        (root / "hold").unlink(missing_ok=True)
        (root / "spawn_grandchild").unlink(missing_ok=True)
        if gc_pid is not None:
            try:
                os.kill(gc_pid, 9)
            except ProcessLookupError:
                pass
    print("Timeout process-group checks PASS (exit 124, timed_out=true, reparented grandchild reaped)")

    # --worktree auto & --new-worktree + wait --brief
    repo_arg = ["--repo", common[1], "--prompt-file", common[5]]
    run("launch", "--job-id", "bad-auto-skip", *repo_arg, "--worktree", "auto", "--skip-git-repo-check", "--return-to", "wait", fail=True)
    assert not (root / ".local/state/oddjob/runs/bad-auto-skip").exists()
    run("launch", "--job-id", "bad-both-wt", *common, "--new-worktree", "--return-to", "wait", fail=True)

    (root / "long_msg").touch()
    try:
        auto_res = run("launch", "--job-id", "auto-wt-1", *repo_arg, "--worktree", "auto", "--runner", "codex", "--return-to", "wait")
        assert auto_res["created_worktree"] is True
        expected_wt = (root / "sample repo-worktrees/auto-wt-1").resolve()
        assert Path(auto_res["worktree"]).resolve() == expected_wt and expected_wt.is_dir()
        assert auto_res["branch"] == "exp/auto-wt-1"
        auto_job = Path(auto_res["job_dir"])
        brief_proc = subprocess.run([CLI, "wait", "--brief", str(auto_job)], env=env, capture_output=True, text=True, timeout=8)
        assert brief_proc.returncode == 0, brief_proc.stderr
        assert len(brief_proc.stdout.encode("utf-8")) < 300, (len(brief_proc.stdout.encode("utf-8")), brief_proc.stdout)
        brief_json = json.loads(brief_proc.stdout)
        assert brief_json["job_id"] == "auto-wt-1" and brief_json["exit_code"] == 0
        assert brief_json["verify_status"] == "skipped" and brief_json["commits"] == 0 and brief_json["dirty"] is False
        assert len(brief_json["head"]) == 8
        assert "text" not in brief_json and "error" not in brief_json and "token_usage" not in brief_json
        auto_status = run("status", auto_job)
        assert "token_usage" not in auto_status
    finally:
        (root / "long_msg").unlink(missing_ok=True)

    # --new-worktree alias + failed wait --brief includes bounded error excerpt
    (root / "exit3").touch()
    try:
        nw_res = run("launch", "--job-id", "auto-wt-fail", *repo_arg, "--new-worktree", "--runner", "codex", "--return-to", "wait")
        assert nw_res["created_worktree"] is True and nw_res["branch"] == "exp/auto-wt-fail"
        nw_brief = run("wait", "--brief", nw_res["job_dir"], timeout=8)
        assert nw_brief["exit_code"] == 3 and "error" in nw_brief and len(nw_brief["error"]) <= 600
    finally:
        (root / "exit3").unlink(missing_ok=True)

    print("V2 wait --brief + --worktree auto checks PASS")

    # --verify 0-token gate + 1-shot warm auto-repair across all 6 local CLIs + fail-closed after retries
    run("launch", *common, "--job-id", "bad-v-retries", "--verify", "true", "--verify-retries", "3", "--return-to", "wait", fail=True)
    run("launch", *common, "--job-id", "bad-v-timeout", "--verify", "true", "--verify-timeout", "0", "--return-to", "wait", fail=True)

    flag_file = (root / "sample repo" / "verify_ok.flag")
    flag_file.unlink(missing_ok=True)
    (root / "fix_on_repair").touch()
    try:
        # Codex: attempt 1 fails verify -> warm exec resume (no -C/--add-dir) fixes -> attempt 2 passes
        v_codex, _ = launch("verify-codex-heal", "--runner", "codex", "--return-to", "wait",
                            "--extra-dir", str(root), "--verify", "test -f verify_ok.flag", "--verify-retries", "1")
        vc_brief = run("wait", "--brief", v_codex, timeout=10)
        assert vc_brief["exit_code"] == 0 and vc_brief["verify_status"] == "passed" and vc_brief["verify_attempts"] == 1, vc_brief
        assert (v_codex / "resume_args.json").exists()
        assert not (v_codex / "phase.json").exists()
        flag_file.unlink(missing_ok=True)

        # Kimi: attempt 1 fails verify -> warm -S session_kimi_abc123 fixes -> attempt 2 passes
        v_kimi, _ = launch("verify-kimi-heal", "--runner", "kimi", "--return-to", "wait",
                           "--verify", "test -f verify_ok.flag", "--verify-retries", "1")
        vk_brief = run("wait", "--brief", v_kimi, timeout=10)
        assert vk_brief["exit_code"] == 0 and vk_brief["verify_status"] == "passed" and vk_brief["verify_attempts"] == 1, vk_brief
        assert (root / "kimi.repair_args").exists()
        flag_file.unlink(missing_ok=True)

        # Kimi fallback: when stderr omits session ID, repair falls back to --continue
        (root / "kimi_no_stderr_sid").touch()
        try:
            v_kimi_c, _ = launch("verify-kimi-continue", "--runner", "kimi", "--return-to", "wait",
                                 "--verify", "test -f verify_ok.flag", "--verify-retries", "1")
            vkc_brief = run("wait", "--brief", v_kimi_c, timeout=10)
            assert vkc_brief["exit_code"] == 0 and vkc_brief["verify_status"] == "passed" and vkc_brief["verify_attempts"] == 1, vkc_brief
            assert "--continue" in json.loads((root / "kimi.continue_repair_args").read_text())
        finally:
            (root / "kimi_no_stderr_sid").unlink(missing_ok=True)
            flag_file.unlink(missing_ok=True)

        # Remaining local CLIs (agy, opencode, mcode, zcode) warm-continue in the job's worktree
        opencode_stub = root / ".local/bin/opencode"
        opencode_stub.write_text(STUB)
        opencode_stub.chmod(0o755)
        try:
            for r_name, extra_flags in [
                ("claude", ["--model", "claude-opus-4-7", "--effort", "high"]),
                ("agy", ["--model", "local-high"]),
                ("opencode", []),
                ("mcode", []),
                ("zcode", []),
            ]:
                v_job, _ = launch(f"verify-{r_name}-heal", "--runner", r_name, *extra_flags, "--return-to", "wait",
                                  "--verify", "test -f verify_ok.flag", "--verify-retries", "1")
                vb = run("wait", "--brief", v_job, timeout=10)
                assert vb["exit_code"] == 0 and vb["verify_status"] == "passed" and vb["verify_attempts"] == 1, (r_name, vb)
                r_args = json.loads((root / f"{r_name}.repair_args").read_text())
                assert "--continue" in r_args, (r_name, r_args)
                flag_file.unlink(missing_ok=True)

            # DeepSeek Harness (dsh): reject --model, auto-grant shared repo .git on --new-worktree, and verify repair
            run("launch", *common, "--job-id", "bad-dsh-model", "--runner", "dsh", "--model", "x", "--return-to", "wait", fail=True)
            dsh_wt_res = run("launch", "--job-id", "verify-dsh-heal", "--repo", common[1], "--new-worktree",
                             "--prompt-file", common[5], "--runner", "dsh", "--return-to", "wait",
                             "--verify", "test -f verify_ok.flag", "--verify-retries", "1", timeout=4)
            dsh_wt = Path(dsh_wt_res["worktree"])
            dsh_brief = run("wait", "--brief", dsh_wt_res["job_dir"], timeout=10)
            assert dsh_brief["exit_code"] == 0 and dsh_brief["verify_status"] == "passed" and dsh_brief["verify_attempts"] == 1, dsh_brief
            dsh_args = json.loads((root / "dsh.repair_args").read_text())
            assert "--add-dir" in dsh_args, dsh_args
            dsh_git_dir = Path(dsh_args[dsh_args.index("--add-dir") + 1]).resolve()
            assert dsh_git_dir == (Path(common[1]) / ".git").resolve(), (dsh_git_dir, common[1])
            subprocess.run(["/usr/bin/git", "-C", common[1], "worktree", "remove", "--force", str(dsh_wt)], check=True)
            subprocess.run(["/usr/bin/git", "-C", common[1], "branch", "-D", "exp/verify-dsh-heal"], check=True)
        finally:
            opencode_stub.unlink(missing_ok=True)
    finally:
        (root / "fix_on_repair").unlink(missing_ok=True)
        flag_file.unlink(missing_ok=True)

    # Verify failure after max retries MUST exit non-zero (fail-closed)
    v_fail, _ = launch("verify-fail-closed", "--runner", "codex", "--return-to", "wait",
                       "--verify", "echo BROKEN_GATE_OUTPUT >&2; exit 2", "--verify-retries", "1")
    vf_brief = run("wait", "--brief", v_fail, timeout=10)
    assert vf_brief["exit_code"] == 2 and vf_brief["verify_status"] == "failed" and vf_brief["verify_attempts"] == 1, vf_brief
    assert "BROKEN_GATE_OUTPUT" in vf_brief.get("error", ""), vf_brief
    assert read(v_fail, "result.json")["exit_code"] == 2
    assert "验收未通过" in (v_fail / "last_message.txt").read_text()
    vf_status = run("status", v_fail)
    assert vf_status["status"] == "failed" and vf_status["verify_status"] == "failed", vf_status
    print("Verify gate + warm auto-repair checks PASS (all 6 CLIs, fail-closed exit 2)")

    # ODDJOB_HOME override directs state storage cleanly
    custom_home = root / "custom-aw-home"
    env["ODDJOB_HOME"] = str(custom_home)
    try:
        ch_job, _ = launch("custom-home-job", "--runner", "kimi", "--return-to", "wait")
        assert ch_job.parent.samefile(custom_home / "runs"), ch_job
        assert run("wait", "--brief", ch_job, timeout=8)["exit_code"] == 0
    finally:
        env.pop("ODDJOB_HOME", None)

    # Read-only default client config resolution for codex, claude, and kimi (plus nested CLAUDECODE env strip)
    codex_cfg = root / ".codex/config.toml"
    claude_cfg = root / ".claude/settings.json"
    kimi_cfg = root / ".kimi-code/config.toml"
    for p in (codex_cfg, claude_cfg, kimi_cfg):
        p.parent.mkdir(parents=True, exist_ok=True)
    codex_cfg.write_text('model = "cfg-codex-model"\nmodel_reasoning_effort = "high"\n\n[profiles.x]\nmodel = "trap"\n')
    claude_cfg.write_text(json.dumps({"model": "claude-opus-4-7", "effortLevel": "high"}))
    kimi_cfg.write_text('default_model = "kimi-code/cfg-kimi"\n\n[secondary_model]\ndefault_model = "kimi-code/trap"\n')
    env["CLAUDECODE"] = "1"
    env["DSH_SESSION_ID"] = "ses_parent_dsh"
    try:
        dc_res = run("launch", "--job-id", "default-codex", *common, "--runner", "codex", "--return-to", "wait", timeout=4)
        assert dc_res["model"] == "cfg-codex-model" and dc_res["effort"] == "high", dc_res
        dc_job = Path(dc_res["job_dir"])
        run("wait", "--brief", dc_job, timeout=8)
        dc_args = read(dc_job, "arguments.json")
        assert dc_args[dc_args.index("-m") + 1] == "cfg-codex-model"
        assert 'model_reasoning_effort="high"' in dc_args
        assert run("status", dc_job)["model"] == "cfg-codex-model"

        dcl_res = run("launch", "--job-id", "default-claude", *common, "--runner", "claude", "--return-to", "wait", timeout=4)
        assert dcl_res["model"] == "claude-opus-4-7" and dcl_res["effort"] == "high", dcl_res
        dcl_job = Path(dcl_res["job_dir"])
        run("wait", "--brief", dcl_job, timeout=8)
        dcl_args = json.loads((root / "claude.args").read_text())
        assert dcl_args[dcl_args.index("--model") + 1] == "claude-opus-4-7"
        assert dcl_args[dcl_args.index("--effort") + 1] == "high"
        assert run("status", dcl_job)["model"] == "claude-opus-4-7"

        dk_res = run("launch", "--job-id", "default-kimi", *common, "--runner", "kimi", "--return-to", "wait", timeout=4)
        assert dk_res["model"] == "kimi-code/cfg-kimi" and dk_res["effort"] == "", dk_res
        dk_job = Path(dk_res["job_dir"])
        run("wait", "--brief", dk_job, timeout=8)
        dk_args = json.loads((root / "kimi.args").read_text())
        assert dk_args[dk_args.index("--model") + 1] == "kimi-code/cfg-kimi"
        assert run("status", dk_job)["model"] == "kimi-code/cfg-kimi"
    finally:
        env.pop("CLAUDECODE", None)
        env.pop("DSH_SESSION_ID", None)
        for p in (codex_cfg, claude_cfg, kimi_cfg):
            p.unlink(missing_ok=True)
    print("Default model config & ODDJOB_HOME checks PASS (codex/claude/kimi)")

    # Remote worker-serve + --target + targets.json + tag: routing + git bundle round-trip + cancel
    import socket as _sock
    import urllib.request as _urlreq
    import urllib.error as _urlerr

    worker_key = root / "worker.key"
    worker_key.write_text("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
    worker_key.chmod(0o600)

    # 1. Public / wildcard bind must fail closed
    for bad_bind in ("0.0.0.0:47991", "8.8.8.8:47991"):
        err_out = run("worker-serve", "--bind", bad_bind, "--token-file", str(worker_key), fail=True, timeout=5)
        assert "拒绝绑定公网或通配地址" in err_out, (bad_bind, err_out)

    # 2. Pick a free ephemeral loopback port and start worker-serve
    with _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    worker_root = root / "remote-worker-root"
    worker_env = dict(env)
    worker_proc = subprocess.Popen(
        [str(CLI), "worker-serve", "--bind", f"127.0.0.1:{port}", "--token-file", str(worker_key),
         "--root", str(worker_root), "--slots", "2"],
        env=worker_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        ready_line = worker_proc.stdout.readline().strip()
        ready_info = json.loads(ready_line)
        assert ready_info["status"] == "listening" and "codex" in ready_info["runners"], ready_info

        # 3. Missing / wrong Bearer token must return 401
        for hdrs in ({}, {"Authorization": "Bearer wrong-token-0000000000000000"}):
            req = _urlreq.Request(f"http://127.0.0.1:{port}/v1/ping", headers=hdrs)
            try:
                _urlreq.urlopen(req, timeout=4)
                raise AssertionError("Expected 401 unauthorized")
            except _urlerr.HTTPError as e:
                assert e.code == 401, e.code

        # 4. targets.json + `oddjob targets`
        targets_file = root / ".local/state/oddjob/targets.json"
        targets_file.parent.mkdir(parents=True, exist_ok=True)
        targets_file.write_text(json.dumps({
            "targets": {
                "loopback-air": {
                    "url": f"http://127.0.0.1:{port}",
                    "token_file": str(worker_key),
                    "slots": 2,
                    "tags": ["macos", "arm64", "codex"],
                }
            }
        }))
        targets_list = run("targets", timeout=6)
        assert len(targets_list) == 1 and targets_list[0]["name"] == "loopback-air" and targets_list[0]["online"] is True, targets_list

        # 5. End-to-end remote launch -> git bundle -> worker commit -> --verify -> local worktree fast-forward
        (root / "make_file_commit").touch()
        try:
            rem_res = run(
                "launch", "--job-id", "remote-e2e-1",
                "--repo", str(root / "sample repo"), "--new-worktree",
                "--prompt-file", str(root / "prompt.txt"),
                "--runner", "codex", "--return-to", "wait",
                "--target", "tag:macos",
                "--verify", "test -f committed.txt",
                timeout=8,
            )
            assert rem_res["status"] == "dispatched" and rem_res["target"] == "loopback-air", rem_res
            rem_job = Path(rem_res["job_dir"])
            rem_wt = Path(rem_res["worktree"])
            rem_brief = run("wait", "--brief", str(rem_job), timeout=20)
            assert rem_brief["exit_code"] == 0 and rem_brief["verify_status"] == "passed" and rem_brief["commits"] >= 1, rem_brief
            assert (rem_wt / "committed.txt").read_text() == "from-remote\n", "Remote commit must be materialized into local worktree"
            assert not (worker_root / "worktrees/remote-e2e-1").exists(), "Remote worktree should be cleaned after delivery"
        finally:
            (root / "make_file_commit").unlink(missing_ok=True)

        # 6. Remote cancel cleanly stops remote worker job
        (root / "hold").touch()
        try:
            rc_res = run(
                "launch", "--job-id", "remote-cancel-1",
                "--repo", str(root / "sample repo"), "--new-worktree",
                "--prompt-file", str(root / "prompt.txt"),
                "--runner", "codex", "--return-to", "wait",
                "--target", "loopback-air",
                timeout=8,
            )
            rc_job = Path(rc_res["job_dir"])
            wait_for(lambda: (rc_job / "remote_state.json").exists(), timeout=10)
            cancel_out = run("cancel", str(rc_job), timeout=15)
            assert cancel_out["state"] == "cancelled", cancel_out
        finally:
            (root / "hold").unlink(missing_ok=True)
    finally:
        worker_proc.terminate()
        try:
            worker_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            worker_proc.kill()
    print("Remote worker-serve & --target E2E checks PASS (private bind guard, 401 auth, tag: routing, git bundle round-trip, cancel)")

    # Cross-language E2EE + Blind Relay + Dual-Path Failover E2E (Swift <-> Node 22 Portable)
    portable_cli = Path(__file__).resolve().parents[1] / "portable" / "oddjob.mjs"
    node_bin = shutil.which("node")
    assert portable_cli.is_file() and node_bin, (portable_cli, node_bin)

    def spawn_ready(cmd, cmd_env):
        p = subprocess.Popen(cmd, env=cmd_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = p.stdout.readline().strip()
        if not line:
            err = p.stderr.read()
            p.kill()
            raise AssertionError(f"Process exited before ready: {cmd}\nstderr={err}")
        return p, json.loads(line)

    def stop_proc(p):
        if p is None:
            return
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)

    def run_cmd(cmd, cmd_env, timeout=15):
        proc = subprocess.run(cmd, env=cmd_env, capture_output=True, text=True, timeout=timeout)
        assert proc.returncode == 0, (cmd, proc.returncode, proc.stdout, proc.stderr)
        return json.loads(proc.stdout)

    # A. Swift Client <-> Node Blind Relay <-> Node Portable Worker (relay-only, behind NAT)
    node_relay_env = {**env, "PATH": f"{Path(node_bin).parent}:{env['PATH']}"}
    node_worker_home = root / "portable-worker-home"
    node_worker_root = root / "portable-worker-root"
    node_worker_env = {**node_relay_env, "ODDJOB_HOME": str(node_worker_home)}
    swift_client_home = root / "swift-client-home"
    swift_client_env = {**env, "ODDJOB_HOME": str(swift_client_home)}

    node_relay, nr_info = spawn_ready([node_bin, str(portable_cli), "relay-serve", "--bind", "127.0.0.1:0"], node_relay_env)
    node_worker = None
    try:
        node_relay_url = f"http://127.0.0.1:{nr_info['port']}"
        node_worker, nw_info = spawn_ready(
            [node_bin, str(portable_cli), "worker-serve", "--bind", "none", "--relay", node_relay_url,
             "--root", str(node_worker_root), "--slots", "2"],
            node_worker_env,
        )
        assert nw_info["status"] == "listening", nw_info

        # Pair Node worker -> Swift client over Node blind relay
        wp = subprocess.Popen(
            [node_bin, str(portable_cli), "worker", "pair", "--relay", node_relay_url,
             "--lan-url", "none", "--tags", "portable,linux-sim", "--ttl", "60"],
            env=node_worker_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        wp_wait = json.loads(wp.stdout.readline().strip())
        assert wp_wait["status"] == "waiting" and wp_wait["pair_code"].startswith("oj1:"), wp_wait
        sp_res = run_cmd(
            [str(CLI), "target", "pair", wp_wait["pair_code"], "--name", "portable-node"],
            swift_client_env, timeout=15,
        )
        assert sp_res.get("name") == "portable-node" or sp_res.get("status") == "paired", sp_res
        wp_out, wp_err = wp.communicate(timeout=15)
        assert wp.returncode == 0, wp_err
        assert json.loads(wp_out.strip())["status"] == "paired", wp_out

        # Targets reports online + transport == relay
        t_list = run_cmd([str(CLI), "targets"], swift_client_env, timeout=10)
        t_node = next(x for x in t_list if x["name"] == "portable-node")
        assert t_node["online"] is True and t_node["transport"] == "relay", t_node

        # Full E2EE git bundle round-trip + --verify over Node relay -> Node worker
        (root / "make_file_commit").touch()
        try:
            x1_res = run_cmd(
                [str(CLI), "launch", "--job-id", "cross-swift-to-node",
                 "--repo", str(root / "sample repo"), "--new-worktree",
                 "--prompt-file", str(root / "prompt.txt"),
                 "--runner", "codex", "--return-to", "wait",
                 "--target", "portable-node",
                 "--verify", "test -f committed.txt"],
                swift_client_env, timeout=10,
            )
            x1_wt = Path(x1_res["worktree"])
            x1_brief = run_cmd([str(CLI), "wait", "--brief", x1_res["job_dir"]], swift_client_env, timeout=30)
            assert x1_brief["exit_code"] == 0 and x1_brief["verify_status"] == "passed" and x1_brief["commits"] >= 1, x1_brief
            assert (x1_wt / "committed.txt").read_text() == "from-remote\n"
            assert not (node_worker_root / "worktrees/cross-swift-to-node").exists()
        finally:
            (root / "make_file_commit").unlink(missing_ok=True)

        # Remote cancel over blind relay
        (root / "hold").touch()
        try:
            xc_res = run_cmd(
                [str(CLI), "launch", "--job-id", "cross-swift-cancel",
                 "--repo", str(root / "sample repo"), "--new-worktree",
                 "--prompt-file", str(root / "prompt.txt"),
                 "--runner", "codex", "--return-to", "wait",
                 "--target", "portable-node"],
                swift_client_env, timeout=10,
            )
            xc_job = Path(xc_res["job_dir"])
            wait_for(lambda: (xc_job / "remote_state.json").exists(), timeout=15)
            xc_out = run_cmd([str(CLI), "cancel", str(xc_job)], swift_client_env, timeout=20)
            assert xc_out["state"] == "cancelled", xc_out
        finally:
            (root / "hold").unlink(missing_ok=True)
    finally:
        stop_proc(node_worker)
        stop_proc(node_relay)

    # B. Node Portable Client <-> Swift Blind Relay <-> Swift Worker (relay-only)
    # C. Dual-Path Failover: Swift Client <-> Swift Worker (LAN direct -> stop LAN -> relay failover)
    swift_relay, sr_info = spawn_ready([str(CLI), "relay-serve", "--bind", "127.0.0.1:0"], env)
    swift_relay_worker = None
    dual_worker = None
    try:
        swift_relay_url = f"http://127.0.0.1:{sr_info['port']}"
        sw_home = root / "swift-relay-worker-home"
        sw_root = root / "swift-relay-worker-root"
        sw_env = {**env, "ODDJOB_HOME": str(sw_home)}
        nc_home = root / "node-client-home"
        nc_env = {**node_relay_env, "ODDJOB_HOME": str(nc_home)}

        swift_relay_worker, sw_info = spawn_ready(
            [str(CLI), "worker-serve", "--bind", "none", "--relay", swift_relay_url,
             "--root", str(sw_root), "--slots", "2"],
            sw_env,
        )
        assert sw_info["status"] == "listening", sw_info

        # Pair Swift worker -> Node portable client over Swift blind relay
        swp = subprocess.Popen(
            [str(CLI), "worker", "pair", "--relay", swift_relay_url, "--lan-url", "none", "--ttl", "60"],
            env=sw_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        swp_wait = json.loads(swp.stdout.readline().strip())
        assert swp_wait["status"] == "waiting" and swp_wait["pair_code"].startswith("oj1:"), swp_wait
        np_res = run_cmd(
            [node_bin, str(portable_cli), "target", "pair", swp_wait["pair_code"], "--name", "swift-mac"],
            nc_env, timeout=15,
        )
        assert np_res.get("name") == "swift-mac" or np_res.get("status") == "paired", np_res
        swp_out, swp_err = swp.communicate(timeout=15)
        assert swp.returncode == 0, swp_err
        assert json.loads(swp_out.strip())["status"] == "paired", swp_out

        nt_list = run_cmd([node_bin, str(portable_cli), "targets"], nc_env, timeout=10)
        t_sw = next(x for x in nt_list if x["name"] == "swift-mac")
        assert t_sw["online"] is True and t_sw["transport"] == "relay", t_sw

        (root / "make_file_commit").touch()
        try:
            x2_res = run_cmd(
                [node_bin, str(portable_cli), "launch", "--job-id", "cross-node-to-swift",
                 "--repo", str(root / "sample repo"), "--new-worktree",
                 "--prompt-file", str(root / "prompt.txt"),
                 "--runner", "codex", "--return-to", "wait",
                 "--target", "swift-mac",
                 "--verify", "test -f committed.txt"],
                nc_env, timeout=10,
            )
            x2_wt = Path(x2_res["worktree"])
            x2_brief = run_cmd([node_bin, str(portable_cli), "wait", "--brief", x2_res["job_dir"]], nc_env, timeout=30)
            assert x2_brief["exit_code"] == 0 and x2_brief["verify_status"] == "passed" and x2_brief["commits"] >= 1, x2_brief
            assert (x2_wt / "committed.txt").read_text() == "from-remote\n"
        finally:
            (root / "make_file_commit").unlink(missing_ok=True)

        # C. Dual-path LAN -> Relay automatic failover with zero re-pairing
        dual_home = root / "dual-worker-home"
        dual_root = root / "dual-worker-root"
        dual_env = {**env, "ODDJOB_HOME": str(dual_home)}
        dual_worker, dw_info = spawn_ready(
            [str(CLI), "worker-serve", "--bind", "127.0.0.1:0", "--relay", swift_relay_url,
             "--root", str(dual_root), "--slots", "2"],
            dual_env,
        )
        dw_lan_url = f"http://127.0.0.1:{dw_info['port']}"
        dwp = subprocess.Popen(
            [str(CLI), "worker", "pair", "--relay", swift_relay_url, "--lan-url", dw_lan_url, "--ttl", "60"],
            env=dual_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        dwp_wait = json.loads(dwp.stdout.readline().strip())
        run_cmd([str(CLI), "pair", dwp_wait["pair_code"], "--name", "dual-air"], swift_client_env, timeout=15)
        dwp_out, dwp_err = dwp.communicate(timeout=15)
        assert dwp.returncode == 0, dwp_err

        dt1 = next(x for x in run_cmd([str(CLI), "targets"], swift_client_env, timeout=10) if x["name"] == "dual-air")
        assert dt1["online"] is True and dt1["transport"] == "lan", dt1

        # Simulate moving worker off LAN onto remote network (same identity, --bind none --relay only)
        stop_proc(dual_worker)
        dual_worker, _ = spawn_ready(
            [str(CLI), "worker-serve", "--bind", "none", "--relay", swift_relay_url,
             "--root", str(dual_root), "--slots", "2"],
            dual_env,
        )
        dt2 = next(x for x in run_cmd([str(CLI), "targets"], swift_client_env, timeout=12) if x["name"] == "dual-air")
        assert dt2["online"] is True and dt2["transport"] == "relay", dt2

        (root / "make_file_commit").touch()
        try:
            x3_res = run_cmd(
                [str(CLI), "launch", "--job-id", "cross-dual-failover",
                 "--repo", str(root / "sample repo"), "--new-worktree",
                 "--prompt-file", str(root / "prompt.txt"),
                 "--runner", "codex", "--return-to", "wait",
                 "--target", "dual-air",
                 "--verify", "test -f committed.txt"],
                swift_client_env, timeout=10,
            )
            x3_brief = run_cmd([str(CLI), "wait", "--brief", x3_res["job_dir"]], swift_client_env, timeout=30)
            assert x3_brief["exit_code"] == 0 and x3_brief["verify_status"] == "passed" and x3_brief["commits"] >= 1, x3_brief
            assert (Path(x3_res["worktree"]) / "committed.txt").read_text() == "from-remote\n"
        finally:
            (root / "make_file_commit").unlink(missing_ok=True)
    finally:
        stop_proc(dual_worker)
        stop_proc(swift_relay_worker)
        stop_proc(swift_relay)
    print("Cross-language E2EE & Dual-Path Failover E2E checks PASS (Swift<->Node relay round-trip, cancel, LAN->Relay failover)")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="oddjob checks ") as temp:
        check(Path(temp).resolve())
