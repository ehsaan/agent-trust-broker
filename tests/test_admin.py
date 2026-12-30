"""The update and backup commands, with systemd and the users left out."""
import os, re, subprocess, sys
from pathlib import Path

import pytest
from conftest import VALUES

from broker.vault import Vault

ROOT = Path(__file__).parent.parent
STUB = '#!/bin/bash\nwhile [[ $1 != */python ]]; do shift; done; shift; export PYTHONPATH=$ROOT; exec "$PYTHON" "$@"\n'


@pytest.fixture
def run(tmp_path):
    t = tmp_path
    (t / "bin").mkdir()
    (t / "bin/systemd-run").write_text(STUB)
    (t / "bin/systemd-run").chmod(0o755)

    def run(name, *args, stdin="", code=0, **env):
        s = (ROOT / "admin" / name).read_text().replace("[[ $EUID -eq 0 ]]", "true")
        for old, new in (("KEEP=/var/lib/trust-source", f"KEEP={t}/keep"), ("/run/trust-update.lock", f"{t}/lock"),
                         ("ETC=/etc/trust-broker", f"ETC={t}"), ("/usr/local/bin/trust-broker backup-data", f"cat {t}/vault.db")):
            s = s.replace(old, new)
        (t / name).write_text(s)
        r = subprocess.run(["bash", t / name, *map(str, args)], input=stdin, capture_output=True, text=True, timeout=30,
                           env={"PATH": f"{t}/bin:{os.environ['PATH']}", "ROOT": str(ROOT), "PYTHON": sys.executable, **env})
        assert r.returncode == code, r.stdout + r.stderr
        return r.stdout + r.stderr
    return run


@pytest.fixture
def source(tmp_path):
    d = tmp_path / "src"
    for f in ("broker", "browser_worker", "clients", "web", "admin"):
        (d / f).mkdir(parents=True)
        (d / f / "a.py").write_text("one\n")
    for f in ("setup-trust.sh", "uninstall-trust.sh", "requirements.txt", "policy.example.yaml", "trust.conf"):
        (d / f).write_text("one\n")
    (d / "update-trust.sh").write_text(f'echo "INSTALLING $(cat "$(dirname "$0")/broker/a.py") $TRUST_SOURCE $*" | tee {tmp_path}/ran\n')
    return d


def test_update_shows_changes_and_installs_the_copy(run, source, tmp_path):
    run("update.sh", "remember", source)
    assert "same as the installed" in run("update.sh") and not (tmp_path / "ran").exists()
    (source / "broker/a.py").write_text("two\u202e\x1b[2K\n")
    out = run("update.sh", stdin="no\n", code=1)
    assert "-one" in out and "+two\\u{202e}\\u{1b}[2K" in out and "    broker/a.py" in out and not (tmp_path / "ran").exists()
    # What is installed is what was shown, even if an agent changes the folder in between.
    s = (tmp_path / "update.sh").read_text().replace("read -rp", f"echo three > {source}/broker/a.py; read -rp")
    (tmp_path / "swap.sh").write_text(s)
    subprocess.run(["bash", tmp_path / "swap.sh", "--repin-model"], input="yes\n", text=True, check=True, capture_output=True,
                   env={k: v for k, v in os.environ.items() if k != "SUDO_USER"})
    assert (tmp_path / "ran").read_text().startswith("INSTALLING two") and (tmp_path / "ran").read_text().endswith(f"{source} --repin-model\n")


def test_update_is_remembered(run, source, tmp_path):
    """The real last step, in which the installer hands over the copy. Reading that copy as the user must not be needed."""
    run("update.sh", "remember", source)
    (source / "broker/a.py").write_text("two\n")
    (source / "update-trust.sh").write_text(f'bash {tmp_path}/update.sh remember "$(cd "$(dirname "$0")" && pwd)"\n')
    (tmp_path / "bin/runuser").write_text('#!/bin/bash\n[[ $* != *keep/new* ]] || exit 1\nshift 3; exec "$@"\n')
    (tmp_path / "bin/runuser").chmod(0o755)
    run("update.sh", stdin="yes\n", SUDO_USER="someone")
    assert "same as the installed" in run("update.sh", SUDO_USER="someone")
    assert (tmp_path / "keep/folder").read_text() == f"{source}\n"


def test_update_refuses_links(run, source):
    (source / "broker/link").symlink_to("/etc/passwd")
    assert "links" in run("update.sh", "--from", source, stdin="yes\n", code=1)


def test_backup(run, tmp_path):
    key = os.urandom(32)
    v = Vault(tmp_path / "vault.db", key)
    for name, value in VALUES.items():
        v.set(name, value)
    (tmp_path / "policy.yaml").write_text("items: {}\n")
    out = tmp_path / "copy"
    run("backup.sh", "backup", out)
    assert out.stat().st_mode & 0o777 == 0o600 and Path(f"{out}.policy.yaml").exists()
    assert "exists" in run("backup.sh", "backup", out, code=1)
    said = run("backup.sh", "check-backup", out, stdin=f"{key.hex().upper()}\n")
    assert "holds 4 values" in said and not any(x in said for x in VALUES.values())
    assert "does not open" in run("backup.sh", "check-backup", out, stdin="0" * 64 + "\n", code=1)
    (tmp_path / "bad").write_bytes(b"nothing")
    assert "not a vault backup" in run("backup.sh", "check-backup", tmp_path / "bad", stdin=key.hex() + "\n", code=1)


def test_backup_data(tmp_path):
    key = os.urandom(32)
    Vault(tmp_path / "vault.db", key).set("ssn", VALUES["ssn"])
    (tmp_path / "key").write_text(key.hex())
    (tmp_path / "policy.yaml").write_text("items: {}\n")
    r = subprocess.run([sys.executable, "-m", "broker", "backup"], cwd=ROOT, capture_output=True, check=True, env={
        "APPROVE_DOMAIN": "a.example", "TRUST_STATE_DIR": str(tmp_path), "TRUST_POLICY": str(tmp_path / "policy.yaml"),
        "TRUST_KEY_FILE": str(tmp_path / "key")})
    from broker.vault import check_copy
    assert check_copy(r.stdout, key) == (["ssn"], [])


def test_deletes_stop_at_an_empty_variable():
    scripts = [ROOT / "admin/agents", *(f for d in (".", "admin", "web", "clients") for f in (ROOT / d).glob("*.sh"))]
    for f in scripts:
        for line in f.read_text().split("\n"):
            for command in re.findall(r"\brm(?:dir)? [^;&|]*", line.split("#")[0]):
                assert not re.search(r"\$(\w|\{\w+\})", command), f"{f.name}: {line}"


def test_scripts_do_not_use_the_test_program_for_rights():
    """Newer Ubuntu versions have one that ignores setfacl. Bash's own [[ -w ]] asks the system."""
    for f in (*(ROOT / "admin").iterdir(), *ROOT.glob("*.sh"), *(ROOT / "web").glob("*.sh")):
        assert not f.is_file() or not re.search(r"(as_\w+|--) test -[rwx]", f.read_text()), f.name


STUBS = {
    "runuser": 'shift 3; exec "$@"', "chown": "", "setfacl": "", "visudo": "", "pgrep": "exit 1",
    "getent": 'echo "x:x:1:1::$T/home/me:/bin/bash"', "useradd": 'mkdir -p "$T/home/agents"',
    "id": '[[ $1 != agents ]] || exit $([[ -d $T/home/agents ]]; echo $?); case $1 in -Gn) echo agents ;; -gn) echo me ;; *) exec /usr/bin/id "$@" ;; esac',
    "stat": "echo me",
    "sudo": '[[ $1 == -u ]] || exit 1; shift 3; exec "$@"',
    "trust-broker": 'if [[ $1 == status ]]; then echo "agents:   claude-code"; else echo tb_new; fi',
}


@pytest.fixture
def agents(tmp_path):
    """The set-up in a temporary folder, with one user playing both. The checks of real rights at the end are left out."""
    t = tmp_path
    for d in ("bin", "keep", "opt", "etc", "srv", "home/me/.claude/projects"):
        (t / d).mkdir(parents=True)
    for name, body in STUBS.items():
        (t / "bin" / name).write_text(f"#!/bin/bash\n{body}\n")
        (t / "bin" / name).chmod(0o755)
    (t / "opt/connect.sh").write_text(f'read -r x; echo "$1 $x $3" >> {t}/connected\n')
    (t / "etc/trust.env").write_text("MCP_PORT=1234\n")
    paths = (("/home/agents", f"{t}/home/agents"), ("/srv/", f"{t}/srv/"), ("/etc/trust-agents.conf", f"{t}/agents.conf"),
             ("/etc/sudoers.d/", f"{t}/etc/"), ("/usr/local/bin/", f"{t}/bin/"),
             ("/var/lib/trust-source", f"{t}/keep"), ("/etc/trust-broker/trust.env", f"{t}/etc/trust.env"),
             ("/opt/trust-broker/clients", f"{t}/opt"), ("export PATH=", f"export PATH={t}/bin:"), ("PATH=/", f"PATH={t}/bin:/"),
             ('-o "$YOU" -g "$(id -gn "$YOU")" ', ""), ("[[ $EUID -eq 0 ]]", "true"), ("[[ $(id -un) != agents ]]", "true"))
    (t / "admin").mkdir()
    for name in ("agents", "setup-agents.sh"):
        s = (ROOT / "admin" / name).read_text()
        if name == "setup-agents.sh":
            s = s[:s.index("closed=1")] + s[s.index("cat <<EOF\n\nNext"):]
        for old, new in paths:
            s = s.replace(old, new)
        (t / "admin" / name).write_text(s)
    env = {"PATH": f"{t}/bin:/usr/bin:/bin", "T": str(t), "SUDO_USER": "me", "HOME": f"{t}/home/me",
           "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a"}

    def call(*args, code=0, cwd=t):
        r = subprocess.run(list(map(str, args)), capture_output=True, text=True, env=env, cwd=cwd, timeout=30, stdin=subprocess.DEVNULL)
        assert r.returncode == code, r.stdout + r.stderr
        return r.stdout + r.stderr
    dev = t / "home/me/projects/broker"
    (dev / "admin").mkdir(parents=True)
    (dev / ".venv/bin").mkdir(parents=True)
    (dev / ".venv/bin/pytest").write_text(f"#!{dev}/.venv/bin/python\n")
    for f in ("setup-trust.sh", "trust.conf", "admin/setup-agents.sh"):
        (dev / f).write_text("one\n")
    (dev / ".gitignore").write_text("trust.conf\n.venv\n")
    call("git", "init", "-q", "-b", "main", dev)
    call("git", "-C", dev, "add", "-A")
    call("git", "-C", dev, "commit", "-qm", "first")
    key = re.sub("[^A-Za-z0-9]", "-", str(dev))
    (t / "home/me/.claude/projects" / key).mkdir()
    (t / "home/me/.claude/projects" / key / "talk.jsonl").write_text("talk")
    (t / "home/me/.claude/.credentials.json").write_text("login")
    (t / "home/me/.claude/settings.json").write_text(f'"{t}/home/me/x"')
    return t, dev, call


def test_agents_setup_release_and_undo(agents):
    t, dev, call = agents
    setup, release = t / "admin/setup-agents.sh", t / "srv/trust-release"
    claude = t / "home/me/.local/share/claude/versions/1.2"
    claude.parent.mkdir(parents=True)
    claude.write_text("program")
    (t / "home/me/.local/bin").mkdir()
    (t / "home/me/.local/bin/claude").symlink_to(claude)
    call("bash", setup, dev)
    home, seen = t / "home/agents", t / "home/agents/projects/broker"
    assert (home / ".local/bin/claude").read_text() == "program"
    assert (home / ".claude/projects" / re.sub("[^A-Za-z0-9]", "-", str(seen)) / "talk.jsonl").read_text() == "talk"
    assert not (home / ".claude/.credentials.json").exists() and (home / ".claude/settings.json").read_text() == f'"{home}/x"'
    assert (t / "connected").read_text() == "claude-code tb_new http://127.0.0.1:1234\n"
    assert (t / "keep/folder").read_text() == f"{release}\n" and (release / "trust.conf").read_text() == "one\n"
    assert f"{seen}/.venv/bin/python" in (dev / ".venv/bin/pytest").read_text()
    assert dev.is_symlink() and dev.resolve() == seen and not seen.is_symlink()
    old, = dev.parent.glob("broker.before-agents-*")
    assert f"{dev}/.venv/bin/python" in (old / ".venv/bin/pytest").read_text() and (old / "setup-trust.sh").read_text() == "one\n"
    call("bash", setup, dev)                                  # again: nothing twice
    assert len((t / "agents.conf").read_text().split("\n")) == 2 and len((t / "connected").read_text().split("\n")) == 2

    run = t / "bin/agents"
    assert call(run, "pwd", "-P", cwd=dev / "admin").strip() == str(seen / "admin")
    assert "up to date" in call(run, "release")
    (dev / "setup-trust.sh").write_text("two\n")
    assert "uncommitted" in call(run, "release") and (release / "setup-trust.sh").read_text() == "one\n"
    call("git", "-C", dev, "commit", "-qam", "second \x1b[2K")
    out = call(run, "release")
    assert "second ?[2K" in out and (release / "setup-trust.sh").read_text() == "two\n"
    call("git", "-C", dev, "commit", "-q", "--amend", "-m", "rewritten")
    assert "rewritten" in call(run, "release", code=1)

    call("bash", setup, "--undo")
    assert (dev / "setup-trust.sh").exists() and release.exists() and home.exists() and not seen.exists() and not dev.is_symlink()
    assert old.exists() and len(list(seen.parent.glob("broker.undone-*"))) == 1
    assert not run.exists() and not (t / "agents.conf").exists()
    assert f"{dev}/.venv/bin/python" in (dev / ".venv/bin/pytest").read_text()


@pytest.mark.parametrize("line", ["\t", "\t/home/agents/projects/x", "/\t/", "/etc\t/home/agents/projects/x"])
def test_agents_undo_refuses_a_damaged_list(agents, line):
    t, dev, call = agents
    (t / "home/agents").mkdir()
    (t / "agents.conf").write_text(line + "\n")
    assert "Nothing was changed" in call("bash", t / "admin/setup-agents.sh", "--undo", code=1)
    assert (t / "agents.conf").exists() and dev.exists()


def test_agents_setup_needs_a_commit(agents):
    t, dev, call = agents
    call("git", "-C", dev, "rm", "-q", "--cached", "admin/setup-agents.sh")
    call("git", "-C", dev, "commit", "-qm", "without")
    assert "Commit" in call("bash", t / "admin/setup-agents.sh", dev, code=1) and not (t / "home/agents").exists()


def test_agents_setup_keeps_the_original_if_the_copy_differs(agents):
    t, dev, call = agents
    s = (t / "admin/setup-agents.sh").read_text()
    changed = s.replace('-C "$part" -xf -', '-C "$part" --exclude=./trust.conf -xf -')
    assert changed != s
    (t / "admin/setup-agents.sh").write_text(changed)
    assert "differs" in call("bash", t / "admin/setup-agents.sh", dev, code=1)
    assert (dev / "trust.conf").exists() and not dev.is_symlink() and not (t / "agents.conf").exists()


@pytest.fixture
def menu(tmp_path):
    t = tmp_path
    (t / "bin").mkdir()
    for name in ("sudo", "sudoedit", "agents", "systemctl", "publish"):
        (t / "bin" / name).write_text(f'#!/bin/bash\necho "{name} $*" >> {t}/ran\n[[ "{name} $*" != "$FAIL"* || -z $FAIL ]]\n')
        (t / "bin" / name).chmod(0o755)
    s = (ROOT / "admin/menu.sh").read_text()
    for old, new in (("export PATH=", f"export PATH={t}/bin:"), ("AGENTS=/usr/local/bin/", f"AGENTS={t}/bin/"),
                     ("PUBLISH=/opt/trust-broker/admin/publish.sh", f"PUBLISH={t}/bin/publish"), ("[[ $(id -un) != agents ]]", "true")):
        assert old in s
        s = s.replace(old, new)
    (t / "menu").write_text(s)

    def go(*args, keys="", fail="", code=0):
        (t / "ran").write_text("")
        r = subprocess.run(["bash", t / "menu", *args], input=keys, capture_output=True, text=True, timeout=10,
                           env={"HOME": str(t), "FAIL": fail, "PATH": "/usr/bin:/bin"})
        assert r.returncode == code, r.stdout + r.stderr
        ran = (t / "ran").read_text().replace(f"{t}/bin/", "").replace("/usr/local/bin/", "").split("\n")[:-1]
        return ran, r.stdout + r.stderr
    return go


def test_menu_deploys(menu):
    both = ["agents release", "sudo trust-broker update"]
    assert menu("deploy")[0] == menu(keys="1\nq\n")[0] == menu(keys="deploy\n")[0] == both
    ran, out = menu(keys="1\n", fail="agents release")          # an older release is not installed instead
    assert ran == both[:1] and "did not finish" in out
    menu("deploy", fail="agents release", code=1)


def test_menu_other_choices(menu, tmp_path):
    ran, out = menu(keys="99\nrm -rf x\n\n$(touch /tmp/x)\nq\n")
    assert ran == [] and out.count("There is no") == 3
    menu("nothing", code=1)
    menu("deploy", "more", code=1)
    assert menu("policy", keys="yes\n")[0] == ["sudoedit /etc/trust-broker/policy.yaml", "sudo trust-broker check-policy", "sudo systemctl restart trust-broker"]
    assert len(menu("policy", keys="no\n")[0]) == 2
    ran, out = menu("policy", keys="yes\n", fail="sudo /usr/local/bin/trust-broker check-policy", code=1)      # wrong: no restart
    assert len(ran) == 2 and "mistake" in out
    assert menu("web", keys="off\n")[0][-1] == "sudo trust-broker web off" and len(menu("web", keys="\n")[0]) == 1
    assert "No backups" in menu("check", code=1)[1]
    ran = menu("backup", keys="yes\n")[0]
    file = ran[0].removeprefix("sudo trust-broker backup ")
    assert file.startswith(f"{tmp_path}/trust-backups/vault-") and ran[1] == f"sudo trust-broker check-backup {file}"
    assert (tmp_path / "trust-backups").stat().st_mode & 0o777 == 0o700
    for name in ("vault-20260101-000000.db", "vault-20270101-000000.db", "vault-20260601-000000.db"):
        (tmp_path / "trust-backups" / name).touch()
    assert menu("check")[0][0].endswith("vault-20270101-000000.db")


@pytest.fixture
def command(tmp_path):
    """The 'trust-broker' command, as the installer writes it."""
    s = (ROOT / "setup-trust.sh").read_text()
    body = re.search(r"write_file /usr/local/bin/trust-broker 755 <<EOF\n(.*?\n)EOF\n", s, re.S)[1]
    text = subprocess.run(["bash"], input=f"APP={ROOT} ETC=/e STATE=/s CRED=/c TRUST_USER=u\ncat <<EOF\n{body}EOF\n",
                          capture_output=True, text=True, check=True).stdout

    def go(*args, root=True):
        script = text.replace("[[ $EUID -eq 0 ]]", str(root).lower()).replace("exec systemd-run", "echo RUN").replace(f"exec {ROOT}", "echo RUN ")
        r = subprocess.run(["bash", "-c", script, "trust-broker", *args], capture_output=True, text=True, timeout=10)
        return r.returncode, r.stdout + r.stderr
    return go


def test_help(command):
    text = (ROOT / "admin/help.txt").read_text()
    for args in ((), ("help",), ("--help",), ("-h",)):
        assert command(*args, root=False) == (0, text)
    assert command("status", root=False)[0] == 1
    code, out = command("stauts")
    assert code == 1 and "trust-broker help" in out and "RUN" not in out
    part = text[text.index("Look"):text.index("As yourself")]
    listed = set(re.findall(r"^  ([a-z-]+)", part, re.M)) - {"help"}
    for name in listed:
        assert command(name, "x")[1].startswith("RUN"), name
    known = set(re.findall(r'add_parser\("([a-z-]+)"', (ROOT / "broker/__main__.py").read_text())) | {"client-add", "client-remove", "passkey-remove", "scan"}
    assert known - {"serve"} <= listed and max(map(len, text.split("\n"))) <= 110


def test_menu_ends_with_an_agent_session(menu, tmp_path):
    for name, command in (("claude", "agents claude"), ("resume", "agents claude --resume")):
        for go in (lambda **k: menu(keys=f"{name}\ndeploy\n", **k), lambda **k: menu(name, **k)):
            ran, out = go()
            assert ran == [command]                                   # nothing after it, so no password prompt
            assert out.index("Do not type your password") < out.index("$ ") < out.index("The menu is closed")
            assert go(fail=command, code=1)[0] == [command]           # also when it ends with an error
    (tmp_path / "bin/agents").unlink()
    assert "no user of their own" in menu("claude", code=1)[1]


@pytest.fixture
def publish(tmp_path):
    """The publish script with real Git repositories. The 'cleaning' replaces the word secret."""
    t = tmp_path
    env = {"HOME": str(t), "PATH": "/usr/bin:/bin", **{f"GIT_{who}_{k}": v for who in ("AUTHOR", "COMMITTER") for k, v in
           (("NAME", "Me"), ("EMAIL", "me@example.com"), ("DATE", "2026-01-01T00:00:00Z"))}}

    def sh(script, keys="", code=0):
        r = subprocess.run(["bash", "-c", script], input=keys, capture_output=True, text=True, timeout=20, env=env, cwd=t)
        assert r.returncode == code, r.stdout + r.stderr
        return r.stdout + r.stderr
    (t / "agents").write_text(f'#!/bin/bash\ncd {t}/dev && exec "$@"\n')
    (t / "clean").write_text(f"""#!/bin/bash
set -e
git clone -q --no-local -b main {t}/dev "$1"; cd "$1"
FILTER_BRANCH_SQUELCH_WARNING=1 git filter-branch --tree-filter 'sed -i s/secret/removed/ a' main >/dev/null 2>&1
git bundle create -q "$1.bundle" main
""")
    sh("chmod +x agents clean; git init -q -b main dev; cd dev; echo one secret > a; git add a; git commit -qm First; cd ..; "
       "./clean $PWD/first; git clone -q --bare first public; git clone -q public mine; mkdir bin")
    s = (ROOT / "admin/publish.sh").read_text()
    assert "AGENTS=/usr/local/bin/agents" in s
    (t / "publish").write_text(s.replace("AGENTS=/usr/local/bin/agents", f"AGENTS={t}/agents"))
    return t, sh


def test_publish(publish):
    t, sh = publish
    paths = f"{t}/clean\n{t}/mine\n"
    assert "full paths" in sh("bash publish", "clean\nmine\n", 1) and "not a Git clone" in sh("bash publish", f"{t}/clean\n{t}/dev/x\n", 1)
    assert "Nothing to publish" in sh("bash publish", paths)
    before = sh("git -C public rev-parse main")
    sh("cd dev; echo two secret >> a; git commit -qam Second; echo 'three \u202e' >> a; git commit -qam Third; echo x > new")
    for keys in ("", "no\n", "y\n"):
        out = sh("bash publish", keys, 1)
        assert "Nothing was published" in out and sh("git -C public rev-parse main") == before
    assert "uncommitted" in out and "+two removed" in out and "\\u{202e}" in out and out.index("Second") < out.index("Third")
    assert "Published." in sh("bash publish", "yes\n")
    assert sh("git -C public log --format=%s main").split() == ["Third", "Second", "First"]
    assert sh("git -C mine rev-parse HEAD") == sh("git -C public rev-parse main") and "secret" not in sh("git -C public log -p main")
    assert "Nothing to publish" in sh("bash publish")


def test_publish_stops_when_something_is_wrong(publish):
    t, sh = publish
    sh(f"mkdir .config; printf '%s\\t%s\\n' {t}/clean {t}/mine > .config/trust-publish")
    before = sh("git -C public rev-parse main")
    sh("cd dev; echo other > a; git commit -q --amend -am Rewritten")
    assert "does not continue" in sh("bash publish", "yes\n", 1)
    sh("echo 'echo Personal details are left; exit 1' > clean")
    assert "Personal details are left" in sh("bash publish", "yes\n", 1)
    sh("echo broken > .config/trust-publish")
    assert "is wrong" in sh("bash publish", "yes\n", 1)
    assert sh("git -C public rev-parse main") == before


def test_menu_publishes(menu):
    assert menu("publish")[0] == menu(keys="publish\nq\n")[0] == ["publish "]
    assert "did not finish" in menu(keys="publish\n", fail="publish")[1]
