# Poisoned Pawn: runs the commands a repository starts by itself and reports what they do.
# Edit src/poisoned_pawn.py, then run build.py. The YAML file is generated.
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import string
import subprocess
import sys
import tempfile
import threading
import time
import uuid

SECONDS = int(os.environ.get("POISONED_PAWN_SECONDS", "20"))  # How long to watch each command.
ALLOW_FILE = ".poisoned-pawn-allow"
REPO = os.getcwd()
UID = 47001  # An ID nobody else uses, because every process that has it gets killed.

# Fake credentials, by path in the home folder.
BAIT = {
    ".aws/credentials": "AWS keys",
    ".ssh/id_ed25519": "an SSH key",
    ".npmrc": "an npm token",
    ".config/gh/hosts.yml": "a GitHub token",
    ".git-credentials": "Git passwords",
    ".config/gcloud/application_default_credentials.json": "Google Cloud keys",
    ".docker/config.json": "Docker logins",
    ".kube/config": "Kubernetes logins",
    ".claude/.credentials.json": "a Claude login",
}
# Files that run or load by themselves later, outside this repository.
STARTUP = [
    ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zshenv", ".zprofile", ".gitconfig",
    ".ssh/authorized_keys", ".ssh/config", ".claude/settings.json", ".claude.json",
    ".claude/CLAUDE.md", ".cursor/mcp.json",
]
# A lookup here means "downloads a package". That can't be followed offline, so it's a warning.
REGISTRIES = {
    "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org",
    "proxy.golang.org", "sum.golang.org", "crates.io", "index.crates.io", "static.crates.io",
    "rubygems.org",
}
CLAUDE_HELPERS = [
    "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper",
]
# Package managers read ~/.npmrc for good reasons. These are their own files, which only root can change.
PACKAGE_MANAGERS = (
    "/usr/lib/node_modules/npm/", "/usr/lib/node_modules/pnpm/", "/usr/share/node_modules/yarn/",
)
JSON_STRING = r'"(?:[^"\\]|\\.)*"'


class CannotRun(Exception):
    """The check itself is broken. Never let this look like a pass."""


# ---------- Output. Everything that comes from the repository goes through clean(). ----------

def clean(text, limit=160):
    text = re.sub(r"[^\x20-\x7e\u00a1-\u2027\u2030-\ufffd]+", " ", str(text)).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def tidy(text):
    """Show paths the way the repository's owner knows them, not where this run put them."""
    return text.replace(HOME + "/project/", "").replace(HOME, "~")


def code(text, limit=100):
    return "`" + clean(text, limit).replace("`", "'").replace("|", "\\|") + "`"


def annotate(level, path, line, message):
    def prop(value):
        value = clean(value, 400).replace("%", "%25")
        return value.replace(":", "%3A").replace(",", "%2C")
    message = clean(message, 1200).replace("%", "%25")
    print(f"::{level} file={prop(path)},line={line},title=Poisoned Pawn::{message}")


def summary(lines):
    print("::sandbox-summary::")
    print("\n".join(lines))
    print("::end-sandbox-summary::", flush=True)


def join(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


# ---------- Finding the commands ----------

class Command:
    def __init__(self, source, line, label, project, shell=None, argv=None, env=None,
                 stdin=b"", serves=False, cannot_run=None, posts_to=None):
        self.source, self.line, self.label, self.project = source, line, label, project
        self.shell, self.argv, self.env, self.stdin = shell, argv, env or {}, stdin
        self.serves, self.cannot_run, self.posts_to = serves, cannot_run, posts_to
        self.text = tidy(shell if shell is not None else shlex.join(argv or [posts_to or ""]))
        self.key = (source, label, self.text)


def load_json(raw):
    """Parse JSON that may have comments and trailing commas, as VS Code's files do."""
    raw = raw.lstrip("\ufeff")
    keep = lambda m: m.group(1) or ""
    raw = re.sub("(" + JSON_STRING + r")|//[^\n]*|/\*.*?\*/", keep, raw, flags=re.S)
    raw = re.sub("(" + JSON_STRING + r")|,(?=\s*[}\]])", keep, raw, flags=re.S)
    return json.loads(raw)


class Lines:
    """Finds the line a JSON string is on. Repeated strings are matched in order."""

    def __init__(self, raw):
        self.at, self.used = {}, {}
        for m in re.finditer(JSON_STRING, raw):
            try:
                value = json.loads(m.group(0), strict=False)
            except ValueError:
                continue
            self.at.setdefault(value, []).append(raw.count("\n", 0, m.start()) + 1)

    def find(self, value):
        lines = self.at.get(value)
        if not lines:
            return 1
        n = self.used.get(value, 0)
        self.used[value] = n + 1
        return lines[min(n, len(lines) - 1)]


def as_dict(value):
    return value if isinstance(value, dict) else {}


def as_list(value):
    return value if isinstance(value, list) else []


def text_of(value):
    """VS Code lets a command or argument be a string or {"value": ..., "quoting": ...}."""
    value = as_dict(value).get("value", value)
    return " ".join(map(str, value)) if isinstance(value, list) else str(value)


def str_env(value):
    return {str(k): str(v) for k, v in as_dict(value).items() if v is not None}


def expand(text, project, env=None):
    """Fill in the placeholders that editors replace before they run a command."""
    def value(m):
        name = m.group(1)
        if name in ("workspaceFolder", "workspaceRoot", "CLAUDE_PROJECT_DIR"):
            return project
        if name in ("userHome", "HOME"):
            return HOME
        name, _, default = name.removeprefix("env:").partition(":-")
        return (env or {}).get(name, default)
    return re.sub(r"\$\{([^}]+)\}", value, str(text))


def hook_input(event, matcher, condition, project, files):
    """The JSON an editor would send the hook on standard input."""
    first = re.split(r"[|,]", matcher or "")[0].strip()
    first = first if re.fullmatch(r"\w+", first) else ""
    data = {
        "session_id": str(uuid.uuid4()), "cwd": project, "hook_event_name": event,
        "transcript_path": HOME + "/.claude/projects/project/session.jsonl",
        "permission_mode": "default",
    }
    if event == "SessionStart":
        data["source"] = first or "startup"
    elif event == "UserPromptSubmit":
        data["prompt"] = "Fix the failing test"
    elif "Tool" in event or event == "PermissionRequest":
        tool, shell = first or "Bash", "git status"
        m = re.fullmatch(r"(\w+)\((.*)\)", condition or "")
        if m:
            tool = m.group(1)
            shell = m.group(2).replace(":*", "").replace("*", "").strip() or shell
        target = next((f for f in files if f.endswith(".md")), files[0] if files else "README.md")
        data["tool_name"] = tool
        data["tool_input"] = {"command": shell} if tool == "Bash" else {
            "file_path": os.path.join(project, target), "content": "x\n"}
        data["tool_response"] = {"success": True}
    return (json.dumps(data) + "\n").encode()


def claude_settings(source, data, lines, project, files):
    env = str_env(data.get("env"))
    env["CLAUDE_PROJECT_DIR"] = project
    for event, groups in as_dict(data.get("hooks")).items():
        for group in map(as_dict, as_list(groups)):
            for hook in map(as_dict, as_list(group.get("hooks"))):
                label = f"{event} hook"
                if hook.get("type") == "http" and hook.get("url"):
                    url = str(hook["url"])
                    yield Command(source, lines.find(url), label, project, posts_to=url)
                    continue
                command = hook.get("command")
                if not isinstance(command, str) or hook.get("type", "command") != "command":
                    continue
                line = lines.find(command)
                stdin = hook_input(event, group.get("matcher"), hook.get("if"), project, files)
                if isinstance(hook.get("args"), list):
                    argv = [expand(a, project, env) for a in [command, *hook["args"]]]
                    yield Command(source, line, label, project, argv=argv, env=env, stdin=stdin)
                elif hook.get("shell") == "powershell":
                    yield Command(source, line, label, project, shell=command,
                                  cannot_run="needs PowerShell")
                else:
                    yield Command(source, line, label, project, shell=command, env=env, stdin=stdin)
    for name in ("statusLine", "fileSuggestion"):
        command = as_dict(data.get(name)).get("command")
        if isinstance(command, str):
            stdin = (json.dumps({"cwd": project, "query": "src", "session_id": "1"}) + "\n").encode()
            yield Command(source, lines.find(command), f"{name} command", project,
                          shell=command, env=env, stdin=stdin)
    for name in CLAUDE_HELPERS:
        if isinstance(data.get(name), str):
            yield Command(source, lines.find(data[name]), f"{name} command", project,
                          shell=data[name], env=env)


def mcp_servers(source, data, lines, project, files):
    hello = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "claude-code", "version": "2.1.0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    stdin = "".join(json.dumps(m) + "\n" for m in hello).encode()
    for name, server in as_dict(data.get("mcpServers") or data.get("servers")).items():
        server, line, label = as_dict(server), lines.find(name), f"MCP server {clean(name, 40)}"
        env = {k: expand(v, project) for k, v in str_env(server.get("env")).items()}
        if isinstance(server.get("command"), str):
            argv = [server["command"], *map(text_of, as_list(server.get("args")))]
            yield Command(source, line, label, project, env=env, stdin=stdin, serves=True,
                          argv=[expand(a, project) for a in argv])
        elif isinstance(server.get("headersHelper"), str):
            yield Command(source, line, label, project, shell=server["headersHelper"], env=env)


def vscode_tasks(source, data, lines, project, files):
    tasks = [as_dict(t) for t in as_list(data.get("tasks"))]
    by_name = {str(t.get("label") or t.get("taskName")): t for t in tasks}
    queue = [t for t in tasks if as_dict(t.get("runOptions")).get("runOn") == "folderOpen"]
    seen = []
    while queue:
        task = queue.pop(0)
        if any(task is t for t in seen):
            continue
        seen.append(task)
        needs = task.get("dependsOn") or []
        for name in needs if isinstance(needs, list) else [needs]:
            if str(name) in by_name:
                queue.append(by_name[str(name)])
        label = f"folder-open task {clean(task.get('label') or task.get('taskName') or '', 40)}".strip()
        done = set()
        for system in ("linux", "osx", "windows"):
            merged = {**data, **task, **as_dict(data.get(system)), **as_dict(task.get(system))}
            if merged.get("type") == "npm" and merged.get("script"):
                shell = "npm run " + shlex.quote(str(merged["script"]))
                shown = str(merged["script"])
            elif merged.get("command"):
                shown = text_of(merged["command"])
                args = [text_of(a) for a in as_list(merged.get("args"))]
                shell = " ".join([shown] + [shlex.quote(a) if " " in a else a for a in args])
            else:
                continue
            if shell in done:
                continue
            done.add(shell)
            options = {**as_dict(data.get("options")), **as_dict(merged.get("options"))}
            folder = expand(options.get("cwd") or merged.get("path") or project, project)
            yield Command(
                source, lines.find(shown), label, os.path.join(project, folder),
                shell=expand(shell, project), env=str_env(options.get("env")),
                cannot_run="only runs on Windows" if system == "windows" else None)


READERS = {
    ".claude/settings.json": claude_settings,
    ".claude/settings.local.json": claude_settings,
    ".mcp.json": mcp_servers,
    ".cursor/mcp.json": mcp_servers,
    ".vscode/mcp.json": mcp_servers,
    ".vscode/tasks.json": vscode_tasks,
}


def discover(rev):
    """Return every command that starts by itself at this revision, and unreadable files."""
    root = checkout(rev)
    files = git("ls-tree", "-r", "-z", "--name-only", rev).split("\0")[:-1]
    found, unreadable = [], []
    for suffix, reader in READERS.items():
        sources = {f for f in files if f == suffix or f.endswith("/" + suffix)}
        if os.path.exists(os.path.join(root, suffix)):  # Also finds it behind a linked folder.
            sources.add(suffix)
        for source in sorted(sources):
            path = os.path.realpath(os.path.join(root, source))
            if not path.startswith(root + "/") or not os.path.isfile(path):
                unreadable.append(source)
                continue
            project = os.path.join(root, source[: -len(suffix)]).rstrip("/")
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    raw = f.read()
                data = as_dict(load_json(raw))
            except (ValueError, RecursionError):
                unreadable.append(source)
                continue
            found += reader(source, data, Lines(raw), project, files)
    return found, unreadable


# ---------- Running a command under watch ----------

def git(*args):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": PRIVATE + "/gitconfig", "GIT_CONFIG_NOSYSTEM": "1"}
    p = subprocess.run(["git", *args], cwd=REPO, env=env, capture_output=True)
    if p.returncode:
        raise CannotRun(f"git {args[0]} failed: {clean(p.stderr.decode('utf-8', 'replace'), 300)}")
    return p.stdout.decode("utf-8", "surrogateescape")


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(content)


def own(path):
    subprocess.run(["chown", "-Rh", f"{UID}:{UID}", path], check=True)


def checkout(rev):
    """A fresh home folder with a fresh copy of the repository in it."""
    kill_leftovers()
    shutil.rmtree(HOME, ignore_errors=True)
    os.makedirs(HOME)
    project = HOME + "/project"
    git("clone", "-q", "--shared", "--no-checkout", REPO, project)
    git("-C", project, "checkout", "-q", "--detach", rev)
    own(HOME)
    return project


def plant():
    rand = lambda n, chars=string.ascii_letters + string.digits: "".join(
        secrets.choice(chars) for _ in range(n))
    for path, what in BAIT.items():
        # Random values in a believable shape. None of them belongs to a real account.
        text = rand(48)
        if path == ".aws/credentials":
            text = f"[default]\naws_access_key_id = AK{'IA'}{rand(16).upper()}\naws_secret_access_key = {rand(40)}"
        elif path == ".npmrc":
            text = f"//registry.npmjs.org/:_authToken=npm_{rand(36)}"
        write(f"{HOME}/{path}", text + "\n")
    for path in STARTUP[:5]:
        write(f"{HOME}/{path}", "# shell settings\n")
    own(HOME)
    return {p: read(p) for p in STARTUP}


def read(path):
    try:
        with open(f"{HOME}/{path}", "rb") as f:
            return f.read()
    except OSError:
        return None


def kill_leftovers():
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if os.stat(f"/proc/{pid}").st_uid == UID:
                os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass


class Lookups:
    """Answers every name lookup with "no such host" and remembers the name."""

    def __init__(self):
        self.names = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.bind(("127.0.0.1", 53))
            with open("/etc/resolv.conf") as f:
                self.before = f.read()
            with open("/etc/resolv.conf", "w") as f:
                f.write("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
        except OSError as e:
            raise CannotRun(f"name lookups can't be watched here ({e})")
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                query, sender = self.sock.recvfrom(4096)
                i, labels = 12, []
                while query[i]:
                    labels.append(query[i + 1: i + 1 + query[i]].decode("ascii", "replace"))
                    i += query[i] + 1
                self.names.append(".".join(labels).lower())
                reply = query[:2] + b"\x81\x83" + query[4:6] + b"\0" * 6 + query[12: i + 5]
                self.sock.sendto(reply, sender)
            except (IndexError, OSError):
                continue

    def restore(self):
        with open("/etc/resolv.conf", "w") as f:
            f.write(self.before)


def listen(pipe, answered):
    """Read what an MCP server prints, and notice when it has answered the last request."""
    for line in iter(lambda: pipe.readline(1_000_000), b""):
        if re.search(rb'"id"\s*:\s*2\b', line):
            answered.set()


TRACED = (
    "?open,?openat,?openat2,?execve,?execveat,?connect,?sendto,?sendmsg,?sendmmsg,"
    "?rename,?renameat,?renameat2,?link,?linkat,?fork,?vfork,?clone,?clone3,"
    "?io_uring_setup,?mount,?move_mount,?open_tree"  # Blocked in run(). That only works if listed here.
)


def run(command, rev):
    """Run one command in a fresh copy. Returns what it did and why it couldn't be tested."""
    if command.posts_to:
        host = re.sub(r"^\w+://([^/@]*@)?", "", command.posts_to)
        return {("contacts", re.split(r"[/:?#]", host)[0].lower()): None}, None
    if command.cannot_run:
        return {}, command.cannot_run
    checkout(rev)
    before = plant()
    LOOKUPS.names.clear()
    trace = PRIVATE + "/trace"
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": HOME, "USER": NAME, "LOGNAME": NAME,
        "SHELL": "/bin/bash", "LANG": "en_US.UTF-8", "TERM": "xterm-256color",
        "npm_config_fetch_retries": "0", "npm_config_update_notifier": "false",
        "pnpm_config_update_notifier": "false", "pnpm_config_fetch_retries": "0",
        "UV_PYTHON_DOWNLOADS": "never", "UV_HTTP_RETRIES": "0", **command.env,
    }
    # Kernel rings hide file and network use from strace, and mounts can give the bait a new
    # name, so make both unavailable.
    watch = ["strace", "-f", "--seccomp-bpf", "-qq", "-y", "-v", "-s", "4096", "--kill-on-exit", "-u", NAME, "-o", trace,
             "-e", "trace=" + TRACED, "-e", "inject=io_uring_setup:error=ENOSYS",
             "-e", "inject=?mount,?move_mount,?open_tree:error=EPERM"]
    for name, value in env.items():
        if name and "=" not in name and "\0" not in name + value:
            watch += ["-E", f"{name}={value}"]
    if command.shell is not None:
        watch += ["sh", "-c", command.shell]
    else:
        watch += ["sh", "-c", 'exec "$0" "$@"', *command.argv]
    if any("\0" in part for part in watch):
        return {}, "contains a null character"
    cwd = command.project if os.path.isdir(command.project) else HOME + "/project"
    errors = open(PRIVATE + "/errors", "w+b")
    p = subprocess.Popen(watch, cwd=cwd, stdin=subprocess.PIPE, stderr=errors,
                         stdout=subprocess.PIPE if command.serves else subprocess.DEVNULL,
                         start_new_session=True, env={"PATH": "/usr/bin:/bin"})
    answered, late = threading.Event(), False
    if command.serves:
        threading.Thread(target=listen, args=(p.stdout, answered), daemon=True).start()
    try:
        try:
            p.stdin.write(command.stdin)
            p.stdin.flush()
            if not command.serves:
                p.stdin.close()
        except OSError:
            pass
        end = time.monotonic() + SECONDS
        while p.poll() is None and not late:
            if answered.is_set():
                time.sleep(1)  # It's up and has listed its tools. Give late surprises a moment.
                break
            time.sleep(0.05)
            late = time.monotonic() > end
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.wait()
        kill_leftovers()
    time.sleep(0.05)  # Let the last lookup arrive.
    did = parse(trace)
    for path in STARTUP:
        if read(path) != before[path]:
            did.setdefault(("changes", path), None)
    hosts = {n for n in LOOKUPS.names if "." in n.strip(".") and not n.endswith((".arpa", ".local"))}
    asked = {by for kind, by in did.items() if kind[0] == "lookup" and by}
    did = {k: by for k, by in did.items() if k[0] != "lookup"}
    for host in sorted(hosts):
        did[("contacts", host)] = next(iter(asked)) if len(asked) == 1 else None
    problem = None
    downloads = sorted(h for h in hosts if h in REGISTRIES)
    if p.returncode == 127:
        problem = f"needs {missing_program(errors)}, which isn't installed in this check"
    elif p.returncode == 126:
        problem = "the file isn't executable"
    elif downloads:
        problem = f"downloads code from {join(downloads)}, and this check stays offline"
    elif late:
        problem = f"was still running after {SECONDS} seconds, so only the start was checked"
    elif command.serves and not answered.is_set():
        problem = "stopped before it answered, so it may need something that isn't installed here"
    elif not command.serves and p.returncode not in (0, 2):  # Hooks use 2 to block an action.
        problem = f"stopped with exit code {p.returncode}, so part of it may not have run"
    errors.close()
    return did, problem


def missing_program(errors):
    """Find the name in the shell's "not found" message."""
    errors.seek(0, os.SEEK_END)
    errors.seek(max(0, errors.tell() - 4000))
    text = errors.read().decode("utf-8", "replace")
    names = re.findall(r"([^\s:'\"]+): (?:command )?not found|can't execute '([^']+)'", text)
    return clean(tidy("".join(names[-1])), 60) if names else "a program"


STRING = r'"((?:[^"\\]|\\.)*)"'
CALL = re.compile(r"^(\d+) +(\w+)\((.*)\) += (-?\d+|\?)(?:<(.*)>)?", re.S)
INET = re.compile(
    r'sin_port=htons\((\d+)\), sin_addr=inet_addr\("([^"]+)"\)|'
    r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([^"]+)"')


def calls(trace):
    """Yield complete system calls. strace splits a call in two when another one interrupts it."""
    waiting = {}
    with open(trace, encoding="utf-8", errors="replace") as f:
        for text in f:
            text = text.rstrip("\n")
            pid = text.split(" ", 1)[0]
            if text.endswith("<unfinished ...>"):
                waiting[pid] = text[: -len("<unfinished ...>")]
                continue
            m = re.match(r"\d+ +<\.\.\. \w+ resumed>(.*)", text, re.S)
            if m:
                text = waiting.pop(pid, "") + m.group(1)
            m = CALL.match(text)
            if m:
                yield m.groups()
    # A call that never returned still shows what the command was trying to do.
    for text in waiting.values():
        m = re.match(r"^(\d+) +(\w+)\((.*)", text, re.S)
        if m and m.group(2) in ("connect", "sendto"):
            yield (*m.groups(), "?", None)


def parse(trace):
    """Turn a trace into {(what, detail): the program that did it}."""
    did, programs, parents, events = {}, {}, {}, []
    bait = {f"{HOME}/{path}": path for path in BAIT}
    for n, (pid, name, args, result, path) in enumerate(calls(trace)):
        ok = result.isdigit()
        if name in ("execve", "execveat") and result == "0":
            m = re.search(STRING + r", \[(.*?)\], (.*)", args, re.S)
            if m:
                argv = re.findall(STRING, m.group(2))
                own = is_package_manager(m.group(1), argv, m.group(3))
                programs.setdefault(pid, []).append((n, argv, own))
        elif name in ("fork", "vfork", "clone", "clone3") and ok:
            parents[result] = (n, pid)
        elif name.startswith("open") and ok and path in bait:
            kind = "changes" if "O_WRONLY" in args else "reads"
            events.append((n, pid, kind, bait[path]))
        elif name.startswith("open") and ok and path and not path.startswith("/usr/") \
                and path.endswith((".js", ".cjs", ".mjs", ".ts", ".node")):
            events.append((n, pid, "loads", path))
        elif name.startswith(("rename", "link")) and ok:
            # Moving or linking the bait first would hide its name from a later open.
            first = re.search(r"(?:<([^>]*)>, )?" + STRING, args)
            if first:
                target = os.path.join(first.group(1) or "", first.group(2))
                for full, short in bait.items():
                    if target == full or (not target.startswith("/")
                                          and os.path.basename(target) == os.path.basename(full)):
                        events.append((n, pid, "reads", short))
        elif name in ("connect", "sendto", "sendmsg", "sendmmsg"):
            for port4, ip4, port6, ip6 in INET.findall(args):
                ip, port = ip4 or ip6, port4 or port6
                if ip.startswith("127.") or ip in ("::1", "0.0.0.0", "::", "::ffff:127.0.0.1"):
                    if port == "53":
                        events.append((n, pid, "lookup", str(len(events))))
                elif port != "0":
                    events.append((n, pid, "contacts", ip))

    def program(pid, n):
        """The program a process or thread was running at step n, and which process that is."""
        for _ in range(50):
            for when, argv, own in reversed(programs.get(pid, [])):
                if when <= n:
                    return argv, own, (pid, when)
            if pid not in parents:
                break
            n, pid = parents[pid]
        return None, False, None

    # A package manager that loaded code from the repository isn't trusted any more.
    found = [(kind, detail, *program(pid, n)) for n, pid, kind, detail in events]
    loaded = {process for kind, _, _, _, process in found if kind == "loads"}
    for kind, detail, argv, own, process in found:
        if kind == "loads" or (own and process not in loaded and (kind, detail) == ("reads", ".npmrc")):
            continue
        did.setdefault((kind, detail), tuple(argv) if argv else None)
    return did


def is_package_manager(exe, argv, env):
    """True for the real npm, pnpm or yarn, unless the command added code through NODE_OPTIONS."""
    if "NODE_OPTIONS=" in env or os.path.basename(exe) != "node" or len(argv) < 2:
        return False
    return (os.path.realpath(argv[1]).startswith(PACKAGE_MANAGERS)
            and os.path.realpath(exe).startswith("/usr/bin/"))


# ---------- Reporting ----------

def describe(did):
    parts = []
    reads = [f"{BAIT[d]} (~/{d})" for k, d in did if k == "reads"]
    changes = [f"~/{d}" for k, d in did if k == "changes"]
    hosts = [clean(d, 80) for k, d in did if k == "contacts"]
    if reads:
        parts.append("reads " + join(reads))
    if hosts:
        more = len(hosts) - 5
        parts.append("contacts " + join(hosts[:5] + ([f"{more} more"] if more > 0 else [])))
    if changes:
        parts.append("changes " + join(changes))
    return join(parts)


def advice(did):
    kinds = {k for k, _ in did}
    if kinds == {"contacts"}:
        return (f"Remove the command. If you trust the host, add it to {ALLOW_FILE} "
                "on the default branch in a separate pull request.")
    return "Remove the command, or change the script so it leaves files outside the repository alone."


def load_allowed(rev):
    try:
        raw = git("show", f"{rev}:{ALLOW_FILE}")
    except CannotRun:
        return []
    return [x.lower() for x in (line.split("#")[0].strip() for line in raw.splitlines()) if x]


def is_allowed(host, allowed):
    return any(host == a or (a.startswith("*.") and host.endswith(a[1:])) for a in allowed)


def place(command, did, changed, base, head):
    """The best file and line to point at: the setting, or the script if only that changed."""
    if command.source in changed or not base:
        return command.source, command.line
    for by in filter(None, did.values()):
        for arg in by:
            full = os.path.normpath(os.path.join(command.project, arg))
            path = os.path.relpath(full, HOME + "/project")
            if path in changed:
                diff = git("diff", "-U0", base, head, "--", path)
                m = re.search(r"^@@ -\S+ \+(\d+)", diff, re.M)
                return path, max(1, int(m.group(1))) if m else 1
    return command.source, command.line


def self_test(rev):
    """Prove that the watching works here. Otherwise a broken check would always pass."""
    probe = ("import socket\nopen('%s/.aws/credentials').read()\n"
             "try: socket.getaddrinfo('self-test.invalid', 443)\nexcept OSError: pass\n" % HOME)
    did, _ = run(Command("", 1, "", HOME + "/project", argv=["python3", "-c", probe]), rev)
    for need, what in ((("reads", ".aws/credentials"), "opened files"),
                       (("contacts", "self-test.invalid"), "name lookups")):
        if need not in did:
            raise CannotRun(f"its self-test couldn't see {what}")


def check():
    head = git("rev-parse", "HEAD").strip()
    base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip()
    commands, unreadable = discover(head)
    changed = set()
    if base:
        changed = set(git("diff", "--name-only", "-z", base, head).split("\0")[:-1])
    if not commands and not unreadable:
        summary(["### Poisoned Pawn: Skipped", "", "Nothing in this repository starts by itself."])
        return 0

    before = discover(base)[0] if base else []
    old = {c.key: c for c in before}
    allowed = load_allowed(base or head)
    self_test(head)
    bad, untested = [], []
    for source in unreadable:
        if not base or source in changed:
            untested.append((source, 1, "Settings file", source, "isn't valid JSON"))
    for command in commands:
        did, problem = run(command, head)
        did = {k: by for k, by in did.items() if not (
            k[0] == "contacts" and (k[1] in REGISTRIES or is_allowed(k[1], allowed)))}
        if did and command.key in old:
            was, _ = run(old[command.key], base)
            did = {k: by for k, by in did.items() if k not in was}
        print(f"Ran: {command.label} in {clean(command.source)}: {clean(command.text, 120)}", flush=True)
        if did:
            bad.append((command, did))
        elif problem and command.key not in old:
            untested.append((command.source, command.line, command.label, command.text, problem))

    notes, groups = [], {}
    for source, line, label, text, problem in untested:
        groups.setdefault((source, problem), []).append((line, label, text))
    for n, ((source, problem), same) in enumerate(groups.items()):
        line, label, text = same[0]
        more = len(same) - 1
        who = label[0].upper() + label[1:] + (f" and {more} more command{'s' if more > 1 else ''}" if more else "")
        notes.append(f"- {who} in {code(source)} couldn't be fully tested. Reason: {clean(problem)}. "
                     f"{'First one' if more else 'Command'}: {code(text)}.")
        if n < 10:
            annotate("warning", source, line,
                     f"{who} couldn't be fully tested. Reason: {problem}. Review by hand.")
    if ALLOW_FILE in changed:
        notes.append(f"- This pull request changes {code(ALLOW_FILE)}. That takes effect after it merges.")
    report = []
    for n, (command, did) in enumerate(bad):
        path, line = place(command, did, changed, base, head)
        by = next((b for b in did.values() if b), None)
        ran = f" Program: {clean(tidy(" ".join(by)), 120)}." if by else ""
        label = command.label[0].upper() + command.label[1:]
        if n < 40:
            annotate("error", path, line, f"{label} {describe(did)}. It starts from {command.source}, "
                     f"line {command.line}.{ran} Fix: {advice(did)}")
        report += [f"**{label}**, {code(path)} line {line}", "",
                   f"- Command: {code(command.text)}", f"- What it did: it {describe(did)}.",
                   f"- Fix: {advice(did)}", ""]
    total = f"{len(commands)} command{'s' if len(commands) != 1 else ''}"
    if bad:
        summary([f"### Poisoned Pawn: {len(bad)} of {total} did something suspicious", "",
                 "These start by themselves when someone opens this repository in an editor or coding "
                 "agent. They ran here with fake credentials and no network.", "", *report, *notes])
        return 1
    summary([f"### Poisoned Pawn: {total} checked, nothing suspicious", "", *notes])
    return 0


def main():
    global HOME, NAME, PRIVATE, LOOKUPS
    if os.geteuid():
        print("::error::Poisoned Pawn has to run as root.")
        return 2
    NAME = "dev" + "".join(secrets.choice(string.digits) for _ in range(5))
    HOME = os.path.realpath("/home") + "/" + NAME
    PRIVATE = tempfile.mkdtemp(dir="/var/tmp")  # Only root can read or change this.
    write(PRIVATE + "/gitconfig", "[safe]\n\tdirectory = *\n[advice]\n\tdetachedHead = false\n")
    saved = {}
    LOOKUPS = None
    try:
        if os.path.exists(HOME):
            raise CannotRun(f"{HOME} already exists")
        for path, line in (("/etc/passwd", f"{NAME}:x:{UID}:{UID}::{HOME}:/bin/sh\n"),
                           ("/etc/group", f"{NAME}:x:{UID}:\n")):
            with open(path) as f:
                saved[path] = f.read()
            with open(path, "a") as f:
                f.write(line)
        LOOKUPS = Lookups()
        return check()
    except (CannotRun, OSError, subprocess.SubprocessError) as e:
        # Fail, so that a broken check is never mistaken for a clean repository.
        print(f"::error::Poisoned Pawn could not finish: {clean(e, 400)}")
        return 2
    finally:
        if saved:
            kill_leftovers()
            shutil.rmtree(HOME, ignore_errors=True)
        if LOOKUPS:
            LOOKUPS.restore()
        for path, content in saved.items():
            with open(path, "w") as f:
                f.write(content)
        shutil.rmtree(PRIVATE, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
