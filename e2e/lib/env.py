"""Process, HOME, PATH, orphan spawning, and Git isolation helpers."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid


REPO_ROOT = Path(__file__).resolve().parents[2]
E2E_ROOT = REPO_ROOT / "e2e"
PROXY_ENV_VARS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
)


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: float
    cmd: list

    def json(self):
        return json.loads(self.stdout)


def get_tmp_root() -> Path:
    env_root = os.environ.get("E2E_TMP_ROOT")
    if env_root:
        p = Path(env_root)
    else:
        p = E2E_ROOT / ".tmp"
    p.mkdir(parents=True, exist_ok=True)
    return Path(os.path.realpath(str(p)))


def resolve_cage_bin() -> str:
    explicit = os.environ.get("CAGE_BIN")
    if explicit:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return os.path.realpath(explicit)
        raise RuntimeError(f"CAGE_BIN is not executable: {explicit}")

    rel = REPO_ROOT / "target" / "release" / "cage"
    dbg = REPO_ROOT / "target" / "debug" / "cage"
    rel_ok = rel.is_file() and os.access(str(rel), os.X_OK)
    dbg_ok = dbg.is_file() and os.access(str(dbg), os.X_OK)
    if rel_ok and dbg_ok:
        chosen = rel if rel.stat().st_mtime >= dbg.stat().st_mtime else dbg
        return os.path.realpath(str(chosen))
    if rel_ok:
        return os.path.realpath(str(rel))
    if dbg_ok:
        return os.path.realpath(str(dbg))

    if os.environ.get("CAGE_STRICT_LOCAL") != "1":
        on_path = shutil.which("cage")
        if on_path:
            return on_path

    raise RuntimeError("cage binary not found; set CAGE_BIN or build target/debug/cage")


def clean_env(
    home_dir: Path,
    *,
    path_dirs=None,
    isolated_path: bool = False,
    env_extra: dict = None,
    keep_proxy: bool = False,
) -> dict:
    env = {}
    for k in ("LANG", "LC_ALL", "LC_CTYPE", "TMPDIR"):
        if k in os.environ:
            env[k] = os.environ[k]
    env.setdefault("LANG", "en_US.UTF-8")
    env["TERM"] = "xterm-256color"
    env["USER"] = "cage-e2e"
    env["HOME"] = os.path.realpath(str(home_dir))

    if not keep_proxy:
        env["NO_PROXY"] = "*"
        env["no_proxy"] = "*"
    else:
        for pk in PROXY_ENV_VARS:
            if pk in os.environ:
                env[pk] = os.environ[pk]

    base_path = []
    if path_dirs:
        base_path.extend(str(p) for p in path_dirs)
    if isolated_path:
        base_path.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"])
    else:
        base_path.extend(
            [
                os.path.dirname(resolve_cage_bin()),
                "/opt/homebrew/bin",
                "/usr/local/bin",
                "/usr/bin",
                "/bin",
                "/usr/sbin",
                "/sbin",
            ]
        )
        # Preserve python3 dir if installed elsewhere (e.g. /Library/Frameworks/Python...)
        py_dir = os.path.dirname(sys.executable)
        if py_dir and py_dir not in base_path:
            base_path.insert(0, py_dir)
    env["PATH"] = os.pathsep.join(base_path)

    if env_extra:
        for k, v in env_extra.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)

    if not keep_proxy:
        for pk in PROXY_ENV_VARS:
            if env_extra and pk in env_extra and env_extra[pk] is not None:
                continue
            env.pop(pk, None)

    return env


def run_cage(
    args: list,
    *,
    home: Path,
    stdin_text: str = None,
    cwd: Path = None,
    env_extra: dict = None,
    path_dirs=None,
    isolated_path: bool = False,
    keep_proxy: bool = False,
    timeout: float = 30.0,
    cage_bin: str = None,
) -> CmdResult:
    binary = cage_bin or resolve_cage_bin()
    cmd = [binary] + list(args)
    env = clean_env(
        home,
        path_dirs=path_dirs,
        isolated_path=isolated_path,
        env_extra=env_extra,
        keep_proxy=keep_proxy,
    )
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        input=stdin_text,
        cwd=str(cwd) if cwd else str(home),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return CmdResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        elapsed_ms=elapsed_ms,
        cmd=cmd,
    )


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def get_git_state(repo: Path = REPO_ROOT) -> tuple:
    head = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        text=True,
    ).strip()
    tags_raw = subprocess.check_output(
        ["git", "-C", str(repo), "tag", "-l"],
        text=True,
    )
    tags = tuple(sorted(line.strip() for line in tags_raw.splitlines() if line.strip()))
    return head, tags


def is_pid_alive(pid: int) -> bool:
    if pid <= 1:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # Check zombie state on macOS/POSIX
    res = subprocess.run(
        ["ps", "-o", "stat=", "-p", str(pid)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    stat = res.stdout.strip()
    if not stat or stat.startswith("Z"):
        return False
    return True


def get_ppid(pid: int) -> int:
    res = subprocess.run(
        ["ps", "-o", "ppid=", "-p", str(pid)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    val = res.stdout.strip()
    return int(val) if val.isdigit() else -1


def get_pid_command(pid: int) -> str:
    res = subprocess.run(
        ["ps", "-o", "command=", "-p", str(pid)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return res.stdout.strip()


def spawn_detached_orphan(
    marker: str = "mcp-server",
    sleep_secs: float = 120.0,
) -> tuple:
    """Spawn a real reparented (ppid == 1) background test process with a unique nonce.

    Returns (pid, nonce).
    """
    nonce = f"cage-e2e-orphan-{uuid.uuid4().hex[:12]}"
    launcher = """
import os, sys
pid = os.fork()
if pid > 0:
    os._exit(0)
os.setsid()
pid2 = os.fork()
if pid2 > 0:
    print(pid2, flush=True)
    os._exit(0)
devnull = os.open(os.devnull, os.O_RDWR)
os.dup2(devnull, 0)
os.dup2(devnull, 1)
os.dup2(devnull, 2)
os.execv(
    sys.executable,
    [
        sys.executable,
        "-c",
        "import time, sys; time.sleep(float(sys.argv[1]))",
        sys.argv[1],
        sys.argv[2],
        sys.argv[3],
    ],
)
""".strip()
    out = subprocess.check_output(
        [sys.executable, "-c", launcher, str(sleep_secs), marker, nonce],
        text=True,
    ).strip()
    orphan_pid = int(out.splitlines()[-1])
    # Wait briefly for intermediate parent to exit so ppid == 1
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if get_ppid(orphan_pid) == 1:
            break
        time.sleep(0.03)
    return orphan_pid, nonce


def kill_test_pid_safely(pid: int, expected_nonce: str):
    if pid <= 1:
        return
    cmd = get_pid_command(pid)
    if expected_nonce and expected_nonce not in cmd:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if not is_pid_alive(pid):
            return
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            return
        time.sleep(0.1)


class IsolatedE2ETestCase(unittest.TestCase):
    """Base TestCase providing isolated canonical HOME, workspaces, and process cleanup."""

    def setUp(self):
        self._tmp_root = get_tmp_root()
        self._sandbox = Path(
            os.path.realpath(tempfile.mkdtemp(prefix="e2e_home_", dir=str(self._tmp_root)))
        )
        self.home = self._sandbox / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self._tracked_orphans = []
        self._tracked_sock_dirs = []

    def tearDown(self):
        for pid, nonce in self._tracked_orphans:
            kill_test_pid_safely(pid, nonce)
        for sock_dir in self._tracked_sock_dirs:
            shutil.rmtree(sock_dir, ignore_errors=True)
        shutil.rmtree(self._sandbox, ignore_errors=True)
        tmp_parent = E2E_ROOT / ".tmp"
        if tmp_parent.is_dir():
            try:
                tmp_parent.rmdir()
            except OSError:
                pass

    def make_short_approval_sock(self, name: str = "a.sock") -> Path:
        """Create a 0700 parent dir under e2e/.tmp yielding a socket path <= 65 bytes (<= 103 macOS sun_path)."""
        base = E2E_ROOT / ".tmp"
        base.mkdir(parents=True, exist_ok=True)
        sock_dir = Path(os.path.realpath(tempfile.mkdtemp(prefix="d_", dir=str(base))))
        os.chmod(sock_dir, 0o700)
        self._tracked_sock_dirs.append(sock_dir)
        # Keep suffix ultra-short if prefix is already long
        short_dir = base / f"s_{uuid.uuid4().hex[:4]}"
        if len(os.fsencode(str(sock_dir / name))) > 65:
            shutil.rmtree(sock_dir, ignore_errors=True)
            self._tracked_sock_dirs.pop()
            short_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(short_dir, 0o700)
            self._tracked_sock_dirs.append(short_dir)
            sock_path = short_dir / name
        else:
            sock_path = sock_dir / name
        sock_len = len(os.fsencode(str(sock_path)))
        if sock_len > 103:
            raise RuntimeError(f"Short approval socket path exceeded macOS sun_path limit ({sock_len} > 103): {sock_path}")
        return sock_path

    def make_extra_home(self, name: str = "home2") -> Path:
        p = Path(os.path.realpath(str(self._sandbox / name)))
        p.mkdir(parents=True, exist_ok=True)
        return p

    def make_git_workspace(self, name: str = "workspace") -> Path:
        ws = Path(os.path.realpath(str(self._sandbox / name)))
        ws.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(ws), "init", "-q"], check=True)
        subprocess.run(
            ["git", "-C", str(ws), "config", "user.email", "e2e@cage.local"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(ws), "config", "user.name", "Cage E2E"],
            check=True,
        )
        return ws

    def spawn_orphan(self, marker: str = "mcp-server", sleep_secs: float = 120.0) -> tuple:
        pid, nonce = spawn_detached_orphan(marker=marker, sleep_secs=sleep_secs)
        self._tracked_orphans.append((pid, nonce))
        return pid, nonce

    def cage(self, args: list, **kwargs) -> CmdResult:
        home = kwargs.pop("home", self.home)
        return run_cage(args, home=home, **kwargs)
