from __future__ import annotations

import asyncio
import importlib.util
import os
import shutil
import signal
import sys
import sysconfig
import tempfile
from dataclasses import replace
from pathlib import Path

from .crawler import Response
from .storage import event


def isolated_command(temp: Path, binaries: Path) -> list[str]:
    """Expose runtime files in an ephemeral Linux mount and network namespace."""
    if not sys.platform.startswith("linux") or not shutil.which("bwrap"):
        return []
    worker = Path(__file__).with_name("render_worker.py")
    cmd = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/home",
    ]
    runtime = [
        Path("/usr"),
        Path("/lib"),
        Path("/lib64"),
        Path("/bin"),
        Path("/etc/fonts"),
        Path(sys.base_prefix),
        Path(sysconfig.get_path("purelib")),
        binaries,
        worker,
    ]
    for path in runtime:
        if path.exists():
            cmd += ["--ro-bind", str(path), str(path)]
    # Use the base executable directly. uv environments may contain symlinks
    # through aliases outside the namespace. Load only this venv's site packages.
    return [
        *cmd,
        "--bind",
        str(temp),
        str(temp),
        "--chdir",
        str(temp),
        str(Path(sys.executable).resolve()),
        "-I",
        "-c",
        "import runpy,site,sys; site.addsitedir(sys.argv[1]); runpy.run_path(sys.argv[2],run_name='__main__')",
        sysconfig.get_path("purelib"),
        str(worker),
    ]


async def render(response: Response, timeout: int) -> Response | None:
    if not importlib.util.find_spec("playwright"):
        event("render_unavailable", component="browser")
        return None
    binaries = (
        Path(os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "~/.cache/ms-playwright"))
        .expanduser()
        .resolve()
    )
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        command = isolated_command(temp, binaries)
        if not command or not binaries.is_dir():
            event("render_unavailable", component="browser")
            return None
        proc = await asyncio.create_subprocess_exec(
            *command,
            cwd=temp,
            start_new_session=True,
            env={
                "HOME": directory,
                "TMPDIR": directory,
                "PATH": "/usr/bin:/bin",
                "PLAYWRIGHT_BROWSERS_PATH": str(binaries),
            },
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            async with asyncio.timeout(timeout):
                output, _ = await proc.communicate(response.body)
            if proc.returncode == 0 and output and len(output) <= 131072:
                return replace(response, body=output)
            event("render_failed", component="browser")
        except TimeoutError:
            event("render_timeout", component="browser")
        finally:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await proc.wait()
    return None
