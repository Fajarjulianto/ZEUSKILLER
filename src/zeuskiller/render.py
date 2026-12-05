from __future__ import annotations

import asyncio
import concurrent.futures
import importlib.util
import os
import shutil
import signal
import sys
import sysconfig
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

import httpx

from .config import now, settings
from .crawler import AsyncAntiCloakingCrawler, Response
from .storage import event


@dataclass
class RenderResult:
    success: bool
    html: str = ""
    final_url: str = ""
    error: str | None = None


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


def render_page_if_needed(url: str, timeout_ms: int = 15000) -> RenderResult:
    if not settings().browser.enabled:
        return RenderResult(False, final_url=url, error="browser_disabled")
    if not importlib.util.find_spec("playwright"):
        return RenderResult(False, final_url=url, error="playwright_unavailable")
    if timeout_ms <= 0:
        return RenderResult(False, final_url=url, error="invalid_timeout")

    async def render_url() -> RenderResult:
        async with AsyncAntiCloakingCrawler(timeout=max(timeout_ms / 1000, 1)) as crawler:
            fetched = await crawler.fetch(url)
        if fetched.error:
            return RenderResult(False, final_url=fetched.final_landed_url, error=fetched.error)
        response = Response(
            final=fetched.final_landed_url,
            status=fetched.status_code,
            body=fetched.html.encode("utf-8"),
            mime="text/html",
            headers=httpx.Headers({"content-type": "text/html"}),
            history=fetched.redirect_chain,
            duration=0,
            stamp=now(),
        )
        try:
            rendered = await render(response, max(1, (timeout_ms + 999) // 1000))
        except (OSError, RuntimeError) as exc:
            event("render_failed", component="browser", error=type(exc).__name__)
            return RenderResult(
                False, final_url=fetched.final_landed_url, error=type(exc).__name__
            )
        if rendered is None:
            return RenderResult(False, final_url=fetched.final_landed_url, error="render_unavailable")
        return RenderResult(
            True,
            html=rendered.body.decode("utf-8", errors="replace"),
            final_url=fetched.final_landed_url,
        )

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(render_url())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(lambda: asyncio.run(render_url())).result()
