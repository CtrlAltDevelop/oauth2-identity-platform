"""Record the demo in a real browser against the real compose stack (`make up && make seed`).

Usage: STACK_ENV=.dev/stack.env uv run python deploy/scripts/record_demo.py [out_dir]
Writes demo.webm (and demo.mp4 / demo.gif when Playwright's bundled ffmpeg can make them).
Captions are drawn into the page, so the recording explains itself without narration.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ISSUER, WEB, PARTNER = "http://localhost:8000", "http://localhost:3000", "http://localhost:3001"
SIZE = {"width": 1100, "height": 720}
FPS = 4  # GIF frames per second


def seed_password() -> str:
    for line in Path(os.environ.get("STACK_ENV", ".dev/stack.env")).read_text().splitlines():
        if line.startswith("SEED_USER_PASSWORD="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("SEED_USER_PASSWORD not found: run make up and make seed first")


def caption(page: Page, text: str, pause_ms: int = 2500) -> None:
    page.evaluate(
        """(text) => {
          let bar = document.getElementById('demo-caption');
          if (!bar) {
            bar = document.createElement('div'); bar.id = 'demo-caption';
            bar.style.cssText = 'position:fixed;left:0;right:0;bottom:0;padding:14px 20px;background:#14171c;color:#fff;font:600 18px system-ui;z-index:99999;text-align:center';
            document.body.appendChild(bar);
          }
          bar.textContent = text;
        }""",
        text,
    )
    page.wait_for_timeout(pause_ms)


ATTACKS = [
    ("D1: a stolen access token, used from another device",
     "python deploy/scripts/demo_attacks.py 1", {}),
    ("D2: replaying a captured DPoP proof",
     "python deploy/scripts/demo_attacks.py 2", {}),
    ("D5: refresh-token theft: the attacker replays a spent token",
     "python deploy/scripts/demo_refresh_theft.py", {"DEMO_EMAIL": "alice@example.test"}),
]  # fmt: skip


def stack_env() -> dict[str, str]:
    values: dict[str, str] = {}
    for line in Path(os.environ.get("STACK_ENV", ".dev/stack.env")).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def run_command(command: str, extra: dict[str, str], password: str) -> str:
    """Run a real demo script against the live stack and return its output."""
    env = {
        **os.environ,
        "DEMO_SERVICE_SECRET": stack_env()["DEMO_SERVICE_SECRET"],
        "DEMO_PASSWORD": password,
        **extra,
    }
    done = subprocess.run(
        command.split(), capture_output=True, text=True, env=env, timeout=120, check=False
    )  # noqa: S603
    return (done.stdout + done.stderr).strip()


def show_command(page: Page, title: str, command: str, output: str) -> None:
    html = f"""<body style="margin:0;background:#0d1117;color:#e6edf3;font:16px ui-monospace,Menlo,monospace;padding:28px">
    <div style="color:#7ee787;margin-bottom:6px">$ {command}</div><pre id="out" style="white-space:pre-wrap;line-height:1.5"></pre></body>"""
    page.set_content(html)
    caption(page, title, 1200)
    for line in output.splitlines():
        page.evaluate(
            "(l) => { document.getElementById('out').textContent += l + String.fromCharCode(10); }",
            line,
        )
        page.wait_for_timeout(700)
    page.wait_for_timeout(2500)


def run(out: Path) -> Path:
    password = seed_password()
    out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        context = browser.new_context(
            viewport=SIZE, record_video_dir=str(out / "raw"), record_video_size=SIZE
        )
        page = context.new_page()  # one page: Playwright writes one video per page

        page.goto(WEB)
        caption(page, "demo-web is a public client: it uses authorization code + PKCE")
        page.get_by_role("link", name="Sign in").click()
        page.get_by_label("Email").fill("alice@example.test")
        caption(page, "The IdP names the app and asks for the email first (no account enumeration)")
        page.get_by_role("button", name="Continue").click()
        page.get_by_label("Password").fill(password)
        caption(page, "Password step: argon2id, rate limited, same answer for every failure", 2000)
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.wait_for_url(re.compile(r"/debug"))
        caption(
            page, "Signed in: an ES256 access token (typ at+jwt) with aud, scope, sid, acr, amr"
        )

        page.goto(PARTNER)
        caption(page, "A second app, third-party this time. Same browser, same IdP session.")
        page.get_by_role("link", name="Sign in").click()
        page.wait_for_url(re.compile(r"/consent|/debug"))
        caption(page, "No password prompt: single sign-on. Third-party apps need consent.")
        if "/consent" in page.url:
            page.get_by_role("button", name="Allow").click()
        page.wait_for_url(re.compile(r"/debug"))
        caption(page, "Both apps are signed in with one login")

        page.goto(f"{WEB}/orders")
        caption(
            page, "demo-web calls orders-api with the token: the API verifies it locally (JWKS)"
        )

        page.goto(WEB)
        page.get_by_role("button", name="Sign out").click()
        page.wait_for_url(re.compile(r"/logout"))
        caption(page, "Single logout: the app asks the IdP to end the session (RP-initiated)", 2800)
        page.get_by_role("button", name="Sign out", exact=True).click()
        page.wait_for_url(re.compile(r"localhost:3000"))
        caption(page, "Signed out of demo-web...", 1500)

        for _ in range(20):
            page.goto(f"{PARTNER}/debug")
            if page.url.rstrip("/") == PARTNER:
                break
            page.wait_for_timeout(400)
        caption(
            page,
            "...and the other app was told over back-channel logout: its session is gone",
            3500,
        )

        for title, command, extra in ATTACKS:
            show_command(page, title, command, run_command(command, extra, password))

        video = page.video.path() if page.video else None
        context.close()
        browser.close()
    raw = sorted((out / "raw").glob("*.webm"), key=lambda f: f.stat().st_size, reverse=True)
    final = out / "demo.webm"
    shutil.copy(Path(video) if video else raw[0], final)
    shutil.rmtree(out / "raw", ignore_errors=True)
    convert(final)
    return final


def convert(webm: Path) -> None:
    """Playwright's bundled ffmpeg can decode and write PNG but has no GIF/H.264 encoder, so the
    GIF is assembled from sampled frames with Pillow."""
    ffmpeg = next(
        Path.home().glob("Library/Caches/ms-playwright/ffmpeg-*/ffmpeg-mac"), None
    ) or next(Path.home().glob(".cache/ms-playwright/ffmpeg-*/ffmpeg-linux"), None)
    if ffmpeg is None:
        return
    from PIL import Image  # noqa: PLC0415

    frames_dir = webm.parent / "_frames"
    frames_dir.mkdir(exist_ok=True)
    duration = _duration(ffmpeg, webm)
    images = []
    for index in range(int(duration * FPS)):
        target = frames_dir / f"f{index:04d}.png"
        # seek and write one PNG per call: the bundled build has no fps/scale filters
        subprocess.run(
            [
                str(ffmpeg),
                "-y",
                "-ss",
                f"{index / FPS:.2f}",
                "-i",
                str(webm),
                "-vframes",
                "1",
                str(target),
            ],
            capture_output=True,
            check=False,
        )  # noqa: S603
        if target.exists():
            small = Image.open(target).convert("RGB").resize((640, 419), Image.Resampling.LANCZOS)
            images.append(small.convert("P", palette=Image.Palette.ADAPTIVE, colors=64))
    if images:
        images[0].save(
            webm.with_name("demo.gif"),
            save_all=True,
            append_images=images[1:],
            duration=int(1000 / FPS),
            loop=0,
            optimize=True,
        )
    shutil.rmtree(frames_dir, ignore_errors=True)


def _duration(ffmpeg: Path, webm: Path) -> float:
    info = subprocess.run(
        [str(ffmpeg), "-i", str(webm)], capture_output=True, text=True, check=False
    ).stderr  # noqa: S603
    match = re.search(r"Duration: (\d+):(\d+):([\d.]+)", info)
    return (
        int(match.group(1)) * 3600 + int(match.group(2)) * 60 + float(match.group(3))
        if match
        else 0.0
    )


if __name__ == "__main__":
    path = run(Path(sys.argv[1] if len(sys.argv) > 1 else "docs/media"))
    sys.stdout.write(f"wrote {path} ({path.stat().st_size // 1024} KiB)\n")
