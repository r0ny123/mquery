"""Build, serve and open every mquery docs page, failing on render defects.

Run from the repository root with `uv run --with playwright python tools/docs/check_render.py`.
Use `--chrome PATH` to point at another Chromium executable.
"""

import argparse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "site"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def build():
    subprocess.run(
        ["uvx", "zensical", "build", "--strict"], cwd=ROOT, check=True
    )


def serve():
    def handler(*args, **kwargs):
        return QuietHandler(*args, directory=str(SITE), **kwargs)

    server = ThreadingHTTPServer(("127.0.0.1", free_port()), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


GITHUB_LOOKUP = "https://api.github.com/repos/r0ny123/"


def check_page(page, base, href, failures):
    console = []
    page.on(
        "console",
        lambda msg: (
            console.append(f"{msg.text} [{msg.location.get('url', '')}]")
            if msg.type == "error"
            else None
        ),
    )
    page.on("pageerror", lambda err: console.append(f"pageerror: {err}"))
    response = page.goto(
        f"{base}/{href}", wait_until="networkidle", timeout=60000
    )
    page.wait_for_timeout(300)
    if response is None or response.status != 200:
        failures.append(
            f"{href}: HTTP {response.status if response else 'no response'}"
        )
        return
    result = page.evaluate(
        """() => {
          const broken = [...document.images]
            .filter(i => !i.complete || i.naturalWidth === 0)
            .map(i => i.currentSrc || i.src);
          const noAlt = [...document.images]
            .filter(i => !i.hasAttribute('alt') || i.getAttribute('alt').trim() === '')
            .map(i => i.currentSrc || i.src);
          const blocks = [...document.querySelectorAll('.mermaid')];
          const mermaid = blocks
            .filter(n => /syntax error/i.test(n.textContent || ''))
            .map(n => (n.textContent || '').slice(0, 200));
          const unrendered = blocks.filter(n => !n.querySelector('svg')).length;
          const bodyError = /Syntax error in text|mermaid version/i.test(document.body.innerText);
          return { broken, noAlt, mermaid, unrendered, bodyError };
        }"""
    )
    if result["broken"]:
        failures.append(
            f"{href}: broken images: {', '.join(result['broken'])}"
        )
    if result["noAlt"]:
        failures.append(
            f"{href}: missing alt text: {', '.join(result['noAlt'])}"
        )
    if result["mermaid"] or result["bodyError"]:
        failures.append(
            f"{href}: Mermaid syntax error: {result['mermaid'] or 'error text on page'}"
        )
    if result["unrendered"]:
        failures.append(
            f"{href}: {result['unrendered']} Mermaid block(s) did not render"
        )
    for message in console:
        if "favicon.ico" in message or GITHUB_LOOKUP in message:
            continue
        failures.append(f"{href}: console error: {message[:300]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", default="/usr/bin/google-chrome")
    args = parser.parse_args()
    build()
    pages = sorted(
        p.relative_to(SITE).as_posix()
        for p in SITE.rglob("*.html")
        if p.name != "404.html"
    )
    if not pages:
        print("No built pages found", file=sys.stderr)
        return 1
    server, base = serve()
    failures = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=args.chrome)
            context = browser.new_context(
                viewport={"width": 1280, "height": 900}, color_scheme="light"
            )
            page = context.new_page()
            for href in pages:
                check_page(page, base, href, failures)
            context.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
    for item in failures:
        print("FAIL", item)
    print(f"Checked {len(pages)} pages, {len(failures)} problems")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
