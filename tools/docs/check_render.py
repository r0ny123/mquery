"""Build, serve and open every mquery docs page, failing on render defects.

Run from the repository root with
`uv run --no-project --no-config --with playwright python tools/docs/check_render.py`.
It uses Chrome at /usr/bin/google-chrome when that exists, and Playwright's
own Chromium otherwise (install it once with `playwright install chromium`).
Use `--chrome PATH` to point at another Chromium executable.

The theme draws each Mermaid block into a closed shadow root, both on a full
page load and after an in-site click (instant navigation). So a block counts
as rendered once its `pre.mermaid` source has been replaced. The
number of Mermaid fences in each page's Markdown source must match the blocks
in the built page and the diagrams drawn, and every page with fences is checked
both ways.
"""

import argparse
import os
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import re
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "site"
DOCS = ROOT / "docs"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def build():
    subprocess.run(
        ["uvx", "--no-config", "--python", "3.12", "zensical==0.1.5"]
        + ["build", "--strict"],
        cwd=ROOT,
        check=True,
    )


def serve():
    def handler(*args, **kwargs):
        return QuietHandler(*args, directory=str(SITE), **kwargs)

    server = ThreadingHTTPServer(("127.0.0.1", free_port()), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


DEFAULT_CHROME = "/usr/bin/google-chrome"
MERMAID_BLOCK = re.compile(r'<pre class="mermaid"')
MERMAID_FENCE = re.compile(r"^[ \t]*(```|~~~)mermaid[ \t]*$", re.MULTILINE)


def source_diagrams():
    """The number of Mermaid fences of each page, by its built path."""
    counts = {}
    for path in sorted(DOCS.rglob("*.md")):
        fences = len(MERMAID_FENCE.findall(path.read_text()))
        if not fences:
            continue
        rel = path.relative_to(DOCS).with_suffix("")
        if rel.name == "index":
            href = (rel.parent / "index.html").as_posix().removeprefix("./")
        else:
            href = (rel / "index.html").as_posix()
        counts[href] = fences
    return counts


GITHUB_LOOKUP = "https://api.github.com/repos/r0ny123/"

# Wait until no Mermaid source is left to draw, then report what is on the page.
WAIT_MERMAID = "() => document.querySelectorAll('pre.mermaid').length === 0"
INSPECT = """() => {
  const broken = [...document.images]
    .filter(i => !i.complete || i.naturalWidth === 0)
    .map(i => i.currentSrc || i.src);
  const noAlt = [...document.images]
    .filter(i => !i.hasAttribute('alt') || i.getAttribute('alt').trim() === '')
    .map(i => i.currentSrc || i.src);
  const unrendered = document.querySelectorAll('pre.mermaid').length;
  const rendered = document.querySelectorAll('div.mermaid').length;
  const bodyError = /Syntax error in text|mermaid version/i.test(document.body.innerText);
  return { broken, noAlt, unrendered, rendered, bodyError };
}"""


def listen(page):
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
    return console


def inspect(page, where, failures, console):
    try:
        page.wait_for_function(WAIT_MERMAID, timeout=15000)
    except Exception:
        pass
    result = page.evaluate(INSPECT)
    if result["broken"]:
        failures.append(
            f"{where}: broken images: {', '.join(result['broken'])}"
        )
    if result["noAlt"]:
        failures.append(
            f"{where}: missing alt text: {', '.join(result['noAlt'])}"
        )
    if result["bodyError"]:
        failures.append(f"{where}: Mermaid syntax error text on page")
    if result["unrendered"]:
        failures.append(
            f"{where}: {result['unrendered']} Mermaid block(s) did not render"
        )
    for message in console:
        if "favicon.ico" in message or GITHUB_LOOKUP in message:
            continue
        failures.append(f"{where}: console error: {message[:300]}")
    console.clear()
    return result["rendered"]


def check_page(page, base, href, failures, console):
    response = page.goto(
        f"{base}/{href}", wait_until="networkidle", timeout=60000
    )
    page.wait_for_timeout(300)
    if response is None or response.status != 200:
        failures.append(
            f"{href}: HTTP {response.status if response else 'no response'}"
        )
        return 0
    return inspect(page, href, failures, console)


def check_instant(page, base, href, failures, console):
    """Reach the page by an in-site click, as a reader does."""
    page.goto(f"{base}/index.html", wait_until="networkidle", timeout=60000)
    target = f"{base}/{href}".removesuffix("index.html")
    page.evaluate(
        """url => { const a = document.createElement('a'); a.href = url;
                    document.querySelector('.md-content').appendChild(a); a.click(); }""",
        target,
    )
    page.wait_for_url(target, timeout=30000)
    page.wait_for_load_state("networkidle")
    return inspect(page, f"{href} (in-site click)", failures, console)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--chrome",
        default=DEFAULT_CHROME if os.path.exists(DEFAULT_CHROME) else None,
        help="Chromium executable (default: Chrome if installed, else Playwright's)",
    )
    args = parser.parse_args()
    build()
    pages, moved, built = [], [], {}
    expected = source_diagrams()
    for path in sorted(SITE.rglob("*.html")):
        if path.name == "404.html":
            continue
        href = path.relative_to(SITE).as_posix()
        # Old addresses are small pages that send the reader on.
        text = path.read_text()
        is_stub = "<title>Redirecting...</title>" in text
        (moved if is_stub else pages).append(href)
        if not is_stub:
            built[href] = len(MERMAID_BLOCK.findall(text))
    if not pages:
        print("No built pages found", file=sys.stderr)
        return 1
    failures = []
    for href in sorted(set(expected) | {h for h, n in built.items() if n}):
        want, got = expected.get(href, 0), built.get(href)
        if got is None:
            failures.append(f"{href}: no built page for {want} Mermaid blocks")
        elif got != want:
            failures.append(
                f"{href}: {got} Mermaid blocks built, {want} in the source"
            )
    server, base = serve()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=args.chrome)
            context = browser.new_context(
                viewport={"width": 1280, "height": 900}, color_scheme="light"
            )
            page = context.new_page()
            console = listen(page)
            for href in pages:
                count = check_page(page, base, href, failures, console)
                want = expected.get(href, 0)
                if count != want:
                    failures.append(
                        f"{href}: {count} of {want} diagrams drawn"
                    )
            for href, count in expected.items():
                if href not in built:
                    continue
                again = check_instant(page, base, href, failures, console)
                if again != count:
                    failures.append(
                        f"{href}: {again} of {count} diagrams after an in-site click"
                    )
            for href in moved:
                page.goto(
                    f"{base}/{href}", wait_until="networkidle", timeout=60000
                )
                landed = page.url.removeprefix(f"{base}/").split("#")[0]
                if landed + "index.html" not in pages and landed not in pages:
                    failures.append(
                        f"{href}: redirect lands on {landed or 'nothing'}"
                    )
                console.clear()
            context.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
    for item in failures:
        print("FAIL", item)
    total = sum(expected.values())
    print(
        f"Checked {len(pages)} pages, {total} Mermaid diagrams and {len(moved)} redirects,"
        f" {len(failures)} problems"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
