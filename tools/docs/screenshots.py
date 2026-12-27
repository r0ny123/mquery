"""Retake the screenshots and the interface GIF of the mquery docs.

Run it against a stack with authentication off, an indexed catalog of real
samples, a running daemon and the rule quality check set up
(quality.goodware_group and quality.family_group). From the repository root:

    uv run --with playwright playwright install chromium ffmpeg
    uv run --with playwright python tools/docs/screenshots.py \\
        --url http://localhost --why-not /mnt/samples/goodware/FILE --gif

Each run submits its own hunts with result reuse off, so the pages show
fresh scans, and imports two versions of the library rule set
upx_sections. --why-not names a catalog file (path, sha256 or catalog id)
that the example rule does not match. --gif also records interface.gif
(typing a rule, running it, browsing the matches and the recent jobs),
which needs ffmpeg on PATH.

Shots go to --out (docs/img): PNG, light theme, 1280x800 viewport at device
scale factor 2, cropped to the part of the page each docs page explains, and
reduced to 256 colours when ImageMagick's convert is installed. Sample bytes
are only read by mquery; nothing is executed.
"""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

import httpx
from playwright.sync_api import Locator, Page, sync_playwright

UPX_RULE = """rule upx_packed {
  strings:
    $a = "UPX0"
    $b = "UPX1"
  condition:
    uint16(0) == 0x5A4D and $a and $b
}
"""

SLOW_RULE = """rule slow_example {
  strings:
    $xor = "secret" xor(0x00-0xff)
  condition:
    $xor and for any i in (0..filesize) : (uint8(i) == 0x90)
}
"""

CHECK_RULE = """rule http_url {
  strings:
    $a = "http://"
  condition:
    $a
}
"""

LIBRARY = [
    'rule upx_sections {\n  strings:\n    $a = "UPX0"\n  condition:\n    $a\n}\n',
    UPX_RULE.replace("upx_packed", "upx_sections"),
]

GIF_RULE = [
    "rule upx_{tag} {{",
    "    strings:",
    '        $upx0 = "UPX0"',
    '        $upx1 = "UPX1"',
    "    condition:",
    "        uint16(0) == 0x5A4D and $upx0 and $upx1",
    "}}",
]


def hunt(client: httpx.Client, rule: str) -> str:
    """Submit `rule` without result reuse; wait for it and its canary."""
    job = client.post(
        "/api/query",
        json={"raw_yara": rule, "method": "query", "full_run": True},
    ).json()["query_hash"]
    for _ in range(600):
        info = client.get(f"/api/job/{job}").json()
        canary = (info.get("certificate") or {}).get("canary") or {}
        settled = all(a.get("status") != "pending" for a in canary.values())
        if info["status"] == "done" and info.get("certificate") and settled:
            return job
        if info["status"] in ("incomplete", "cancelled", "failed"):
            raise RuntimeError(f"hunt {job} ended {info['status']}")
        time.sleep(0.5)
    raise RuntimeError(f"hunt {job} did not finish")


def prepare(client: httpx.Client, args: argparse.Namespace) -> dict:
    job = hunt(client, UPX_RULE)
    found = client.get(f"/api/matches/{job}", params={"limit": 2}).json()
    client.post(
        f"/api/tags/{job}",
        json={"name": "packed", "ids": [m["id"] for m in found["matches"]]},
    ).raise_for_status()
    for source in LIBRARY:
        client.post(
            "/api/library/import",
            json={"rules": {"upx_sections": source}, "tags": ["packers"]},
        ).raise_for_status()
    return {"job": job, "tag": uuid4().hex[:4]}


def shot(page: Page, out: Path, name: str, *parts: Locator) -> None:
    """Save the viewport, or the box around `parts`, as out/name."""
    path = out / name
    if parts:
        boxes = [b for b in (p.bounding_box() for p in parts) if b]
        left = max(0, min(b["x"] for b in boxes) - 12)
        top = max(0, min(b["y"] for b in boxes) - 12)
        right = min(1280, max(b["x"] + b["width"] for b in boxes) + 12)
        bottom = max(b["y"] + b["height"] for b in boxes) + 12
        clip = dict(x=left, y=top, width=right - left, height=bottom - top)
        page.screenshot(path=str(path), clip=clip, full_page=True)
    else:
        page.screenshot(path=str(path))
    if shutil.which("convert"):
        subprocess.run(["convert", str(path), "-colors", "256", str(path)])
    print(name, flush=True)


def set_editor(page: Page, rule: str) -> None:
    """Paste `rule` into the editor, so that Monaco keeps its indentation."""
    page.evaluate("text => navigator.clipboard.writeText(text)", rule)
    page.locator(".monaco-editor .view-lines").click()
    page.keyboard.press("ControlOrMeta+A")
    page.keyboard.press("ControlOrMeta+V")
    page.wait_for_timeout(1500)


def find(page: Page, text: str) -> Locator:
    locator = page.get_by_text(text).first
    locator.wait_for()
    return locator


def capture(page: Page, out: Path, state: dict, args) -> None:
    base = args.url.rstrip("/")
    page.goto(f"{base}/query/{state['job']}", wait_until="networkidle")
    page.get_by_role("button", name="Show query").click()
    find(page, "Export:")
    page.wait_for_timeout(800)
    shot(page, out, "search-rule-results.png")

    page.get_by_role("button", name="Hide query").click()
    page.wait_for_timeout(500)
    rows = page.locator("tr").filter(has=page.get_by_text("why?"))
    first = rows.first
    size = page.get_by_label("Size")
    shot(page, out, "results-workbench.png", size, rows.nth(2))

    page.get_by_text("Hunt certificate").click()
    certificate = page.locator("details").filter(has_text="Hunt certificate")
    page.wait_for_timeout(500)
    shot(page, out, "hunt-certificate.png", certificate)
    page.get_by_text("Hunt certificate").click()

    page.get_by_role("button", name="why?", exact=True).first.click()
    find(page, "The search matched the file")
    shot(page, out, "why-panel.png", first)

    if args.why_not:
        page.reload(wait_until="networkidle")
        box = page.get_by_label("Catalog id, sha256 or path of a file")
        box.fill(args.why_not)
        page.get_by_role("button", name="Why not?").click()
        answer = page.locator("details").filter(has_text=args.why_not)
        answer.wait_for()
        shot(page, out, "why-not-panel.png", box, answer)

    page.goto(base, wait_until="networkidle")
    page.get_by_label("Quick search kind").select_option("text")
    page.get_by_label("Quick search value").fill("This program cannot be run")
    page.get_by_role("button", name="Make rule").click()
    page.locator(".view-lines").filter(has_text="quick_text").wait_for()
    page.wait_for_timeout(800)
    last = page.locator(".view-line").filter(has_text="}").last
    query = page.get_by_role("button", name="Query", exact=True)
    make = page.get_by_role("button", name="Make rule")
    shot(page, out, "quick-search.png", query, make, last)

    page.goto(base, wait_until="networkidle")
    set_editor(page, SLOW_RULE)
    cost = find(page, "Search cost now")
    page.locator(".view-line").first.click()
    page.keyboard.press("F8")  # Show the first warning under its line.
    peek = page.locator(".marker-widget")
    peek.wait_for()
    page.wait_for_timeout(500)
    lines = page.locator(".view-line")
    shot(page, out, "cost-speed-warning.png", lines.first, lines.last, peek)

    page.goto(base, wait_until="networkidle")
    set_editor(page, CHECK_RULE)
    check = page.get_by_role("button", name="Check rule")
    check.click()
    report = find(page, "False positives").locator("xpath=..")
    page.wait_for_timeout(500)
    cost = find(page, "Search cost now")
    shot(page, out, "rule-quality-check.png", cost, report)

    page.goto(f"{base}/query/{state['job']}", wait_until="networkidle")
    button = find(page, "Keep live")
    shot(page, out, "live-hunt.png", page.locator(".progress").first, button)

    page.goto(f"{base}/library", wait_until="networkidle")
    row = page.locator("tr").filter(has_text="upx_sections").first
    row.get_by_role("button", name="History").click()
    find(page, "Version")
    page.wait_for_timeout(500)
    shot(page, out, "library-version-diff.png")

    for path in ("recent", "status", "corpus", "config"):
        page.goto(f"{base}/{path}", wait_until="networkidle")
        page.wait_for_timeout(1000)
        name = {"recent": "recent-jobs", "status": "status-workers"}
        shot(page, out, f"{name.get(path, path + '-page')}.png")


def record_gif(browser, base: str, out: Path, tag: str) -> None:
    """Type a rule, run it, scroll the matches and open Recent jobs."""
    video_dir = Path(tempfile.mkdtemp(prefix="mquery-gif-"))
    size = {"width": 1280, "height": 760}
    context = browser.new_context(
        viewport=size, record_video_dir=str(video_dir), record_video_size=size
    )
    page = context.new_page()
    page.goto(base, wait_until="networkidle")
    page.wait_for_timeout(1500)
    page.locator(".monaco-editor .view-lines").click()
    lines = [line.format(tag=tag) for line in GIF_RULE]
    for i, line in enumerate(lines):
        for char in line:
            page.keyboard.insert_text(char)
            page.wait_for_timeout(18)
        page.keyboard.press("Escape")  # Close the completion list.
        if i < len(lines) - 1:
            page.keyboard.press("Enter")
            page.keyboard.press("Shift+Home")  # Drop Monaco's indent.
            page.keyboard.press("Delete")
    page.wait_for_timeout(1200)
    page.get_by_role("button", name="Query", exact=True).click()
    page.get_by_text("Export:").wait_for(timeout=60000)
    page.wait_for_timeout(2500)
    page.mouse.move(900, 500)
    page.mouse.wheel(0, 400)
    page.wait_for_timeout(2000)
    page.get_by_role("link", name="Recent jobs").click()
    page.wait_for_timeout(3000)
    video = page.video.path()
    context.close()
    palette = (
        "fps=10,scale=1024:-1:flags=lanczos,split[a][b];"
        "[a]palettegen=max_colors=96[p];[b][p]paletteuse=dither=bayer"
    )
    gif = str(out / "interface.gif")
    subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", "-i", str(video)]
        + ["-vf", palette, gif],
        check=True,
    )
    shutil.rmtree(video_dir)
    print("interface.gif", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--url", default="http://localhost")
    parser.add_argument("--out", default="docs/img")
    parser.add_argument("--why-not", default="", metavar="FILE")
    parser.add_argument("--gif", action="store_true")
    parser.add_argument("--chrome", help="browser executable to use")
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with httpx.Client(base_url=args.url, timeout=60.0) as client:
        client.get("/api/health").raise_for_status()
        state = prepare(client, args)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chrome)
        context = browser.new_context(
            viewport={"width": 1280, "height": 800},
            device_scale_factor=2,
            color_scheme="light",
            permissions=["clipboard-read", "clipboard-write"],
        )
        capture(context.new_page(), out, state, args)
        context.close()
        if args.gif:
            record_gif(browser, args.url.rstrip("/"), out, state["tag"])
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
