"""Render the site's ASCII artwork as PNG link previews using headless Chrome."""

import argparse
import re
import shutil
import subprocess
import sys
import tomllib
from html import escape
from pathlib import Path
from string import Template
from tempfile import TemporaryDirectory


def read_page(path):
    _, header, body = path.read_text(encoding="utf-8").split("+++", 2)
    return tomllib.loads(header), body


def cards(root):
    wordmark = (root / "templates/wordmark.html").read_text(encoding="utf-8")

    wide = re.search(r'<pre class="wide-mark".*?</pre>', wordmark, re.DOTALL)
    if not wide:
        sys.exit("Could not find the wide wordmark in templates/wordmark.html.")

    yield root / "static/social-card.png", "", f'<div class="wordmark">{wide[0]}</div>'

    for path in sorted((root / "content/posts").rglob("index.md")):
        post, _ = read_page(path)
        art_path = post.get("extra", {}).get("intro_art")

        if art_path:
            _, art = read_page(path.parent / art_path)
            yield path.with_name("social-card.png"), post["title"], art


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--site",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="path to the niels.ing checkout",
    )
    root = parser.parse_args().site.resolve()
    if not (root / "zola.toml").is_file():
        parser.error("Pass the directory containing zola.toml with --site.")

    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if not chrome:
        sys.exit("Install Chromium or Google Chrome to render social cards.")

    template = Template(
        Path(__file__).with_name("social-card.html").read_text(encoding="utf-8")
    )
    domain = tomllib.loads((root / "zola.toml").read_text(encoding="utf-8"))["title"]

    with TemporaryDirectory() as temp:
        html = Path(temp) / "card.html"
        png = Path(temp) / "card.png"
        for output, title, art in cards(root):
            html.write_text(
                template.substitute(
                    stylesheet=(root / "static/style.css").as_uri(),
                    domain=escape(domain),
                    title=escape(title),
                    art=art,
                ),
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    chrome,
                    "--headless",
                    "--disable-gpu",
                    "--disable-background-networking",
                    "--allow-file-access-from-files",
                    "--hide-scrollbars",
                    "--no-first-run",
                    "--force-device-scale-factor=1",
                    "--window-size=1200,630",
                    "--virtual-time-budget=3000",
                    f"--user-data-dir={temp}/profile",
                    f"--screenshot={png}",
                    html.as_uri(),
                ],
                capture_output=True,
                text=True,
            )
            if result.returncode or not png.is_file():
                sys.exit(f"Could not render {output.name}: {result.stderr}")
            shutil.copyfile(png, output)
            png.unlink()
            print(output.relative_to(root))


if __name__ == "__main__":
    main()
