#!/usr/bin/env python3
"""Builds the documentation site with a version picker, into site/.

  latest/     the docs in this checkout, labelled with the newest release
  vX.Y.Z/     each earlier release, from its tag
  versions.json, which the theme's version picker reads

Addresses without a version, such as /quickstart/, redirect to latest/.

The newest release is the one Formula/asplanned.rb installs: that file
changes only after a release is published. Needs zensical on PATH
(docs-requirements.txt) and the repository's tags.
"""
import html
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
BASE = "https://geek0ps.github.io/asplanned/"

# Shown on every page of an earlier release, which search engines skip.
OUTDATED = """{% extends "base.html" %}
{% block extrahead %}<meta name="robots" content="noindex">{% endblock %}
{% block outdated %}
These docs are for asplanned VERSION, an earlier release.
<a href="BASElatest/"><strong>Go to the latest version.</strong></a>
{% endblock %}
"""

# On phones the picker leaves no room for the site's name.
PICKER_CSS = """
@media screen and (max-width: 29.9375em) {
  .md-header__topic:first-child:has(.md-version) > .md-ellipsis { display: none; }
  .md-header__topic .md-version { margin-left: 0; }
}
"""


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True).stdout


def releases():
    """The newest release, then the earlier ones that have a docs site."""
    formula = (ROOT / "Formula/asplanned.rb").read_text()
    newest = re.search(r"refs/tags/(v[0-9A-Za-z.-]+)\.tar\.gz", formula).group(1)
    # Pre-releases sort before their release: alpha, beta, then v0.1.0.
    tags = git("-c", "versionsort.suffix=-", "tag", "--list", "v*", "--sort=-v:refname").decode().split()
    if newest not in tags:
        sys.exit(f"build-docs: no tag {newest}; fetch the tags first (git fetch --tags)")
    older = [t for t in tags[tags.index(newest) + 1:] if git("ls-tree", "--name-only", t, "mkdocs.yml")]
    return newest, older


def build(folder, source):
    """Builds the docs in the directory source into site/folder."""
    conf = source / "mkdocs.yml"
    text = conf.read_text()
    text, n = re.subn(r"(?m)^site_url: .*$", f"site_url: {BASE}{folder}/", text)
    if n != 1 or re.search(r"(?m)^extra:", text):
        sys.exit(f"build-docs: {folder}: mkdocs.yml isn't as expected")
    text += "\nextra:\n  version:\n    provider: mike\n    default: latest\n"
    if folder != "latest":
        # Editing is for the current docs only.
        text = re.sub(r"(?m)^ *- content\.action\.edit\n", "", text)
        text = text.replace("\ntheme:\n", "\ntheme:\n  custom_dir: overrides\n", 1)
        (source / "overrides").mkdir()
        (source / "overrides/main.html").write_text(OUTDATED.replace("VERSION", folder).replace("BASE", BASE))
    conf.write_text(text)
    with open(source / "docs/assets/site.css", "a") as css:
        css.write(PICKER_CSS)
    run = subprocess.run(["zensical", "build", "--clean", "--strict"], cwd=source, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if run.returncode:
        sys.exit(f"build-docs: {folder} failed:\n{run.stdout}")
    shutil.copytree(source / "site", SITE / folder)
    print(f"built {folder}")


def redirects(prefix, pages):
    """Sends prefix/PAGE to latest/PAGE, keeping any #section."""
    for page in pages:
        out = SITE / prefix / page / "index.html"
        out.parent.mkdir(parents=True, exist_ok=True)
        url = html.escape(BASE + "latest/" + (f"{page}/" if page else ""))
        out.write_text(f"""<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<title>asplanned</title>
<link rel="canonical" href="{url}">
<script>location.replace({json.dumps(url)} + location.search + location.hash)</script>
<meta http-equiv="refresh" content="1; url={url}">
<a href="{url}">This page has moved.</a>
</html>
""")


def main():
    newest, older = releases()
    shutil.rmtree(SITE, ignore_errors=True)
    SITE.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        jobs = []
        latest = pathlib.Path(tmp, "latest")
        latest.mkdir()
        shutil.copytree(ROOT / "docs", latest / "docs")
        shutil.copy(ROOT / "mkdocs.yml", latest)
        jobs.append(("latest", latest))
        for tag in older:
            source = pathlib.Path(tmp, tag)
            source.mkdir()
            with tarfile.open(fileobj=io.BytesIO(git("archive", tag, "docs", "mkdocs.yml"))) as tar:
                tar.extractall(source, filter="data")
            jobs.append((tag, source))
        with ThreadPoolExecutor(3) as pool:
            list(pool.map(lambda j: build(*j), jobs))

    versions = [{"version": "latest", "title": f"{newest} (latest)", "aliases": []}]
    versions += [{"version": t, "title": t, "aliases": []} for t in older]
    (SITE / "versions.json").write_text(json.dumps(versions, indent=2) + "\n")
    pages = [p.parent.relative_to(SITE / "latest").as_posix() for p in (SITE / "latest").rglob("index.html")]
    pages = ["" if p == "." else p for p in pages]
    redirects("", pages)
    redirects(newest, pages)
    shutil.copy(SITE / "latest/404.html", SITE / "404.html")
    print(f"site/: {newest} as latest, and {len(older)} earlier releases")


if __name__ == "__main__":
    main()
