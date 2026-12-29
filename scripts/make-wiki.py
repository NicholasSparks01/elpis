#!/usr/bin/env python3
"""Generate the GitHub Wiki pages from docs/*.md, which stay the only source, and check the docs on the way.

    python scripts/make-wiki.py OUT_DIR        (OUT_DIR: an empty folder to preview in, or a clone of the wiki)
    python scripts/make-wiki.py --check        (writes nothing; CI runs this on every pull request)

A page is named after its document's title, up to any ":" or "(". Links between documents become wiki links, and
links to other files in the repository become GitHub links. Nothing is written if a document isn't in PAGES, or a
link or an anchor doesn't resolve. .github/workflows/wiki.yml runs this and pushes the result.

Every generated file starts with MARKER. Only files that have it (or GitHub's own placeholder Home) are ever replaced
or removed: a page somebody wrote in the wiki is left alone, and one in the way of a generated page is an error.
"""
import os
import posixpath
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
REPO = "https://github.com/" + os.environ.get("GITHUB_REPOSITORY", "NicholasSparks01/elpis")
MARKER = "<!-- Generated from docs/ by scripts/make-wiki.py"
PLACEHOLDER = re.compile(r"Welcome to the \S+ wiki!")

# The contents, in reading order. Add a new docs/*.md here (the check fails until you do).
PAGES = [
    ("Start here", ["README.md", "getting-started.md"]),
    ("Using Elpis", ["usage.md", "tui.md", "cli.md", "capsules.md"]),
    ("Networking and security", ["networking.md", "credentials.md", "security.md"]),
    ("Reference", ["configuration.md", "capsule-manifest.md", "troubleshooting.md", "architecture.md", "vmm.md"]),
]

FENCE = re.compile(r"^ {0,3}(```+|~~~+).*?^ {0,3}\1[`~]*[ \t]*$\n?", re.M | re.S)
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(?:(?!\n\s*\n).)*?(?<!`)\1(?!`)", re.S)
LINK = re.compile(r"\]\(([^)\s]+)\)")
HEADING = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t]*#*$", re.M)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")  # universal newlines: some docs are CRLF


def slug(text: str) -> str:
    """GitHub's heading anchor."""
    text = LINK.sub("", text).replace("[", "").strip().lower()
    return "".join("-" if c.isspace() else c for c in text if c.isalnum() or c in "-_" or c.isspace())


def anchors(text: str) -> set[str]:
    seen: dict[str, int] = {}
    out = set()
    for _, heading in HEADING.findall(FENCE.sub("", text)):
        base = slug(heading)
        n = seen.get(base, 0)
        seen[base] = n + 1
        out.add(f"{base}-{n}" if n else base)
    return out


def pages() -> list[tuple[str, str]]:
    """(group, file) in reading order."""
    found = [(group, file) for group, files in PAGES for file in files]
    listed, present = sorted(f for _, f in found), sorted(p.name for p in DOCS.glob("*.md"))
    if listed != present:
        raise SystemExit(f"PAGES in scripts/make-wiki.py and docs/ differ: {sorted(set(listed) ^ set(present)) or 'a page is listed twice'}")
    return found


def generate() -> dict[str, str]:
    """Wiki file name -> contents."""
    order = pages()
    text = {f: read(DOCS / f) for _, f in order}
    ids = {f: anchors(t) for f, t in text.items()}
    h1, title = {}, {}
    for f, t in text.items():
        m = HEADING.match(t)
        if not m or m[1] != "#":
            raise SystemExit(f"docs/{f} should start with a '# Title' line")
        h1[f] = m[2]
        title[f] = "Home" if f == "README.md" else re.split(r"[:(]", m[2])[0].strip()
        if not re.fullmatch(r"\w[\w -]*", title[f]):
            raise SystemExit(f"docs/{f}: '{title[f]}' can't be a wiki page name; use only letters, digits, spaces and hyphens before any ':' or '('")
    if len({t.lower() for t in title.values()}) != len(title):
        raise SystemExit(f"two documents have the same wiki page name: {sorted(title.values())}")
    problems = []

    def url(f: str) -> str:
        # Absolute, because Home is also served at /wiki, where a relative link would miss the wiki
        return f"{REPO}/wiki/{title[f].replace(' ', '-')}"

    def target(f: str, link: str) -> str:
        if re.match(r"[a-z][a-z0-9+.-]*:", link, re.I):
            if link.lower().startswith("http:"):
                problems.append(f"docs/{f}: {link} should be https")
            return link
        path, _, anchor = link.partition("#")
        full = posixpath.normpath(posixpath.join("docs", path)) if path else f"docs/{f}"
        name = full.removeprefix("docs/")
        if name in text and full != name:
            if anchor and anchor not in ids[name]:
                problems.append(f"docs/{f}: no heading for {link}")
            return (url(name) if path else "") + (f"#{anchor}" if anchor else "")
        if full.startswith("..") or not (ROOT / full).exists():
            problems.append(f"docs/{f}: no file for {link}")
        kind = "tree" if (ROOT / full).is_dir() else "blob"
        return f"{REPO}/{kind}/main/{full}" + (f"#{anchor}" if anchor else "")

    def convert(f: str) -> str:
        t = text[f]
        code = [m.span() for m in FENCE.finditer(t)]
        # spans are looked for between fences, so a stray backtick can't pair with one inside a block
        edges = [0, *(x for s in code for x in s), len(t)]
        for a, b in zip(edges[::2], edges[1::2]):
            code += [m.span() for m in CODE_SPAN.finditer(t, a, b)]
        body = LINK.sub(lambda m: m[0] if any(a <= m.start() < b for a, b in code) else f"]({target(f, m[1])})", t)
        # GitHub shows the page name (hyphens as spaces) as the title, so don't say it twice
        if h1[f] == title[f].replace("-", " "):
            body = body.split("\n", 1)[1].lstrip("\n")
        return f"{MARKER}: edit docs/{f}, not this page -->\n\n{body}"

    out = {f"{title[f].replace(' ', '-')}.md": convert(f) for _, f in order}
    side, group = [f"{MARKER} -->"], None
    for g, f in order:
        if g != group:
            side.append(f"\n**{g}**\n")
            group = g
        side.append(f"- [{title[f]}]({url(f)})")
    out["_Sidebar.md"] = "\n".join(side) + "\n"
    out["_Footer.md"] = (f"{MARKER} -->\n\nThese pages are generated from [docs/]({REPO}/tree/main/docs) in the repository. "
                         f"Edits made here are overwritten; [change the file in docs/]({REPO}/blob/main/CONTRIBUTING.md#documentation-and-the-wiki) instead.\n")
    if problems:
        raise SystemExit("\n".join(problems))
    return out


def main() -> None:
    if sys.argv[1:] == ["--check"]:
        print(f"docs/ is fine: {len(generate())} wiki files")
        return
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        raise SystemExit(__doc__)
    out_dir, new = Path(sys.argv[1]), generate()
    out_dir.mkdir(parents=True, exist_ok=True)
    # Any extension: GitHub also takes Home.rst and the like, which would compete with ours
    old = {p: p.read_text(encoding="utf-8", errors="replace") for p in out_dir.iterdir() if p.is_file()}
    ours = {p for p, t in old.items() if t.startswith(MARKER) or (p.stem == "Home" and PLACEHOLDER.fullmatch(t.strip()))}
    names = {Path(n).stem.lower() for n in new}
    clash = sorted(p.name for p in old if p not in ours and p.stem.lower() in names)
    if clash:
        raise SystemExit(f"not generated by this script, so not replaced: {', '.join(clash)}\n"
                         "Move what should be kept into docs/, then delete or rename the page in the wiki and run this again.")
    for p in ours:
        p.unlink()
    for name, body in new.items():
        (out_dir / name).write_text(body, encoding="utf-8", newline="\n")
    print(f"{len(new)} files written to {out_dir}")


if __name__ == "__main__":
    main()
