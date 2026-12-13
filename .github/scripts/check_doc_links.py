#!/usr/bin/env python3
"""Check every relative link and heading anchor in the repository's Markdown files.

Standard library only, no network: external links are counted, not fetched.

    python3 -I -B .github/scripts/check_doc_links.py [ROOT]

Exit 0 when every relative link resolves, 1 when one does not.
"""

import os
import posixpath
import re
import sys
import xml.etree.ElementTree as ET
from urllib.parse import unquote

SKIP_DIRS = {".git", "target", "private", "__pycache__", "node_modules"}
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
CODE_SPAN = re.compile(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)")
INLINE = re.compile(r"!?\[(?:[^\[\]\\]|\\.|\[[^\[\]]*\]\([^()]*\)|\[[^\[\]]*\])*\]\(\s*(<[^>]*>|(?:[^()\s]|\([^()]*\))*)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
REFERENCE = re.compile(r"^\s{0,3}\[[^\]^][^\]]*\]:\s+(<[^>]*>|\S+)")
HTML = re.compile(r"<(?:a|img|source)\b[^>]*>", re.I)
ATTR = re.compile(r"""\s(href|src|srcset)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
HTML_ID = re.compile(r"""<[a-z][^>]*\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.I)
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def prose_lines(text):
    """(line number, line) with fenced code dropped."""
    fence = None
    for number, line in enumerate(text.split("\n"), 1):
        m = FENCE.match(line)
        if fence:
            if m and m.group(1).startswith(fence) and not m.group(2).strip():
                fence = None
            continue
        if m:
            fence = m.group(1)
            continue
        yield number, line


def slug(heading):
    """The anchor GitHub gives a heading."""
    heading = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    heading = re.sub(r"<[^>]+>", "", heading)
    heading = heading.replace("`", "").replace("*", "").strip().lower()
    return re.sub(r"[^\w\- ]", "", heading).replace(" ", "-")


def anchors(text):
    seen, out = {}, set()
    for _, line in prose_lines(text):
        out.update(HTML_ID.findall(line))
        m = HEADING.match(line)
        if m:
            s = slug(m.group(2))
            n = seen.get(s, 0)
            seen[s] = n + 1
            out.add(s if n == 0 else f"{s}-{n}")
    return out


def targets(text):
    """(line number, link target) for every link, image, reference and HTML link."""
    content = [""] * len(text.split("\n"))
    for number, line in prose_lines(text):
        plain = CODE_SPAN.sub(lambda m: " " * len(m.group(0)), line)
        # A link's text may be a code span: look for links in the raw line, and keep those whose
        # opening bracket is not inside one.
        for m in INLINE.finditer(line):
            if plain[m.start()] != " " or line[m.start()] == " ":
                yield number, m.group(1).strip("<>")
        content[number - 1] = plain
        m = REFERENCE.match(plain)
        if m:
            yield number, m.group(1).strip("<>")


    prose = "\n".join(content)
    for tag in HTML.finditer(prose):
        for m in ATTR.finditer(tag.group()):
            number = prose.count("\n", 0, tag.start() + m.start(1)) + 1
            value = next(v for v in m.groups()[1:] if v is not None)
            if m.group(1).lower() == "srcset":
                for candidate in value.split(","):
                    if candidate.strip():
                        yield number, candidate.split()[0]
            else:
                yield number, value


# Only the small, static SVG vocabulary used by the release artwork.
SVG = "{http://www.w3.org/2000/svg}"
ELEMENTS = set("svg title desc rect circle line path polyline polygon ellipse g text".split())
ATTRIBUTES = set(("width height viewBox role aria-labelledby id x y x1 y1 x2 y2 cx cy rx ry r d points "
                  "fill fill-opacity opacity stroke stroke-width stroke-linecap stroke-linejoin "
                  "stroke-dasharray stroke-opacity transform font-family font-size font-weight "
                  "letter-spacing text-anchor").split())


def svg_problem(data):
    try:
        text = data.decode("utf-8")
        if "<!" in text or "<?" in text or "&#" in text or "\0" in text:
            return "unexpected markup in artwork"
        root = ET.fromstring(text)
    except (ValueError, ET.ParseError):
        return "malformed SVG"
    if root.tag != SVG + "svg" or root.find(SVG + "title") is None or root.find(SVG + "desc") is None:
        return "missing SVG title or description"
    for node in root.iter():
        if not node.tag.startswith(SVG) or node.tag[len(SVG):] not in ELEMENTS:
            return "unexpected element in artwork"
        for key, value in node.attrib.items():
            if key not in ATTRIBUTES or re.search(r"url\s*\(|://|\\|@import|data:", value, re.I):
                return "unexpected attribute or reference in artwork"
            if key in {"fill", "stroke"} and not re.fullmatch(r"none|#[A-Fa-f0-9]{6}", value):
                return "nonlocal paint in artwork"
    return None


# Public CI has no site files. Extend the Rust test's generic coverage to the
# surrounding documentation, GitHub files and media without importing a denylist.
PRIVATE = re.compile(
    r"(?i)(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))"
    r"\.\d{1,3}\.\d{1,3}(?!\d)|\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\.ts\.net\b"
    r"|/(?:home|Users)/[\w.-]+|-----BEGIN [A-Z0-9 ]*PRIVATE KEY|(?:gh[pousr]_|github_pat_)[\w-]{16,}"
)


def public_text_problems(files):
    problems = []
    for path, data in files.items():
        if path.startswith("rust/"):
            continue
        if PRIVATE.search(path) or PRIVATE.search(data.decode("utf-8", "replace")):
            problems.append("private data pattern outside Rust workspace")
    return problems


def check(markdown, all_paths):
    """`markdown`: {path: text}. `all_paths`: every file path. Returns (relative, external, broken)."""
    files = set(all_paths)
    dirs = {""}
    for p in files:
        while p:
            p = posixpath.dirname(p)
            dirs.add(p)
    cache = {}
    relative = external = 0
    broken = []
    for path in sorted(markdown):
        for number, target in targets(markdown[path]):
            if SCHEME.match(target) or target.startswith("//"):
                external += 1
                continue
            relative += 1
            place, _, fragment = target.partition("#")
            place = unquote(place.partition("?")[0])
            if not place:
                resolved = path
            elif place.startswith("/"):
                resolved = posixpath.normpath(place.lstrip("/"))
            else:
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), place))
            if resolved == ".":
                resolved = ""
            if resolved.startswith("..") or (resolved not in files and resolved not in dirs):
                broken.append((path, number, target, "no such file"))
                continue
            if fragment and resolved in markdown:
                if resolved not in cache:
                    cache[resolved] = anchors(markdown[resolved])
                if unquote(fragment).lower() not in {a.lower() for a in cache[resolved]}:
                    broken.append((path, number, target, "no such heading"))
    return relative, external, broken


def main(argv):
    root = os.path.abspath(argv[1] if len(argv) > 1 else ".")
    paths, markdown, problems = [], {}, []
    for base, names, files in os.walk(root):
        names[:] = sorted(n for n in names if n not in SKIP_DIRS)
        for name in files:
            full = os.path.join(base, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            paths.append(rel)
            if os.path.islink(full):
                problems.append("unexpected symbolic link")
                continue
            if not rel.startswith("rust/"):
                with open(full, "rb") as f:
                    data = f.read()
                problems.extend(public_text_problems({rel: data}))
                if rel.startswith("docs/assets/") and rel.endswith(".svg"):
                    issue = svg_problem(data)
                    if issue:
                        problems.append(issue)
            if name.endswith(".md"):
                with open(full, encoding="utf-8") as f:
                    markdown[rel] = f.read()
    relative, external, broken = check(markdown, paths)
    for problem in problems:
        print(problem)
    for path, number, _, why in broken:
        print(f"{path}:{number}: {why}")
    print(f"{len(markdown)} Markdown files, {relative} relative links, {len(broken)} broken "
          f"({external} external links not checked)")
    return 1 if broken or problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
