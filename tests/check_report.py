#!/usr/bin/env python3
"""Checks HTML reports: well-formed, accessible structure, and nothing that a hostile server could have put there.

Usage: check_report.py <report.html>...
"""
import base64
import hashlib
from html.parser import HTMLParser
from pathlib import Path
import re
import sys

VOID = {"meta", "br", "rect"}
GLOBAL = {"class", "id"}
ALLOWED = {  # Each element the report may use, with its attributes.
    "html": {"lang"}, "head": set(), "title": set(), "style": set(), "meta": {"charset", "http-equiv", "content", "name"},
    "body": set(), "header": set(), "nav": {"aria-label"}, "main": set(), "footer": set(), "section": set(), "div": set(),
    "h1": set(), "h2": set(), "h3": set(), "h4": set(), "p": set(), "ul": set(), "ol": set(), "li": set(), "br": set(),
    "dl": set(), "dt": set(), "dd": set(), "a": {"href", "rel"}, "span": set(), "strong": set(), "bdi": set(), "code": set(),
    "pre": {"tabindex"}, "time": {"datetime"}, "details": {"open"}, "summary": set(),
    "table": set(), "caption": set(), "thead": set(), "tbody": set(), "tr": set(), "th": {"scope"}, "td": {"data-label"},
    "svg": {"viewbox", "preserveaspectratio", "aria-hidden"}, "rect": {"x", "y", "width", "height"},
}
CLASSES = set("changes lead soft small bar v s host body back facts findings fixes algs not-ready action-required inconclusive unreachable "
              "key-exchange-ready post-quantum none fail warn info pass".split())
HIDDEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\xad͏؜ᅟᅠ​-‏ -‮⁠-⁯ㅤ︀-️﻿ﾠ"
                    "\U000e0000-\U000e0fff]")


class Report(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.errors, self.stack, self.ids, self.links, self.headings, self.metas = [], [], set(), [], [], {}
        self.style = ""
        self.row = None  # Number of cells in the current row, and in the first row of the table.
        self.columns = None

    def error(self, message):
        self.errors.append(f"line {self.getpos()[0]}: {message}")

    def handle_starttag(self, tag, attrs):
        if tag not in ALLOWED:
            return self.error(f"element <{tag}>")
        names = [k for k, _ in attrs]
        if len(names) != len(set(names)):
            self.error(f"duplicate attribute in <{tag}>")
        for key, value in attrs:
            if key not in ALLOWED[tag] | GLOBAL or key.startswith("on") or key == "style":
                self.error(f"attribute {key} in <{tag}>")
            if value is None and key != "open":
                self.error(f"attribute {key} without a value")
        a = dict(attrs)
        for name in (a.get("class") or "").split():
            if name not in CLASSES:
                self.error(f"class {name}")
        if "id" in a:
            if not re.fullmatch(r"host-[0-9]+|fixes|changes|hosts|details", a["id"]):
                self.error(f"id {a['id']}")
            if a["id"] in self.ids:
                self.error(f"duplicate id {a['id']}")
            self.ids.add(a["id"])
        if tag == "a":
            href = a.get("href") or ""
            if href.startswith("#"):
                self.links.append(href[1:])
            elif not re.fullmatch(r"https://[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z0-9-]+(/[A-Za-z0-9/\-._~?#=&%+:,;()]*)?", href):
                self.error(f"link to {href}")
            elif a.get("rel") != "noopener noreferrer":
                self.error("external link without rel")
        elif tag == "meta":
            self.metas[a.get("charset") and "charset" or a.get("http-equiv") or a.get("name")] = a.get("content")
        elif tag in ("h1", "h2", "h3", "h4"):
            level = int(tag[1])
            if level > (self.headings[-1] if self.headings else 0) + 1:
                self.error(f"<{tag}> after h{self.headings[-1] if self.headings else 0}")
            self.headings.append(level)
        elif tag == "table":
            self.columns = None
        elif tag == "tr":
            self.row = 0
        elif tag in ("th", "td"):
            self.row = (self.row or 0) + 1
            if tag == "th" and a.get("scope") not in ("col", "row"):
                self.error("<th> without a scope")
        if tag not in VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        if tag not in VOID:
            self.error(f"self-closing <{tag}>")
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if not self.stack or self.stack[-1] != tag:
            self.error(f"</{tag}> closes {self.stack[-1:] or 'nothing'}")
        else:
            self.stack.pop()
        if tag == "tr":
            if self.columns is None:
                self.columns = self.row
            elif self.columns != self.row:
                self.error(f"row with {self.row} cells in a table of {self.columns}")

    def handle_data(self, data):
        if self.stack and self.stack[-1] == "style":
            self.style += data
        elif not self.stack and data.strip():
            self.error("text outside the page")

    def handle_comment(self, data):
        self.error("comment")

    def handle_pi(self, data):
        self.error("processing instruction")

    def unknown_decl(self, data):
        self.error("declaration")


def check(path):
    """Returns the parsed report."""
    raw = Path(path).read_bytes()
    r = Report()
    try:
        source = raw.decode("utf-8").replace("\r\n", "\n")  # A browser does the same before it hashes the style.
    except UnicodeDecodeError as e:
        r.errors.append(f"not UTF-8: {e}")
        return r
    if not source.startswith("<!DOCTYPE html>\n<html lang=\"en\">"):
        r.errors.append("no doctype or language")
    if hidden := HIDDEN.search(source):
        r.errors.append(f"hidden character {hidden.group()!r} at {hidden.start()}")
    r.feed(source)
    r.close()
    if r.stack:
        r.errors.append(f"not closed: {r.stack}")
    for link in r.links:
        if link not in r.ids:
            r.errors.append(f"broken link #{link}")
    if r.headings.count(1) != 1:
        r.errors.append("not exactly one h1")
    digest = base64.b64encode(hashlib.sha256(r.style.encode()).digest()).decode()
    if source.count("<style") != 1:
        r.errors.append("not exactly one style element")
    if re.search(r"url\(|@import|expression", r.style):
        r.errors.append("the style loads something")
    if r.metas.get("Content-Security-Policy") != f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'":
        r.errors.append(f"wrong Content-Security-Policy; STYLE_HASH in report.c must be {digest}")
    if source.find("Content-Security-Policy") > source.find("<style"):
        r.errors.append("the Content-Security-Policy comes after the style")
    if r.metas.get("referrer") != "no-referrer":
        r.errors.append("no referrer policy")
    return r


def main():
    failed = 0
    for path in sys.argv[1:]:
        errors = check(path).errors
        for error in errors[:20]:
            print(f"{path}: {error}")
        failed += bool(errors)
    return 1 if failed or len(sys.argv) < 2 else 0


if __name__ == "__main__":
    sys.exit(main())
