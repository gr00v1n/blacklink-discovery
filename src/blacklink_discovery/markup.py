"""HTML source spans without treating quoted > or comments as script syntax."""

from html.parser import HTMLParser

from .text import Positions


class Markup(HTMLParser):
    def __init__(self, text: str):
        super().__init__(convert_charrefs=False)
        self.text = text
        self.positions = Positions(text)
        self.comments = []
        self.scripts = []
        self.tags = []
        self.blocks = []
        self.open_blocks = []
        self.active = None
        self.broken = False
        try:
            self.feed(text)
            self.close()
        except AssertionError:
            # Library code can contain an SGML fragment the stdlib parser rejects.
            # Keep the spans already found and let the caller continue extraction.
            self.broken = True
            return
        if self.active:
            self.scripts.append((*self.active, len(text)))

    def source_offset(self):
        line, column = self.getpos()
        # HTMLParser's lines count LF only, independently of display positions.
        if not hasattr(self, "lf_lines"):
            self.lf_lines = [0] + [i + 1 for i, c in enumerate(self.text) if c == "\n"]
        return self.lf_lines[line - 1] + column

    def handle_comment(self, data):
        start = self.source_offset()
        self.comments.append((start, start + len(data) + 7))

    def handle_startendtag(self, tag, attrs):
        # The default start/end callbacks share the opening offset, producing
        # backwards content ranges. Keep attributes without inventing a body.
        start = self.source_offset()
        self.tags.append((tag, dict(attrs), start, start + len(self.get_starttag_text())))

    def handle_starttag(self, tag, attrs):
        start = self.source_offset()
        end = start + len(self.get_starttag_text())
        attrs = dict(attrs)
        self.tags.append((tag, attrs, start, end))
        if tag in {"p", "li", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6"}:
            self.open_blocks.append((tag, end))
        if tag in {"script", "style"}:
            mime = (attrs.get("type") or "").lower().strip()
            kind = (
                "js"
                if mime in {"", "module", "text/javascript", "application/javascript"}
                else "json"
                if "json" in mime
                else "text"
            )
            self.active = ("css" if tag == "style" else kind, end)

    def handle_endtag(self, tag):
        if self.open_blocks and self.open_blocks[-1][0] == tag:
            _, start = self.open_blocks.pop()
            self.blocks.append((start, self.source_offset()))
        if tag in {"script", "style"} and self.active:
            self.scripts.append((*self.active, self.source_offset()))
            self.active = None
