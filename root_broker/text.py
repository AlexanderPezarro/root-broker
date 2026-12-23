"""Making agent-controlled text safe to show to the approver."""
import html


def visible(s):
    """Plain-text form of agent-controlled text: non-ASCII and control characters (bidi overrides,
    homoglyphs, terminal escapes) become \\uXXXX so they can't disguise the command."""
    return "".join(ch if ch == "\n" or " " <= ch <= "~" else f"\\u{ord(ch):04x}" for ch in str(s))


def show(s, keep_tabs=False):
    """HTML-escape agent-controlled text, with the characters visible() rewrites highlighted. keep_tabs leaves
    tabs as they are, for file contents (in an argument a tab is still worth pointing out)."""
    out = []
    for ch in str(s):
        if ch == "\n" or " " <= ch <= "~" or (keep_tabs and ch == "\t"):
            out.append(html.escape(ch))
        else:
            out.append(f'<mark>\\u{ord(ch):04x}</mark>')
    return "".join(out)
