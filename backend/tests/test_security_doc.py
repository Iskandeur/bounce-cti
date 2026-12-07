"""SECURITY.md quotes the code: every path and identifier it puts in backticks must
still exist, or the threat model describes a tool that is no longer this one.

Rule, per block of the document (a paragraph or a list item): a backticked token
is either a path that exists in the tree, or a literal that appears verbatim in
one of the files that the same block cites. Renaming a symbol, deleting a guard
test or moving a file fails here until the document is brought back in line.

What this does NOT do: it is a substring lookup, so a short token (`Read`, `0`)
is found in any comment, and no sentence of the document is tested for truth.
It catches a rename or a removal, nothing more. The one claim checked for real
is the deny list of native tools, compared entry by entry below."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "SECURITY.md"
TOKEN = re.compile(r"`([^`\n]+)`")


def _blocks(text: str) -> list[str]:
    """Paragraphs and list items, each joined on one line (a quoted token never
    spans two lines, but a block does)."""
    out: list[str] = []
    for para in re.split(r"\n\s*\n", text):
        for item in re.split(r"\n(?=- )", para):
            if item.strip():
                out.append(" ".join(item.split()))
    return out


def _is_path(token: str) -> bool:
    return (ROOT / token.rstrip("/")).exists() and not token.startswith("-")


def _check(text: str) -> list[str]:
    problems: list[str] = []
    for block in _blocks(text):
        tokens = TOKEN.findall(block)
        paths = [t for t in tokens if _is_path(t)]
        sources = []
        for p in paths:
            f = ROOT / p.rstrip("/")
            files = sorted(f.glob("*.py")) if f.is_dir() else [f]
            sources.extend(x.read_text(encoding="utf-8") for x in files)
        for t in tokens:
            if t in paths:
                continue
            if "/" in t and re.fullmatch(r"[\w./-]+\.\w+", t):
                problems.append(f"missing file: {t}")
            elif not paths:
                problems.append(f"`{t}` is quoted in a block that cites no file: {block[:70]}")
            elif not any(t in s for s in sources):
                problems.append(f"`{t}` not found in {paths}")
    return problems


def test_every_quoted_path_and_identifier_still_exists():
    text = DOC.read_text(encoding="utf-8")
    assert len(TOKEN.findall(text)) > 40      # the document is actually anchored
    assert _check(text) == []


def test_the_check_catches_a_renamed_symbol_a_missing_file_and_a_floating_token():
    renamed = "See `backend/auth.py` and its `no_such_function_here`."
    assert any("no_such_function_here" in p for p in _check(renamed))
    gone = "See `backend/no_such_module.py`."
    assert _check(gone) == ["missing file: backend/no_such_module.py"]
    floating = "The `pin_hmac` function is safe."
    assert any("cites no file" in p for p in _check(floating))
    # ... and a symbol is looked up in its own block, not in the whole tree.
    elsewhere = "See `backend/auth.py`.\n\nSee `Dockerfile` and `pin_hmac`."
    assert any("pin_hmac" in p for p in _check(elsewhere))
    assert _check("See `backend/auth.py` and `pin_hmac`.") == []


def test_native_tools_named_as_denied_are_entries_of_the_deny_list():
    """Exact membership, not a substring: `Read` in a comment is not a denial."""
    runner = (ROOT / "backend" / "agent_runner.py").read_text(encoding="utf-8")
    denied = set(re.search(r'^_DISALLOWED_TOOLS = "([^"]+)"', runner, re.M).group(1).split(","))
    block = next(b for b in _blocks(DOC.read_text(encoding="utf-8"))
                 if "`--disallowedTools` (`_DISALLOWED_TOOLS`) removes" in b)
    listed = TOKEN.findall(block.split("removes", 1)[1])
    assert len(listed) >= 9
    assert set(listed) == denied          # the document lists the whole list, no more
    # The runner still passes the flags the document describes.
    for flag in ('"--strict-mcp-config"', '"--disallowedTools", _DISALLOWED_TOOLS',
                 '"--permission-mode", "bypassPermissions"'):
        assert flag in runner


def test_the_document_does_not_promise_more_than_the_check():
    text = " ".join(DOC.read_text(encoding="utf-8").split())
    assert "cannot silently drift" not in text
    assert "no shell, no file access and no native web access" not in text
    assert "deny list, not an allow list" in text


def test_reporting_channel_is_private_and_carries_no_address():
    text = DOC.read_text(encoding="utf-8")
    assert 'Security tab, "Report a' in " ".join(text.split())
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text)
    assert "mailto:" not in text


def test_contributing_points_here_instead_of_restating():
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "(./SECURITY.md)" in contributing
    assert "Report a vulnerability" not in contributing
