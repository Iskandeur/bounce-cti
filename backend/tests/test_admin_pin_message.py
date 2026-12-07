"""The refusal to rotate an admin PIN names the variable the server reads.

The route used to send the operator to ``BOUNCE_ADMIN_PIN``; the startup hook
reads ``ADMIN_PIN`` (the name in .env.example, docker-compose.yml and the CI
smoke test). A 400 that points at a variable nobody reads is a dead end.
"""
import inspect
import re
from pathlib import Path

import pytest
from fastapi import HTTPException

from backend import main


def _env_name_read_at_startup() -> str:
    names = re.findall(r'bootstrap_admin\(os\.getenv\("([A-Z_]+)"\)\)',
                       inspect.getsource(main))
    assert len(names) == 1, names
    return names[0]


def test_startup_reads_admin_pin():
    assert _env_name_read_at_startup() == "ADMIN_PIN"


def test_rotating_an_admin_pin_is_refused_with_the_variable_that_is_read(monkeypatch):
    monkeypatch.setattr(main.auth, "get_user",
                        lambda uid: {"id": uid, "is_admin": 1,
                                     "allowed_models": None, "label": None})
    monkeypatch.setattr(main.auth, "rotate_pin",
                        lambda uid: pytest.fail("an admin PIN must not be rotated"))
    with pytest.raises(HTTPException) as exc:
        main.admin_rotate_pin(7, 1)
    assert exc.value.status_code == 400
    name = _env_name_read_at_startup()
    assert re.search(rf"(?<![A-Z_]){name}(?![A-Z_])", exc.value.detail), exc.value.detail
    assert "BOUNCE_ADMIN_PIN" not in exc.value.detail


PHANTOM = "BOUNCE_" + "ADMIN_PIN"
BACKEND = Path(main.__file__).resolve().parent
REPO = BACKEND.parent


def test_no_other_admin_pin_variable_is_named_in_the_backend():
    sources = [p for p in BACKEND.rglob("*.py")
               if "tests" not in p.relative_to(BACKEND).parts]
    assert len(sources) > 5, sources
    hits = [str(p.relative_to(REPO)) for p in sources
            if PHANTOM in p.read_text(encoding="utf-8")]
    assert hits == []


@pytest.mark.parametrize("name", ["README.md", "eval/README.md", ".env.example",
                                  "docker-compose.yml"])
def test_the_public_docs_do_not_name_it_either(name):
    path = REPO / name
    if not path.exists():
        pytest.skip(f"{name} absent")
    assert PHANTOM not in path.read_text(encoding="utf-8")
