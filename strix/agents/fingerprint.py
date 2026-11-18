"""A stable hash of everything that shapes agent behavior through text.

Recorded in ``run.json`` so two runs can be compared knowing whether the
prompts differed, used in the static closure cache key so a prompt change
invalidates old closures, and pinned by a test so prompt changes are deliberate.
"""

from __future__ import annotations

import hashlib
from functools import cache
from pathlib import Path

from strix.utils.resource_paths import get_strix_resource_path


def prompt_files() -> list[Path]:
    """The system prompt templates and every built-in skill, in a fixed order."""
    prompts = Path(get_strix_resource_path("agents", "prompts"))
    skills = Path(get_strix_resource_path("skills"))
    files = [*prompts.glob("*.jinja"), *skills.rglob("*.md")]
    return sorted(files, key=lambda p: p.as_posix())


@cache
def prompt_fingerprint() -> str:
    """sha256 over each file's relative path and bytes; first 16 hex chars."""
    root = Path(get_strix_resource_path())
    digest = hashlib.sha256()
    for path in prompt_files():
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()[:16]


def prompt_size_chars() -> int:
    return sum(len(p.read_text(encoding="utf-8")) for p in prompt_files())
