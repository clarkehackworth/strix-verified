from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.tools.static_candidates import callgraph
from strix.tools.static_candidates.prepass import merge_by_severity


if TYPE_CHECKING:
    import io
    from pathlib import Path


class _Result:
    def __init__(self, stdout: bytes) -> None:
        self.stdout = stdout
        self.stderr = b""

    def ok(self) -> bool:
        return True


class _Session:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.commands: list[str] = []

    async def write(self, path: Path, data: io.BytesIO) -> None:
        self.files[str(path)] = data.read()

    async def exec(self, *command: str, **_kwargs: Any) -> _Result:
        self.commands.append(command[-1])
        return _Result(json.dumps([{"reach": "reachable"}] * 5000).encode())


@pytest.mark.asyncio
async def test_label_candidates_sends_large_stdin_through_a_file() -> None:
    session = _Session()
    candidates = [{"file": f"/workspace/apps/f{i}.ts", "lines": [i]} for i in range(5000)]

    await callgraph.label_candidates(session, "/workspace/.source-aware/g.json", candidates)

    (command,) = session.commands
    (stdin_path,) = session.files
    # The payload is in a file the command redirects from, never inline in argv.
    assert len(command) < 1000
    assert f"< {stdin_path}" in command
    assert f"rm -f {stdin_path}" in command
    assert json.loads(session.files[stdin_path])[0] == ["/workspace/apps/f0.ts", 0]
    assert all(c["reach"] == "reachable" for c in candidates)


def test_merge_by_severity_shares_the_cap_between_sources() -> None:
    apps = [{"id": f"apps-high-{i}", "severity": "high"} for i in range(200)]
    api = [{"id": "api-critical", "severity": "critical"}] + [
        {"id": f"api-high-{i}", "severity": "high"} for i in range(50)
    ]

    merged = merge_by_severity([apps, api])

    assert len(merged) == 251
    assert merged[0]["id"] == "api-critical"
    # Within one severity the sources take turns, so a cap of 150 reaches both.
    top = [c["id"] for c in merged[:150]]
    assert sum(i.startswith("api-") for i in top) == 51
    assert top[1:5] == ["apps-high-0", "api-high-0", "apps-high-1", "api-high-1"]
