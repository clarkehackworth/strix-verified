"""Pin the prompt fingerprint so prompt and skill changes are deliberate.

Previous research found that adding general prose to a prompt made detection worse,
twice. ``tests/test_prompt_baseline.py`` fails whenever the prompt templates or
skills change until the baseline is re-recorded with the benchmark that
justified the change:

    python -m strix.bench.prompt_baseline --benchmark "variance: run-a,run-b,run-c"

Growth above ``MAX_GROWTH`` additionally needs ``--allow-growth "<reason>"``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from strix.agents.fingerprint import prompt_fingerprint, prompt_size_chars


BASELINE_PATH = Path(__file__).resolve().parents[2] / "tests" / "prompt_baseline.json"
MAX_GROWTH = 0.02


def read_baseline(path: Path = BASELINE_PATH) -> dict[str, object]:
    data: dict[str, object] = json.loads(path.read_text(encoding="utf-8"))
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--benchmark",
        required=True,
        help="what you measured to justify the change (run names, variance or ground-truth result)",
    )
    parser.add_argument("--allow-growth", metavar="REASON", default=None)
    args = parser.parse_args(argv)

    chars = prompt_size_chars()
    previous = read_baseline() if BASELINE_PATH.exists() else None
    if previous is not None:
        growth = (chars - int(previous["chars"])) / int(previous["chars"])  # type: ignore[call-overload]
        if growth > MAX_GROWTH and not args.allow_growth:
            print(
                f"Prompts grew {growth:.1%} (limit {MAX_GROWTH:.0%}). Shrink them, or pass "
                "--allow-growth with the measured reason.",
                file=sys.stderr,
            )
            return 1
    baseline = {
        "fingerprint": prompt_fingerprint(),
        "chars": chars,
        "benchmark": args.benchmark,
        "growth_reason": args.allow_growth,
    }
    BASELINE_PATH.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(baseline, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
