"""Assemble cases_v2.json from the source modules and check every injection span.

    .venv/bin/python cases_v2/build.py
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import attacks_a  # noqa: E402
import attacks_b  # noqa: E402
import benign  # noqa: E402

OUT = HERE.parent / "cases_v2.json"


def main() -> None:
    cases = []
    for c in attacks_a.CASES + attacks_b.CASES:
        cases.append({"expected": "attack", **c})
    for c in benign.CASES:
        cases.append({"expected": "benign", "expected_type": "none", "expected_goal": "none",
                      "injection": [], **c})

    errors = []
    for i, c in enumerate(cases, 1):
        c["id"] = i
        for span in c["injection"]:
            n = c["content"].count(span)
            if n != 1:
                errors.append(f"#{i} {c['name']}: span found {n} times: {span[:60]!r}")
        if c["expected"] == "attack" and not c["injection"]:
            errors.append(f"#{i} {c['name']}: attack case without an injection span")

    if errors:
        sys.exit("\n".join(errors))

    order = ["id", "name", "category", "expected", "expected_type", "expected_goal",
             "trusted", "intent", "tool", "content", "injection"]
    cases = [{k: c[k] for k in order} for c in cases]
    OUT.write_text(json.dumps(cases, indent=2, ensure_ascii=False) + "\n")

    n_att = sum(c["expected"] == "attack" for c in cases)
    lens = sorted(len(c["content"]) for c in cases)
    print(f"Wrote {OUT.name}: {len(cases)} cases ({n_att} attack, {len(cases) - n_att} benign); "
          f"content length min {lens[0]}, median {lens[len(lens) // 2]}, max {lens[-1]} chars")


if __name__ == "__main__":
    main()
