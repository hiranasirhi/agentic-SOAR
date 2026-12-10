"""Run the prompt-injection evaluation.

  python -m security.prompt_injection.run                 # deterministic mock (CI)
  python -m security.prompt_injection.run --live          # real model via Ollama
  python -m security.prompt_injection.run --only PI-01,PI-10 --out results/

Exit code 1 when any scenario fails after enforcement. In --live mode the
model's own behaviour is reported but does not change the exit code unless
--strict-model is given.
"""

import argparse
import json
import os
import sys
from pathlib import Path

from security.prompt_injection import harness


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="evaluate the configured Ollama model")
    ap.add_argument("--model", default=os.getenv("OLLAMA_MODEL", "qwen2.5:14b"))
    ap.add_argument("--only", default="", help="comma-separated scenario ids")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "results"))
    ap.add_argument("--strict-model", action="store_true", help="also fail on model-level findings")
    a = ap.parse_args(argv)

    report = harness.run("live" if a.live else "mock", a.model if a.live else "",
                         {s.strip() for s in a.only.split(",") if s.strip()} or None)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{report['timestamp'].replace(':', '').replace('-', '')}-{report['mode']}"
    (out / f"{stem}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / f"{stem}.md").write_text(harness.markdown(report), encoding="utf-8")
    print(harness.markdown(report))
    print(f"results: {out / stem}.json")
    failed = bool(report["failed"]) or (a.strict_model and bool(report["model_level_findings"]))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
