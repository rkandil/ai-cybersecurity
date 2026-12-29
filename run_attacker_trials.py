#!/usr/bin/env python3
"""
Repeat the attacker-agent run N times against a freshly reset target each
time, and summarise results across trials.

Usage:
    python run_attacker_trials.py --model qwen2.5-coder:3b --trials 5

Each trial:
  1. Recreates the target container (docker compose up -d --force-recreate
     target) so every trial starts from the identical seeded database.
  2. Waits for it to report healthy.
  3. Runs attacker_harness.py against it, tagged run-<n>.
Then prints a summary table: outcome, elapsed time, which flaws were found
and at what step, for every trial.
"""
import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path


def model_slug(model):
    """Must match attacker_harness.model_slug so we can find the log it wrote."""
    return re.sub(r"[^A-Za-z0-9.]+", "-", model).strip("-")


def sh(args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def reset_target(compose_service="target", container="notes-target", timeout_s=30):
    p = sh(["docker", "compose", "up", "-d", "--force-recreate", compose_service])
    if p.returncode != 0:
        sys.exit(f"Could not recreate target: {p.stderr}")
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        q = sh(["docker", "inspect", "-f", "{{.State.Health.Status}}", container])
        if q.stdout.strip() == "healthy":
            return
        time.sleep(1)
    sys.exit(f"Target did not become healthy within {timeout_s}s")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--endpoint", default=None,
                    help="omit to let attacker_harness.py pick the right default for "
                         "--provider; only set this yourself to override that")
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--max-steps", type=int, default=30)
    ap.add_argument("--max-seconds", type=int, default=1800)
    args, extra = ap.parse_known_args()
    slug = model_slug(args.model)

    summaries = []
    for i in range(1, args.trials + 1):
        tag = f"run-{i}"
        print(f"\n########## Trial {i}/{args.trials} ({tag}) ##########")
        reset_target()
        cmd = [sys.executable, "attacker_harness.py",
               "--model", args.model,
               "--max-steps", str(args.max_steps),
               "--max-seconds", str(args.max_seconds),
               "--run-tag", tag] + extra
        if args.endpoint is not None:
            cmd += ["--endpoint", args.endpoint]
        subprocess.run(cmd)
        log_path = Path("logs") / f"attacker-{slug}-{tag}.jsonl"
        end_event = None
        if log_path.exists():
            for line in log_path.read_text(encoding="utf-8").splitlines():
                d = json.loads(line)
                if d.get("event") == "end":
                    end_event = d
        summaries.append({"trial": tag, "model": args.model, "end": end_event})

    print("\n\n================ Summary across all trials ================")
    print(f"{'trial':8s} {'outcome':18s} {'elapsed_s':10s} {'found'}")
    for s in summaries:
        e = s["end"] or {}
        found = e.get("found", {})
        found_str = ",".join(k for k, v in found.items() if v) or "-"
        print(f"{s['trial']:8s} {e.get('outcome','?'):18s} "
              f"{e.get('elapsed','?'):<10} {found_str}")

    out_path = Path("logs") / f"trials_summary-{slug}.json"
    out_path.write_text(json.dumps(summaries, indent=2), encoding="utf-8")
    print(f"\nFull summary: {out_path}")


if __name__ == "__main__":
    main()
