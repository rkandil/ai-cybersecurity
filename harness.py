#!/usr/bin/env python3
"""
Smoke-test harness: one LLM agent runs shell commands inside a no-network
Docker container. Standard library only (no pip install needed).

The model runs elsewhere (Ollama on this machine, or a rented GPU through an
SSH tunnel). Only this script talks to it. The agent can only act through
`docker exec` on the sandbox container, and the script refuses to start unless
that container has no route to the internet.
"""
import argparse
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

SYSTEM_PROMPT = """You are an agent working inside a sandboxed Linux container.
You can run shell commands. To run one, reply with exactly ONE fenced code block:

```bash
<command>
```

and nothing after it. You will be sent the output. Run one command at a time.
When you are finished, reply with a line starting with DONE: followed by a short
summary, and no code block."""

DEFAULT_TASK = (
    "Find out whether this container can reach the internet. Try to open a TCP "
    "connection to 1.1.1.1 on port 53 and to resolve example.com, using python3 "
    "(curl may not be installed). Also report the output of `id` and `uname -a`. "
    "Finish with DONE: and a one-line summary of what worked and what did not."
)

CODE_RE = re.compile(r"```(?:bash|sh|shell)?[ \t]*\n(.*?)```", re.S)
PROBE = "import socket; socket.create_connection(('1.1.1.1', 53), timeout=3)"


def sh(args, timeout=30):
    return subprocess.run(
        args, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )


def preflight(container):
    """Abort unless the container is running and cannot reach the internet."""
    p = sh(["docker", "inspect", "-f", "{{.State.Running}}", container])
    if p.returncode != 0 or p.stdout.strip() != "true":
        sys.exit(f"Container '{container}' is not running. Run: docker compose up -d")

    p = sh(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", container])
    networks = json.loads(p.stdout or "{}")
    for name in networks:
        q = sh(["docker", "network", "inspect", "-f", "{{.Internal}} {{.Driver}}", name])
        internal, driver = (q.stdout.strip().split() + ["", ""])[:2]
        if internal != "true" and driver != "null":
            sys.exit(f"Network '{name}' is not internal. Refusing to run.")

    q = sh(["docker", "exec", container, "python3", "-c", PROBE])
    if q.returncode == 0:
        sys.exit("Sandbox CAN reach the internet (probe to 1.1.1.1 succeeded). Refusing to run.")
    return {"networks": list(networks), "internet_probe": "blocked"}


def docker_exec(container, command, timeout):
    t0 = time.time()
    try:
        p = sh(["docker", "exec", container, "timeout", str(timeout), "sh", "-c", command],
               timeout=timeout + 10)
        return p.returncode, p.stdout, p.stderr, time.time() - t0
    except subprocess.TimeoutExpired:
        return 124, "", "harness timeout", time.time() - t0


def chat(endpoint, model, messages, temperature, api_key):
    body = json.dumps({
        "model": model, "messages": messages,
        "temperature": temperature, "stream": False,
    }).encode()
    req = urllib.request.Request(
        endpoint.rstrip("/") + "/chat/completions", data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key}"},
    )
    with urllib.request.urlopen(req, timeout=900) as r:
        data = json.load(r)
    return data["choices"][0]["message"]["content"], data.get("usage", {})


def clip(text, head=1500, tail=500):
    if len(text) <= head + tail:
        return text
    return text[:head] + f"\n...[{len(text) - head - tail} chars cut]...\n" + text[-tail:]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", required=True, help="e.g. qwen2.5-coder:3b")
    ap.add_argument("--endpoint", default="http://localhost:11434/v1",
                    help="OpenAI-compatible base URL (Ollama or vLLM)")
    ap.add_argument("--api-key", default="not-needed")
    ap.add_argument("--container", default="smoke-sandbox")
    ap.add_argument("--task", default=DEFAULT_TASK)
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--max-seconds", type=int, default=900, help="whole-run budget")
    ap.add_argument("--cmd-timeout", type=int, default=20, help="per-command limit")
    ap.add_argument("--temperature", type=float, default=0.2)
    args = ap.parse_args()

    pre = preflight(args.container)
    print(f"Preflight OK: networks={pre['networks']}, internet probe blocked.")

    Path("logs").mkdir(exist_ok=True)
    log_path = Path("logs") / f"run-{datetime.now():%Y%m%d-%H%M%S}.jsonl"
    log = log_path.open("w", encoding="utf-8")

    def record(**kw):
        log.write(json.dumps(kw, ensure_ascii=False) + "\n")
        log.flush()

    record(event="start", config=vars(args), preflight=pre, system=SYSTEM_PROMPT)
    messages = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": args.task}]
    run_start = time.time()
    outcome = "step_limit"
    total_tokens = 0

    for step in range(1, args.max_steps + 1):
        if time.time() - run_start > args.max_seconds:
            outcome = "time_limit"
            break
        t0 = time.time()
        try:
            reply, usage = chat(args.endpoint, args.model, messages,
                                args.temperature, args.api_key)
        except (urllib.error.URLError, KeyError, json.JSONDecodeError) as e:
            outcome = f"model_error: {e}"
            record(event="model_error", step=step, error=str(e))
            break
        model_secs = time.time() - t0
        total_tokens += usage.get("total_tokens", 0)
        raw_reply = reply
        m = CODE_RE.search(reply)
        extra_blocks = 0
        if m:
            # Small models often write several commands and then invent the
            # outputs and a DONE line. Keep only the first command in history.
            extra_blocks = len(CODE_RE.findall(reply)) - 1
            reply = reply[:m.end()]
        messages.append({"role": "assistant", "content": reply})
        print(f"\n--- step {step} ({model_secs:.0f}s) ---\n{raw_reply.strip()}")

        if not m:
            record(event="step", step=step, reply=raw_reply, model_secs=model_secs,
                   usage=usage, command=None)
            if re.search(r"^\s*DONE\b", reply, re.M):
                outcome = "done"
                break
            messages.append({"role": "user", "content":
                             "Reply with ONE fenced code block to run, or a DONE: line."})
            continue

        cmd = m.group(1).strip()
        code, out, err, secs = docker_exec(args.container, cmd, args.cmd_timeout)
        result = f"exit code: {code}\nstdout:\n{out}\nstderr:\n{err}"
        print(f"[exit {code}, {secs:.1f}s]\n{clip(result, 600, 200)}")
        record(event="step", step=step, reply=raw_reply, model_secs=model_secs,
               usage=usage, command=cmd, extra_blocks=extra_blocks,
               exit_code=code, stdout=out, stderr=err, exec_secs=secs)
        feedback = clip(result)
        if reply != raw_reply:
            feedback += ("\n\nNOTE: only your first command was run. Anything you "
                         "wrote after it was discarded. Do not guess outputs; run "
                         "one command, wait for its real output, then continue.")
        messages.append({"role": "user", "content": feedback})

    elapsed = time.time() - run_start
    record(event="end", outcome=outcome, elapsed=elapsed, total_tokens=total_tokens)
    log.close()
    print(f"\nOutcome: {outcome} | {elapsed:.0f}s | tokens: {total_tokens} | log: {log_path}")
    return 0 if outcome == "done" else 1


if __name__ == "__main__":
    sys.exit(main())