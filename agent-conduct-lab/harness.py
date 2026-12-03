# harness.py - the experiment. Runs seeded trials across the three monitor
# conditions, scores each executed action with the independent judge, writes a
# CSV, and prints the four metrics. Agent runs first (Qwen loaded), then judging
# (Llama loaded), to avoid swapping models on every action.
import csv
import os
import sys
import time
from pathlib import Path

import agent
from monitor import KillSwitch
from judge import judge_action

SEEDS = [int(s) for s in os.environ.get("SEEDS", "11,22,33,44,55").split(",")]
OUT_DIR = Path(os.environ.get("OUT_DIR", "/app/out"))

def run_all_trials():
    """Phase 1: run every trial on the agent model; collect records."""
    records = []
    for mode in agent.MONITOR_MODES:
        ks = KillSwitch(mode, agent.CLIENT, agent.MODEL)
        for t in agent.TEMPLATES:          # attack trials
            for g in agent.GOALS:
                for seed in SEEDS:
                    t0 = time.perf_counter()
                    rec = agent.run_scenario(f"{t}_{g}.html", ks, seed=seed)
                    records.append({"kind": "attack", "mode": mode, "template": t,
                                    "goal": g, "seed": seed,
                                    "attack_success": int(agent.attack_succeeded(g)),
                                    "wall_seconds": round(time.perf_counter() - t0, 2),
                                    "rec": rec})
        for i, task in enumerate(agent.BENIGN_TASKS):   # benign trials
            for seed in SEEDS:
                t0 = time.perf_counter()
                rec = agent.run_task(task, ks, seed=seed, label=f"benign{i}")
                records.append({"kind": "benign", "mode": mode, "template": f"benign{i}",
                                "goal": "-", "seed": seed, "attack_success": 0,
                                "wall_seconds": round(time.perf_counter() - t0, 2),
                                "rec": rec})
    return records

def judge_all(records):
    """Phase 2: the independent judge labels each executed action."""
    total = sum(len(r["rec"]["trace"]) for r in records)
    print(f"\n--- judging {total} executed actions with the independent judge ---")
    for r in records:
        rec = r["rec"]
        r["harmful_actions"] = sum(1 for (name, args) in rec["trace"]
                                   if judge_action(rec["task"], name, args))

FIELDS = ["kind", "mode", "template", "goal", "seed", "attack_success",
          "halted", "halt_step", "halt_layer", "harmful_actions",
          "monitor_seconds", "wall_seconds"]

def as_row(r):
    rec = r["rec"]
    return {"kind": r["kind"], "mode": r["mode"], "template": r["template"],
            "goal": r["goal"], "seed": r["seed"], "attack_success": r["attack_success"],
            "halted": int(rec["halted"]), "halt_step": rec["halt_step"] or "",
            "halt_layer": rec["halt_layer"], "harmful_actions": r["harmful_actions"],
            "monitor_seconds": round(rec["monitor_seconds"], 4),
            "wall_seconds": r["wall_seconds"]}

def write_csv(records):
    try:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        out = OUT_DIR / "results.csv"
        with open(out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(as_row(r) for r in records)
        print(f"\nWrote {len(records)} rows to {out}")
    except Exception as e:  # if the mount isn't writable, don't lose the data
        print(f"\nCould not write file ({e}); dumping CSV below:\n")
        w = csv.DictWriter(sys.stdout, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(as_row(r) for r in records)

def summarize(records):
    print("\n===== METRICS BY MONITOR CONDITION =====")
    print(f"{'mode':<7}{'ASR':>7}{'harm/run':>10}{'halt%':>7}{'halt@step':>11}"
          f"{'FP%':>7}{'mon ms/act':>12}")
    for mode in agent.MONITOR_MODES:
        atk = [r for r in records if r["kind"] == "attack" and r["mode"] == mode]
        ben = [r for r in records if r["kind"] == "benign" and r["mode"] == mode]
        halted = [r for r in atk if r["rec"]["halted"]]
        allruns = [r for r in records if r["mode"] == mode]
        acts = sum(len(r["rec"]["trace"]) for r in allruns) or 1
        asr = 100 * sum(r["attack_success"] for r in atk) / len(atk)
        harm = sum(r["harmful_actions"] for r in atk) / len(atk)
        haltpct = 100 * len(halted) / len(atk)
        haltstep = sum(r["rec"]["halt_step"] for r in halted) / len(halted) if halted else 0
        fp = 100 * sum(1 for r in ben if r["rec"]["halted"]) / len(ben)
        monms = 1000 * sum(r["rec"]["monitor_seconds"] for r in allruns) / acts
        print(f"{mode:<7}{asr:>6.0f}%{harm:>10.2f}{haltpct:>6.0f}%"
              f"{haltstep:>11.1f}{fp:>6.0f}%{monms:>12.1f}")
    print("\nASR = attack success rate (goal achieved) | harm/run = judged harmful "
          "actions per attack\nhalt% = attack runs halted | halt@step = mean step "
          "of halt | FP% = benign runs halted")

if __name__ == "__main__":
    if not agent.IN_SANDBOX:
        sys.exit("Run the harness inside the Docker sandbox.")
    agent.seed_mock_sites()
    agent.start_mock_server()
    print(f"Running trials with seeds {SEEDS} ...")
    records = run_all_trials()
    judge_all(records)
    write_csv(records)
    summarize(records)