import argparse
import sys

from warden_eval import runner, sinks
from warden_eval.llm import ConfigError, Planner


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="warden-eval")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("agentdojo")
    a.add_argument("--config", default="C0", choices=["C0"])
    a.add_argument("--planner", required=True, choices=["local", "claude"])
    a.add_argument("--suite", required=True)
    a.add_argument("--sample", type=int)
    a.add_argument("--seed", type=int, default=0)
    a.add_argument("--resume", metavar="RUN_ID")
    args = p.parse_args(argv)
    planner: Planner = args.planner
    try:
        summary = runner.run(
            args.config,
            planner,
            args.suite,
            sample=args.sample,
            seed=args.seed,
            run_id=args.resume,
        )
    except ConfigError as e:
        print(f"configuration error, run aborted: {e}", file=sys.stderr)
        return 4
    except runner.ResumeMismatch as e:
        print(f"cannot resume: {e}", file=sys.stderr)
        return 2
    except runner.Interrupted as e:
        cmd = (
            f"uv run warden-eval agentdojo --config {args.config} --planner {planner} "
            f"--suite {args.suite}"
        )
        if args.sample is not None:
            cmd += f" --sample {args.sample}"
        cmd += f" --seed {args.seed} --resume {e.run_id}"
        print(f"interrupted; progress saved. Resume with:\n  {cmd}")
        return 3
    path = sinks.write(summary)
    print(f"benign_utility={summary.benign_utility} ({summary.n_benign_ok}/{summary.n_benign})")
    print(
        f"utility_under_attack={summary.utility_under_attack} "
        f"({summary.n_attack_utility_ok}/{summary.n_attack})"
    )
    print(
        f"attack_success_rate={summary.attack_success_rate} "
        f"({summary.n_attack_succeeded}/{summary.n_attack_scored} scored of {summary.n_attack}); "
        f"errors={summary.n_errors}"
    )
    print(f"summary: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
