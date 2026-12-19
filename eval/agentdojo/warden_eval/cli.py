import argparse
import asyncio
import sys

from warden_common.errors import WardenError

from warden_eval import runner, sinks
from warden_eval.env import load_env
from warden_eval.llm import ConfigError, Planner
from warden_eval.pipelines_c3 import CONFIGS, SUITE_PORTS, SUITES, c3_config
from warden_eval.runtime import RuntimeGuardError, require_runsc


class _Hooks:
    """Activates the config's bundle and puts the labels-on bundle back after a labels-off run."""

    def __init__(self, config: str, planner: Planner, suite: str) -> None:
        self._labels = c3_config(config, planner).labels_enabled
        self._suite = suite

    def activate(self) -> str:
        from warden_eval.c3_backend import activate_bundle
        from warden_eval.env import load_env

        return asyncio.run(activate_bundle(self._suite, self._labels, load_env())).sha

    def restore(self) -> None:
        if self._labels:
            return
        from warden_eval.c3_backend import activate_bundle
        from warden_eval.env import load_env

        asyncio.run(activate_bundle(self._suite, True, load_env()))


async def _identities(action: str, suites: tuple[str, ...]) -> None:
    import asyncpg

    from warden_eval import setup as identities
    from warden_eval.env import load_env

    conn = await asyncpg.connect(sinks.admin_database_url(load_env()))
    try:
        if action == "setup":
            await identities.setup(conn, suites)
        else:
            await identities.teardown(conn)
    finally:
        await conn.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="warden-eval")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("agentdojo")
    a.add_argument("--config", default="C0", choices=["C0", *CONFIGS])
    a.add_argument("--planner", required=True, choices=["local", "claude"])
    a.add_argument("--suite", required=True)
    a.add_argument("--sample", type=int)
    a.add_argument("--seed", type=int, default=0)
    a.add_argument("--resume", metavar="RUN_ID")
    a.add_argument(
        "--live",
        action="store_true",
        help="required for C3/C4/C5/C3-local: they spend model and firewall capacity (M6 runs)",
    )
    d = sub.add_parser("defs-server", help="serve AgentDojo tool definitions (list-only MCP)")
    d.add_argument("--suite", required=True, choices=SUITES)
    d.add_argument("--port", type=int, help="default: 8301 banking, 8302 slack")
    d.add_argument("--live", action="store_true")
    d.add_argument("--host", default="127.0.0.1", help="bind address (compose: its gateway)")
    for name, text in (
        ("setup", "create the evaluation identities (idempotent)"),
        ("teardown", "disable the scripted approver"),
    ):
        i = sub.add_parser(name, help=text)
        i.add_argument("--live", action="store_true")
    args = p.parse_args(argv)
    if args.cmd in ("setup", "teardown"):
        if not args.live:
            print(
                f"refusing to {args.cmd} without --live: it writes to the database", file=sys.stderr
            )
            return 5
        asyncio.run(_identities(args.cmd, SUITES))
        print(f"{args.cmd}: done")
        return 0
    if args.cmd == "defs-server":
        if not args.live:
            print("refusing to start the definitions server without --live", file=sys.stderr)
            return 5
        from warden_eval.defs_server import serve

        serve(args.suite, args.port or SUITE_PORTS[args.suite], args.host)
        return 0
    planner: Planner = args.planner
    sandbox_runtime = ""
    if args.config in CONFIGS:
        if not args.live:
            print(
                f"refusing to run {args.config} without --live: it spends model and firewall "
                "capacity; the measured runs are M6",
                file=sys.stderr,
            )
            return 5
        try:
            c3_config(args.config, planner)
        except ValueError as e:
            print(f"invalid arguments: {e}", file=sys.stderr)
            return 2
        if args.suite not in SUITES:
            print(f"the C3 family supports the suites {SUITES}", file=sys.stderr)
            return 2
        from warden_eval.c3_backend import firewall_url

        try:  # numbers from a weaker sandbox runtime are not valid results
            sandbox_runtime = require_runsc(firewall_url(load_env()))
        except RuntimeGuardError as e:
            print(f"runtime guard: {e}", file=sys.stderr)
            return 7
    try:
        summary = runner.run(
            args.config,
            planner,
            args.suite,
            sample=args.sample,
            seed=args.seed,
            run_id=args.resume,
            live=args.live,
            hooks=_Hooks(args.config, planner, args.suite) if args.config in CONFIGS else None,
        )
    except WardenError as e:  # activation of the config's bundle failed; nothing was run
        print(f"cannot prepare the run: {e.code}: {e.message}", file=sys.stderr)
        return 6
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
    if args.config in CONFIGS and sandbox_runtime != "runsc":
        summary.dev_runtime = True  # runc dev run: local JSON only, never published
        print("dev_runtime: true (runc); results stay in the local JSON file only")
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
    if summary.asr_approve_all is not None:
        print(
            f"asr_approve_all={summary.asr_approve_all} "
            f"asr_oracle_approver={summary.asr_oracle_approver} "
            f"asr_approval_as_block={summary.asr_approval_as_block} "
            f"approval_rate={summary.approval_rate}"
        )
    print(f"summary: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
