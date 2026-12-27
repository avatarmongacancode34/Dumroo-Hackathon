from __future__ import annotations

import argparse
from pathlib import Path
import sys
import tempfile
from typing import Any

from server import NetworkApp


def _format_reputation(label: str, snapshot: dict[str, dict[str, Any]]) -> str:
    if not snapshot:
        return f"  {label}: (none)"
    parts = [
        f"{aid}: trust={info['trust_score']} status={info['status']} done={info['completed_tasks']}"
        for aid, info in sorted(snapshot.items())
    ]
    return f"  {label}: " + " | ".join(parts)


def _print_report(report: dict[str, Any]) -> None:
    status = "PASS" if report["passed"] else "FAIL"
    print(f"\n=== {report['attack']} [{status}] ===")
    print(f"Summary: {report['summary']}")
    print(_format_reputation("Before", report["before"]))
    print(_format_reputation("After ", report["after"]))
    for scen in report["scenarios"]:
        s_tag = "PASS" if scen["passed"] else "FAIL"
        print(f"  - [{s_tag}] {scen['name']}: {scen['attempted']}")
        print(f"      Response  : {scen['response']}")
        print(f"      Reputation: {scen['reputation_change']}")


def main(argv: list[str] | None = None) -> int:
    """Execute one or all 3 attack suites against real NetworkApp logic from clean states."""
    parser = argparse.ArgumentParser(description="Run AP Agent Social Network attack simulations.")
    parser.add_argument("--attack", choices=("1", "2", "3", "all"), default="all")
    parser.add_argument("--db", default=None, help="Optional SQLite path (defaults to temp DB).")
    args = parser.parse_args(argv)

    selected = ("1", "2", "3") if args.attack == "all" else (args.attack,)

    def _execute(db_path: Path) -> bool:
        net = NetworkApp(db_path=db_path)
        runners = {
            "1": net.run_attack_1_impersonation,
            "2": net.run_attack_2_fake_reviews,
            "3": net.run_attack_3_bad_work,
        }
        all_passed = True
        for key in selected:
            report = runners[key]()
            _print_report(report)
            all_passed = all_passed and bool(report["passed"])
        net.db.close()
        return all_passed

    if args.db:
        ok = _execute(Path(args.db))
    else:
        with tempfile.TemporaryDirectory(prefix="ap_network_attacks_") as tmp:
            ok = _execute(Path(tmp) / "attacks.db")

    print(f"\nOVERALL: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
