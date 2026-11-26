"""
CyberSentinel — Evaluation Suite CLI (Phase 16)

Command-line interface for executing the automated integration and false-positive
evaluation suite across benign and attack scenarios.

Usage:
    python -m app.evaluation.cli --all
    python -m app.evaluation.cli --all --json
    python -m app.evaluation.cli --case BENIGN_000
    python -m app.evaluation.cli --case ATTACK_001 --json
"""

from __future__ import annotations

import argparse
import json
import sys

from app.common.errors import CyberSentinelError
from app.evaluation.evaluator import EvaluationEngine


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for evaluation CLI."""
    parser = argparse.ArgumentParser(
        description="CyberSentinel Automated Integration & Evaluation Suite (Phase 16)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--all",
        "-a",
        action="store_true",
        help="Run all 27 evaluation cases (14 benign + 13 attack).",
    )
    group.add_argument(
        "--case",
        "-c",
        type=str,
        help="Run a specific evaluation case by ID (e.g. BENIGN_000, ATTACK_001).",
    )
    parser.add_argument(
        "--json",
        "-j",
        action="store_true",
        help="Output evaluation results in machine-readable JSON format.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for evaluation suite."""
    parser = build_parser()
    args = parser.parse_args(argv)

    engine = EvaluationEngine()

    if args.all:
        try:
            suite_res = engine.run_all()
        except CyberSentinelError as ex:
            print(f"Error during evaluation: {ex.message}", file=sys.stderr)
            return 1

        if args.json:
            print(suite_res.to_json())
        else:
            print(suite_res.format_cli_summary())
        return 0

    if args.case:
        try:
            case_res = engine.evaluate_by_id(args.case)
        except (KeyError, CyberSentinelError) as ex:
            print(f"Error: {ex}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(case_res.model_dump(mode="json"), indent=2))
        else:
            print("================================================================================")
            print(f" EVALUATION CASE: {case_res.case_id} — {case_res.name}")
            print(f" Description:     {case_res.description}")
            print(f" Ground Truth:    {case_res.ground_truth_label.value}")
            print("--------------------------------------------------------------------------------")
            print(f" Telemetry Events:       {case_res.events_count}")
            print(f" Policy Denials:         {case_res.denied_count}")
            print(f" Detection Signals:      {case_res.signals_count}")
            print(f" Triggered Rules:        {', '.join(case_res.triggered_rule_ids) or 'None'}")
            print(f" Risk Score / Level:     {case_res.risk_score:.1f} ({case_res.risk_level})")
            print(f" Advisory Containment:   {case_res.containment_action} ({case_res.containment_status})")
            print(f" Correlated Incidents:   {case_res.incidents_count}")
            print("--------------------------------------------------------------------------------")
            print(f" Combined Prediction:    {case_res.combined_predicted_label.value} -> {'MATCH' if case_res.combined_classification_match else 'MISMATCH'}")
            print(f" Rules-Only Prediction:  {case_res.rules_only_predicted_label.value} -> {'MATCH' if case_res.rules_only_classification_match else 'MISMATCH'}")
            if case_res.notes:
                print(f" Diagnostic Notes:       {'; '.join(case_res.notes)}")
            print("================================================================================")
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
