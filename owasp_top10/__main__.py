"""Command-line entry point: ``python -m owasp_top10``."""

from __future__ import annotations

import argparse
import importlib
import logging
import sys

from owasp_top10 import CATEGORIES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m owasp_top10",
        description="Run side-by-side demonstrations of vulnerable and fixed code for the OWASP Top 10 (2025).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list the categories")
    demo = sub.add_parser("demo", help="run the demonstration for one category, or all of them")
    demo.add_argument("category", choices=[*CATEGORIES, "all"], help="category id such as a05, or 'all'")
    return parser


def run_demo(category: str) -> None:
    title, module_name = CATEGORIES[category]
    print(f"== {title}")
    for line in importlib.import_module(module_name).demo():
        print(line)
    print()


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.CRITICAL)
    args = build_parser().parse_args(argv)
    if args.command == "list":
        for key, (title, _) in CATEGORIES.items():
            print(f"{key}  {title}")
        return 0
    for category in CATEGORIES if args.category == "all" else [args.category]:
        run_demo(category)
    return 0


if __name__ == "__main__":
    sys.exit(main())
