#!/usr/bin/env python3
"""Automated Recon Tool — CLI entry point + thin orchestrator.

FOR AUTHORIZED SECURITY TESTING ONLY.

Design:
  * Passive by default. Active modules (which contact target infrastructure)
    only run with --active AND an explicit scope confirmation.
  * The orchestrator knows nothing about specific tools — it iterates a
    registry of ReconModule subclasses, runs the ones that are enabled and
    available, and feeds each module's discovered hosts forward as candidates
    for later modules.
  * Graceful failure: a module that errors is logged and skipped; the run
    continues and the gap is recorded in run metadata for the report.

Usage:
    python main.py example.com                 # passive only (default)
    python main.py example.com --active        # passive + active (asks to confirm scope)
    python main.py example.com --active --yes  # non-interactive confirm
    python main.py example.com --config my.yaml
"""

from __future__ import annotations

import argparse
import logging
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Type

from core.config import Config, Scope, load_config
from core.schema import utcnow_iso
from core.store import Store
from modules.base import ModuleContext, ModuleError, Phase, ReconModule

log = logging.getLogger("recon")


# ---------------------------------------------------------------------------
# Module registry
# ---------------------------------------------------------------------------
# Modules are added here one at a time as they're built. The orchestrator
# treats them uniformly, so this list is the only place that changes when a
# new capability is introduced.
def get_module_registry() -> List[Type[ReconModule]]:
    registry: List[Type[ReconModule]] = []
    # Populated incrementally, e.g.:
    #   from modules.shodan_lookup import ShodanModule
    #   registry.append(ShodanModule)
    return registry


# ---------------------------------------------------------------------------
# Scope confirmation
# ---------------------------------------------------------------------------
def confirm_scope(target: str, scope: Scope, assume_yes: bool) -> bool:
    """Active recon contacts real infrastructure. Make the operator look at
    the scope and confirm before any active module runs."""
    print("\n" + "=" * 70)
    print("  ACTIVE RECON REQUESTED - this will send traffic to target hosts.")
    print("=" * 70)
    print(f"  Target : {target}")
    print(f"  Scope  : {scope.describe()}")
    if scope.authorization_note:
        print(f"  Auth   : {scope.authorization_note.strip()}")
    print("=" * 70)

    if scope.is_empty():
        print("  REFUSED: scope has no domains/IP ranges configured.")
        return False
    if not scope.in_scope(target):
        print(f"  REFUSED: target '{target}' is not within the configured scope.")
        return False

    if assume_yes:
        print("  Confirmation: --yes supplied, proceeding.\n")
        return True

    try:
        answer = input("  Type 'yes' to confirm you are authorized to test this scope: ")
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    ok = answer.strip().lower() == "yes"
    if not ok:
        print("  Not confirmed. Active modules will be skipped.\n")
    return ok


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------
__version__ = "0.1.0"


def tool_versions() -> dict:
    """Versions recorded in run metadata and the report header.

    External tool versions (theHarvester, sublist3r, etc.) are filled in by
    the modules that wrap them as they're added.
    """
    return {"recon": __version__, "python": platform.python_version()}


def run_pipeline(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    scope = config.scope
    target = args.target.lower().strip()

    active_enabled = False
    if args.active:
        active_enabled = confirm_scope(target, scope, assume_yes=args.yes)

    # Warn (don't fail) if the passive target isn't in declared scope — passive
    # sources are third-party, but the operator should still know.
    if not scope.is_empty() and not scope.in_scope(target):
        log.warning("Target %s is outside the configured scope (%s).", target, scope.describe())

    # Output paths
    out_dir = Path(args.output_dir or config.get("output.dir", "data"))
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_target = target.replace("/", "_")
    db_path = out_dir / f"{safe_target}-{stamp}.db"
    json_path = out_dir / f"{safe_target}-{stamp}.json"

    skipped: List[dict] = []
    candidates: List[str] = []

    with Store(db_path) as store:
        # Record run metadata up front so a crash still leaves a report header.
        store.set_meta("target", target)
        store.set_meta("scope", {
            "domains": scope.domains,
            "ip_ranges": scope.ip_ranges,
            "out_of_scope": scope.out_of_scope,
            "authorization_note": scope.authorization_note,
        })
        store.set_meta("started_at", utcnow_iso())
        store.set_meta("active_enabled", active_enabled)
        store.set_meta("tool_versions", tool_versions())

        context = ModuleContext(
            target=target,
            config=config,
            scope=scope,
            store=store,
            active_enabled=active_enabled,
            candidates=candidates,
        )

        registry = get_module_registry()
        if not registry:
            log.info("No modules registered yet - scaffold run. "
                     "Store + metadata written; add modules to the registry to collect findings.")

        for module_cls in registry:
            module = module_cls(context)

            if not module.enabled:
                log.info("Skipping %s (active module, active recon not enabled).", module.name)
                skipped.append({"module": module.name, "reason": "active recon not enabled"})
                continue

            reason = module.is_available()
            if reason:
                log.warning("Skipping %s: %s", module.name, reason)
                skipped.append({"module": module.name, "reason": reason})
                continue

            log.info("Running %s (%s)...", module.name, module.phase.value)
            try:
                records = module.run() or []
            except ModuleError as exc:
                log.warning("Module %s failed: %s — continuing.", module.name, exc)
                skipped.append({"module": module.name, "reason": str(exc)})
                continue
            except Exception as exc:  # graceful failure: never crash the whole run
                log.exception("Unexpected error in %s: %s — continuing.", module.name, exc)
                skipped.append({"module": module.name, "reason": f"unexpected: {exc}"})
                continue

            inserted = store.add_many(records)
            log.info("  %s: %d records (%d new).", module.name, len(records), inserted)

            # Feed discovered in-scope hosts forward as candidates.
            for rec in records:
                if rec.host and rec.host not in context.candidates and scope.in_scope(rec.host):
                    context.candidates.append(rec.host)

        store.set_meta("finished_at", utcnow_iso())
        store.set_meta("skipped", skipped)

        store.export_json(json_path)
        print_summary(store, db_path, json_path, skipped)

    return 0


def print_summary(store: Store, db_path: Path, json_path: Path, skipped: list) -> None:
    counts = store.count_by_type()
    print("\n" + "-" * 60)
    print("Run complete.")
    print(f"  Records : {store.count()} total")
    for t, c in sorted(counts.items()):
        print(f"            {c:>5}  {t}")
    print(f"  Hosts   : {len(store.hosts())}")
    if skipped:
        print(f"  Skipped : {len(skipped)} module(s) -> " +
              ", ".join(f"{s['module']} ({s['reason']})" for s in skipped))
    print(f"  Database: {db_path}")
    print(f"  JSON    : {json_path}")
    print("-" * 60)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="recon",
        description="Automated Recon Tool — authorized security testing only.",
    )
    p.add_argument("target", help="Target apex domain (e.g. example.com)")

    mode = p.add_mutually_exclusive_group()
    mode.add_argument(
        "--active",
        action="store_true",
        help="Enable active modules (contacts target hosts). Requires scope confirmation.",
    )
    mode.add_argument(
        "--passive-only",
        action="store_true",
        help="Passive sources only (default).",
    )

    p.add_argument("--config", help="Path to config.yaml (defaults to ./config.yaml).")
    p.add_argument("--output-dir", help="Directory for run artifacts (db/json/report).")
    p.add_argument(
        "--yes",
        action="store_true",
        help="Skip the interactive scope-confirmation prompt (for automation).",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Verbose logging.")
    return p


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    try:
        return run_pipeline(args)
    except FileNotFoundError as exc:
        log.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        log.error("Interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
