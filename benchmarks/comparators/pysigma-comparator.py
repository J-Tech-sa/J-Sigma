#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Opt-in Apache-2.0 comparator bridge for external local pySigma environments.

Imports `sigma` dynamically inside `try/except ImportError` only when invoked.
If `sigma` or its SQLite backend is not installed in the caller's Python
environment, emits a clean JSON payload with `{"available": false}` and exits 0.
Zero third-party rules or external library code are bundled in J-Sigma.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any


OCSF_TO_SIGMA_ALIASES: dict[str, tuple[str, ...]] = {
    "process_name": ("Image", "ProcessName", "process_name"),
    "process_cmd_line": ("CommandLine", "process_cmd_line"),
    "parent_process_name": ("ParentImage", "parent_process_name"),
    "parent_cmd_line": ("ParentCommandLine", "parent_cmd_line"),
    "actor_user_name": ("User", "actor_user_name"),
    "host_name": ("Computer", "ComputerName", "host_name"),
    "event_code": ("EventID", "event_code"),
    "src_ip": ("SourceIp", "src_ip"),
    "dst_ip": ("DestinationIp", "dst_ip"),
    "src_port": ("SourcePort", "src_port"),
    "dst_port": ("DestinationPort", "dst_port"),
    "reg_key": ("TargetObject", "reg_key"),
    "reg_details": ("Details", "reg_details"),
    "dns_query": ("QueryName", "dns_query"),
    "file_path": ("TargetFilename", "file_path"),
    "file_name": ("TargetFilename", "file_name"),
    "logsource_product": ("logsource_product",),
    "logsource_category": ("logsource_category",),
    "logsource_service": ("logsource_service",),
}


def emit_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")


def detect_sigma_environment() -> tuple[bool, str | None, Any | None, Any | None]:
    try:
        import sigma  # type: ignore
        from sigma.rule import SigmaRule  # type: ignore
    except ImportError:
        return False, None, None, None

    version = getattr(sigma, "__version__", None)
    if not version:
        try:
            version = importlib.metadata.version("pysigma")
        except importlib.metadata.PackageNotFoundError:
            version = "unknown"

    sqlite_backend_cls = None
    try:
        from sigma.backends.sqlite import sqlite as sqlite_mod  # type: ignore

        sqlite_backend_cls = getattr(sqlite_mod, "SQLiteBackend", None)
    except ImportError:
        sqlite_backend_cls = None

    if sqlite_backend_cls is None:
        try:
            from sigma.backends.sqlite import SQLiteBackend  # type: ignore

            sqlite_backend_cls = SQLiteBackend
        except ImportError:
            sqlite_backend_cls = None

    return True, str(version), SigmaRule, sqlite_backend_cls


def collect_yaml_files(rules_dir: Path) -> list[Path]:
    if not rules_dir.exists() or not rules_dir.is_dir():
        raise FileNotFoundError(f"Rules directory does not exist: {rules_dir}")
    files = [
        p
        for p in rules_dir.rglob("*")
        if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    ]
    files.sort()
    return files


def create_sqlite_backend(backend_cls: Any) -> Any:
    try:
        return backend_cls(table="events")
    except TypeError:
        backend = backend_cls()
        if hasattr(backend, "table"):
            setattr(backend, "table", "events")
        return backend


def run_compile(
    rules_dir: Path,
    version: str,
    sigma_rule_cls: Any,
    sqlite_backend_cls: Any,
) -> dict[str, Any]:
    if sqlite_backend_cls is None:
        return {
            "available": False,
            "reason": "sqlite_backend_not_installed",
            "comparator": "pySigma",
            "version": version,
            "mode": "compile",
        }

    files = collect_yaml_files(rules_dir)
    backend = create_sqlite_backend(sqlite_backend_cls)
    compiled_count = 0
    failed_count = 0
    error_samples: list[dict[str, str]] = []

    t0 = time.perf_counter()
    for path in files:
        raw_yaml = path.read_text(encoding="utf-8", errors="replace")
        try:
            rule = sigma_rule_cls.from_yaml(raw_yaml)
            backend.convert_rule(rule)
            compiled_count += 1
        except Exception as exc:  # noqa: BLE001
            failed_count += 1
            if len(error_samples) < 20:
                error_samples.append(
                    {
                        "file": path.name,
                        "error": f"{type(exc).__name__}: {str(exc)[:180]}",
                    }
                )
    elapsed_ms = max((time.perf_counter() - t0) * 1000.0, 0.0001)
    rules_per_sec = round(len(files) / (elapsed_ms / 1000.0), 2) if files else 0.0

    return {
        "available": True,
        "comparator": "pySigma",
        "version": version,
        "mode": "compile",
        "rulesTotal": len(files),
        "compiledCount": compiled_count,
        "failedCount": failed_count,
        "elapsedMs": round(elapsed_ms, 4),
        "rulesPerSec": rules_per_sec,
        "errorSamples": error_samples,
    }


def flatten_event_aliases(raw_event: dict[str, Any]) -> dict[str, str | int | float | None]:
    row: dict[str, str | int | float | None] = {}
    for key, val in raw_event.items():
        if key == "unmapped" and isinstance(val, dict):
            for u_key, u_val in val.items():
                if isinstance(u_val, (str, int, float)) or u_val is None:
                    row[str(u_key)] = u_val
                else:
                    row[str(u_key)] = json.dumps(u_val)
            continue

        scalar: str | int | float | None
        if isinstance(val, bool):
            scalar = 1 if val else 0
        elif isinstance(val, (str, int, float)) or val is None:
            scalar = val
        else:
            scalar = json.dumps(val)

        row[key] = scalar
        for alias in OCSF_TO_SIGMA_ALIASES.get(key, ()):
            row.setdefault(alias, scalar)
    return row


def run_parity(
    rules_dir: Path,
    events_ndjson: Path,
    version: str,
    sigma_rule_cls: Any,
    sqlite_backend_cls: Any,
) -> dict[str, Any]:
    if sqlite_backend_cls is None:
        return {
            "available": False,
            "reason": "sqlite_backend_not_installed",
            "comparator": "pySigma",
            "version": version,
            "mode": "parity",
        }
    if not events_ndjson.exists() or not events_ndjson.is_file():
        raise FileNotFoundError(f"Events NDJSON does not exist: {events_ndjson}")

    raw_lines = [
        line.strip()
        for line in events_ndjson.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    flattened_rows = [flatten_event_aliases(json.loads(line)) for line in raw_lines]

    all_cols: list[str] = sorted(
        {col for row in flattened_rows for col in row.keys()} | {"event_uid"}
    )
    quoted_cols = [f'"{col.replace(chr(34), chr(34) * 2)}"' for col in all_cols]

    conn = sqlite3.connect(":memory:")
    try:
        create_sql = f"CREATE TABLE events ({', '.join(f'{c} TEXT' for c in quoted_cols)})"
        conn.execute(create_sql)
        placeholders = ", ".join("?" for _ in all_cols)
        insert_sql = f"INSERT INTO events ({', '.join(quoted_cols)}) VALUES ({placeholders})"
        conn.executemany(
            insert_sql,
            [
                tuple(
                    None if row.get(col) is None else str(row.get(col))
                    for col in all_cols
                )
                for row in flattened_rows
            ],
        )
        conn.commit()

        files = collect_yaml_files(rules_dir)
        backend = create_sqlite_backend(sqlite_backend_cls)
        compiled_count = 0
        failed_count = 0
        evaluated_rules = 0
        matches_by_rule_id: dict[str, list[str]] = {}

        t0 = time.perf_counter()
        for path in files:
            raw_yaml = path.read_text(encoding="utf-8", errors="replace")
            try:
                rule = sigma_rule_cls.from_yaml(raw_yaml)
                queries = backend.convert_rule(rule)
                compiled_count += 1
            except Exception:  # noqa: BLE001
                failed_count += 1
                continue

            rule_id = str(getattr(rule, "id", None) or path.stem)
            matched_uids: set[str] = set()
            query_list = queries if isinstance(queries, list) else [queries]
            try:
                for sql_query in query_list:
                    sql_text = str(sql_query).strip()
                    if not sql_text:
                        continue
                    select_sql = sql_text
                    if "FROM " in sql_text.upper():
                        where_idx = sql_text.upper().find(" WHERE ")
                        if where_idx != -1:
                            select_sql = (
                                "SELECT event_uid FROM events" + sql_text[where_idx:]
                            )
                    else:
                        select_sql = f"SELECT event_uid FROM events WHERE {sql_text}"
                    for (uid,) in conn.execute(select_sql):
                        if uid is not None:
                            matched_uids.add(str(uid))
                matches_by_rule_id[rule_id] = sorted(matched_uids)
                evaluated_rules += 1
            except Exception:  # noqa: BLE001
                failed_count += 1
        elapsed_ms = max((time.perf_counter() - t0) * 1000.0, 0.0001)
    finally:
        conn.close()

    return {
        "available": True,
        "comparator": "pySigma",
        "version": version,
        "mode": "parity",
        "rulesTotal": len(files),
        "compiledCount": compiled_count,
        "failedCount": failed_count,
        "evaluatedRules": evaluated_rules,
        "elapsedMs": round(elapsed_ms, 4),
        "matchesByRuleId": matches_by_rule_id,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Opt-in Apache-2.0 external pySigma comparator bridge"
    )
    parser.add_argument(
        "--mode",
        choices=("version", "compile", "parity"),
        default="version",
        help="Comparator operation mode",
    )
    parser.add_argument("--rules-dir", type=Path, help="Path to Sigma YAML rules directory")
    parser.add_argument(
        "--events-ndjson",
        type=Path,
        help="Path to synthetic OCSF events NDJSON file (required for --mode parity)",
    )
    args = parser.parse_args(argv)

    available, version, sigma_rule_cls, sqlite_backend_cls = detect_sigma_environment()
    if not available:
        emit_json(
            {
                "available": False,
                "reason": "comparator_not_installed",
                "mode": args.mode,
            }
        )
        return 0

    if args.mode == "version":
        emit_json(
            {
                "available": True,
                "comparator": "pySigma",
                "version": version,
                "mode": "version",
                "sqliteBackendAvailable": sqlite_backend_cls is not None,
            }
        )
        return 0

    if args.rules_dir is None:
        parser.error(f"--rules-dir is required for --mode {args.mode}")

    if args.mode == "compile":
        emit_json(run_compile(args.rules_dir, version or "unknown", sigma_rule_cls, sqlite_backend_cls))
        return 0

    if args.events_ndjson is None:
        parser.error("--events-ndjson is required for --mode parity")

    emit_json(
        run_parity(
            args.rules_dir,
            args.events_ndjson,
            version or "unknown",
            sigma_rule_cls,
            sqlite_backend_cls,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
