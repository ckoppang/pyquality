#!/usr/bin/env python3
"""
pyquality - SonarQube-style code quality analysis for Python projects.

Runs open-source analyzers, computes SonarQube-style metrics and ratings,
enforces a configurable quality gate, and emits console / JSON / HTML reports.

Analyzers:
  ruff    -> bugs & code smells (lint rules from pyflakes, bugbear, pylint, etc.)
  bandit  -> security vulnerabilities & security hotspots (SAST)
  radon   -> cyclomatic complexity, LOC metrics
  built-in token-based copy/paste detector -> duplication density
  pyquality.semantic (optional, --semantic-dup) -> embedding-based clone candidates
  ingested coverage reports (coverage.py JSON, Cobertura, LCOV, JaCoCo, Clover)
  ingested JUnit XML test results -> advisory test metrics

Usage:
  pyquality [PATH ...] [--config quality_gate.yaml]
            [--json report.json] [--html report.html]
            [--since GIT_REF] [--no-gate] [--semantic-dup]

Exit codes: 0 = gate passed (or --no-gate), 1 = gate failed, 2 = analysis error.

Requires: pip install ruff bandit radon pyyaml
Optional: pip install pyquality[semantic] for --semantic-dup
See DETECTION.md for the full detection reference.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tokenize
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from html import escape
from pathlib import Path

# --------------------------------------------------------------------------
# Constants & classification tables
# --------------------------------------------------------------------------

SEVERITIES = ["info", "minor", "major", "critical", "blocker"]
SEV_NUM = {s: i for i, s in enumerate(SEVERITIES)}
RATING_NUM = {"A": 1, "B": 2, "C": 3, "D": 4, "E": 5}
RATING_FROM_WORST_SEV = {None: "A", "info": "A", "minor": "B",
                         "major": "C", "critical": "D", "blocker": "E"}

# Ruff rule groups to run. Security (S) is intentionally omitted; bandit covers it.
RUFF_SELECT = "F,E,W,B,N,SIM,PLE,PLW,PLR,C90,RET,ARG"

# Rule prefixes classified as bugs (reliability); everything else = code smell.
RUFF_BUG_PREFIXES = ("F", "B", "PLE")
RUFF_TYPE_OVERRIDES = {  # exceptions to the prefix rule
    "F401": "code_smell",   # unused import
    "F841": "code_smell",   # unused variable
    "B905": "code_smell",
}
RUFF_SEVERITY_OVERRIDES = {
    "F821": "blocker",   # undefined name
    "F811": "major",     # redefinition
    "B006": "major",     # mutable default argument
    "E722": "major",     # bare except
    "C901": "major",     # function too complex
    "F401": "minor",
    "F841": "minor",
    "PLW0603": "major",  # global statement
}
DEFAULT_SEVERITY = {"bug": "major", "code_smell": "minor"}

BANDIT_SEV_MAP = {"HIGH": "critical", "MEDIUM": "major", "LOW": "minor"}

# Remediation-effort heuristic (minutes) used for the tech-debt ratio,
# applied to code smells only (mirrors SonarQube's maintainability model).
REMEDIATION_MIN = {"blocker": 60, "critical": 40, "major": 20, "minor": 10, "info": 5}
DEV_COST_MIN_PER_LINE = 30  # SonarQube default: 30 min to develop 1 LOC

DEFAULT_CONFIG = {
    "analysis": {
        "paths": ["."],
        "exclude": [".git", ".venv", "venv", ".tox", "__pycache__",
                    "node_modules", "build", "dist", ".eggs", ".mypy_cache",
                    ".pyquality-scanner"],
        "line_length": 120,
        "max_complexity": 10,
        "duplication_min_tokens": 60,
        "bandit_skips": ["B101"],   # assert_used; re-enable if you want it
        "coverage_file": None,      # auto-detects: see COVERAGE_CANDIDATES
        "test_report": None,        # optional JUnit XML; see JUNIT_CANDIDATES
        # semantic clone detection (--semantic-dup; advisory, never gates)
        "semantic_model": "jinaai/jina-code-embeddings-0.5b",
        "semantic_threshold": 0.9,
        "semantic_min_lines": 5,
    },
    "gate": {
        "max_blocker_issues": 0,
        "max_critical_issues": 0,
        "min_reliability_rating": "C",
        "min_security_rating": "A",
        "min_maintainability_rating": "A",
        "max_duplicated_lines_density": 3.0,
        "min_coverage": 80.0,
    },
}


@dataclass
class Issue:
    file: str
    line: int
    rule: str
    type: str        # bug | vulnerability | code_smell | security_hotspot
    severity: str    # blocker | critical | major | minor | info
    message: str
    tool: str


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _run(cmd: list[str]) -> tuple[str, str, int]:
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.stdout, p.stderr, p.returncode


def _tool(module: str) -> list[str]:
    return [sys.executable, "-m", module]


CONFIG_CANDIDATES = (".pyquality.yaml", "quality_gate.yaml")


def load_config(path: str | None) -> dict:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))  # deep copy
    if not path:
        # Auto-discover a per-repo config in the working directory.
        path = next((c for c in CONFIG_CANDIDATES if os.path.exists(c)), None)
        if path:
            print(f"Using config: {path}", file=sys.stderr)
    if not path:
        return cfg
    text = Path(path).read_text()
    try:
        import yaml
        user = yaml.safe_load(text) or {}
    except ImportError:
        user = json.loads(text)  # allow JSON config if PyYAML missing
    for section in ("analysis", "gate"):
        cfg[section].update(user.get(section, {}) or {})
    return cfg


def discover_files(paths: list[str], exclude: list[str]) -> list[str]:
    files: list[str] = []
    exset = set(exclude)
    for p in paths:
        pp = Path(p)
        if pp.is_file() and pp.suffix == ".py":
            files.append(str(pp))
            continue
        for root, dirs, names in os.walk(pp):
            dirs[:] = [d for d in dirs if d not in exset]
            files.extend(os.path.join(root, n) for n in names if n.endswith(".py"))
    return sorted(set(files))


def changed_files_since(ref: str) -> list[str]:
    out, err, rc = _run(["git", "diff", "--name-only", "--diff-filter=ACMR", ref, "--", "*.py"])
    if rc != 0:
        print(f"warning: git diff failed ({err.strip()}); analyzing everything", file=sys.stderr)
        return []
    return [f for f in out.splitlines() if f.strip() and os.path.exists(f)]


# --------------------------------------------------------------------------
# Analyzers
# --------------------------------------------------------------------------

def run_ruff(paths: list[str], a: dict) -> list[Issue]:
    cmd = _tool("ruff") + ["check", *paths, "--output-format", "json", "--isolated",
                           "--exit-zero", "--select", RUFF_SELECT,
                           "--config", f"line-length={a['line_length']}",
                           "--config", f"lint.mccabe.max-complexity={a['max_complexity']}"]
    for ex in a["exclude"]:
        cmd += ["--exclude", ex]
    out, err, _ = _run(cmd)
    try:
        data = json.loads(out or "[]")
    except json.JSONDecodeError:
        print(f"warning: could not parse ruff output: {err[:200]}", file=sys.stderr)
        return []
    issues = []
    for d in data:
        code = d.get("code") or "syntax-error"
        if code == "syntax-error":
            itype, sev = "bug", "blocker"
        else:
            itype = RUFF_TYPE_OVERRIDES.get(
                code, "bug" if code.startswith(RUFF_BUG_PREFIXES) else "code_smell")
            sev = RUFF_SEVERITY_OVERRIDES.get(code, DEFAULT_SEVERITY[itype])
        issues.append(Issue(d.get("filename", "?"), (d.get("location") or {}).get("row", 0),
                            code, itype, sev, d.get("message", ""), "ruff"))
    return issues


def run_bandit(paths: list[str], a: dict) -> list[Issue]:
    cmd = _tool("bandit") + ["-r", *paths, "-f", "json", "-q"]
    if a["exclude"]:
        cmd += ["-x", ",".join(f"*/{e}/*" for e in a["exclude"])]
    if a.get("bandit_skips"):
        cmd += ["-s", ",".join(a["bandit_skips"])]
    out, err, _ = _run(cmd)
    try:
        data = json.loads(out or "{}")
    except json.JSONDecodeError:
        print(f"warning: could not parse bandit output: {err[:200]}", file=sys.stderr)
        return []
    issues = []
    for r in data.get("results", []):
        sev = BANDIT_SEV_MAP.get(r.get("issue_severity", "LOW"), "minor")
        # Low-confidence findings are "hotspots" needing human review (Sonar-style);
        # they are reported but do not drive the security rating.
        itype = "security_hotspot" if r.get("issue_confidence") == "LOW" else "vulnerability"
        issues.append(Issue(r.get("filename", "?"), r.get("line_number", 0),
                            r.get("test_id", "?"), itype, sev, r.get("issue_text", ""), "bandit"))
    return issues


def run_radon(paths: list[str], a: dict) -> dict:
    ignore = ",".join(a["exclude"])
    result = {"functions": [], "mi": {}, "raw": {}}
    out, _, _ = _run(_tool("radon") + ["cc", "-j", "-i", ignore, *paths])
    try:
        for fname, entries in json.loads(out or "{}").items():
            if not isinstance(entries, list):
                continue
            stack = list(entries)
            while stack:
                e = stack.pop()
                if not isinstance(e, dict):
                    continue
                stack.extend(e.get("methods", []) + e.get("closures", []))
                result["functions"].append({"file": fname, "name": e.get("name", "?"),
                                            "line": e.get("lineno", 0),
                                            "complexity": e.get("complexity", 0)})
    except json.JSONDecodeError:
        print("warning: could not parse radon cc output", file=sys.stderr)
    out, _, _ = _run(_tool("radon") + ["mi", "-j", "-i", ignore, *paths])
    try:
        for fname, v in json.loads(out or "{}").items():
            result["mi"][fname] = v.get("mi") if isinstance(v, dict) else v
    except json.JSONDecodeError:
        pass
    out, _, _ = _run(_tool("radon") + ["raw", "-j", "-i", ignore, *paths])
    try:
        result["raw"] = {f: v for f, v in json.loads(out or "{}").items() if isinstance(v, dict)}
    except json.JSONDecodeError:
        pass
    return result


def detect_duplication(files: list[str], min_tokens: int) -> dict:
    """Token-based copy/paste detection (CPD). String/number literals are
    normalized so near-identical blocks still match, like Sonar's CPD."""
    SKIP = {tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
            tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER}
    file_tokens: list[list[tuple[str, int]]] = []
    kept_files: list[str] = []
    for f in files:
        toks = []
        try:
            with tokenize.open(f) as fh:
                for tok in tokenize.generate_tokens(fh.readline):
                    if tok.type in SKIP:
                        continue
                    s = tok.string
                    if tok.type == tokenize.STRING:
                        s = "<str>"
                    elif tok.type == tokenize.NUMBER:
                        s = "<num>"
                    toks.append((s, tok.start[0]))
        except (SyntaxError, tokenize.TokenizeError, UnicodeDecodeError, OSError):
            continue
        file_tokens.append(toks)
        kept_files.append(f)

    W = min_tokens
    windows: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for fi, toks in enumerate(file_tokens):
        strings = tuple(t[0] for t in toks)
        for pos in range(len(strings) - W + 1):
            windows[hash(strings[pos:pos + W])].append((fi, pos))

    dup_flags: dict[int, set[int]] = defaultdict(set)
    for occurrences in windows.values():
        if len(occurrences) < 2:
            continue
        # ignore self-overlapping repeats within one file
        distinct = {(fi, pos // W) for fi, pos in occurrences}
        if len({fi for fi, _ in occurrences}) == 1 and len(distinct) < 2:
            continue
        for fi, pos in occurrences:
            dup_flags[fi].update(range(pos, pos + W))

    per_file: dict[str, dict] = {}
    total_dup_lines = 0
    for fi, positions in dup_flags.items():
        toks = file_tokens[fi]
        lines = sorted({toks[p][1] for p in positions if p < len(toks)})
        blocks, start, prev = [], None, None
        for ln in lines:
            if start is None:
                start = prev = ln
            elif ln - prev <= 1:
                prev = ln
            else:
                blocks.append([start, prev])
                start = prev = ln
        if start is not None:
            blocks.append([start, prev])
        per_file[kept_files[fi]] = {"duplicated_lines": len(lines), "blocks": blocks}
        total_dup_lines += len(lines)
    return {"per_file": per_file, "total_duplicated_lines": total_dup_lines}


# Well-known coverage report locations, tried in order. Formats are
# tool-agnostic where possible so non-Python coverage also works:
# coverage.py JSON, Cobertura XML (coverage.py, nyc, coverlet, gcovr, PHPUnit),
# LCOV (Jest/c8/nyc, grcov, lcov, Playwright via monocart), JaCoCo XML (Java),
# Clover XML (Jest default reporter set).
COVERAGE_CANDIDATES = [
    "coverage.json",                                   # coverage.py JSON
    "coverage.xml",                                    # Cobertura
    "lcov.info", "coverage/lcov.info",                 # LCOV
    "jacoco.xml",
    "target/site/jacoco/jacoco.xml",                   # JaCoCo (Maven default)
    "build/reports/jacoco/test/jacocoTestReport.xml",  # JaCoCo (Gradle default)
    "clover.xml", "coverage/clover.xml",               # Clover
]


def _parse_lcov(text: str) -> float | None:
    lines = hit = 0
    for ln in text.splitlines():
        if ln.startswith("LF:"):
            lines += int(ln[3:])
        elif ln.startswith("LH:"):
            hit += int(ln[3:])
    return 100 * hit / lines if lines else None


def _parse_coverage_xml(path: str) -> float | None:
    root = ET.parse(path).getroot()
    if "line-rate" in root.attrib:                     # Cobertura
        return float(root.attrib["line-rate"]) * 100
    if root.tag == "report":                           # JaCoCo
        for c in root.findall("counter"):
            if c.get("type") == "LINE":
                covered = int(c.get("covered", 0))
                total = covered + int(c.get("missed", 0))
                return 100 * covered / total if total else None
        return None
    metrics = root.find("./project/metrics")           # Clover
    if metrics is not None and metrics.get("statements"):
        total = int(metrics.get("statements", 0))
        covered = int(metrics.get("coveredstatements", 0))
        return 100 * covered / total if total else None
    return None


def read_coverage(cfg_a: dict) -> float | None:
    candidates = [cfg_a.get("coverage_file")] if cfg_a.get("coverage_file") \
        else COVERAGE_CANDIDATES
    for c in candidates:
        if not c or not os.path.exists(c):
            continue
        try:
            if c.endswith(".json"):
                pct = float(json.loads(Path(c).read_text())["totals"]["percent_covered"])
            elif c.endswith(".info") or "lcov" in os.path.basename(c):
                pct = _parse_lcov(Path(c).read_text())
            else:
                pct = _parse_coverage_xml(c)
            if pct is not None:
                print(f"Coverage source: {c}", file=sys.stderr)
                return round(pct, 1)
        except Exception as e:  # noqa: BLE001 - report and move on
            print(f"warning: could not read coverage from {c}: {e}", file=sys.stderr)
    return None


# JUnit XML = tool-agnostic *test results* (not coverage). Emitted by pytest
# (--junitxml), Playwright (junit reporter), Jest (jest-junit), Gradle, Maven.
# Ingested as advisory metrics only; never a gate condition.
JUNIT_CANDIDATES = ["junit.xml", "test-results.xml", "results.xml",
                    "test-results/junit.xml", "test-results/results.xml"]


def read_junit(cfg_a: dict) -> dict | None:
    candidates = [cfg_a.get("test_report")] if cfg_a.get("test_report") \
        else JUNIT_CANDIDATES
    for c in candidates:
        if not c or not os.path.exists(c):
            continue
        try:
            root = ET.parse(c).getroot()
            suites = [root] if root.tag == "testsuite" else root.findall(".//testsuite")
            if not suites:
                continue
            t = {k: sum(int(s.get(k) or 0) for s in suites)
                 for k in ("tests", "failures", "errors", "skipped")}
            executed = t["tests"] - t["skipped"]
            t["success_density"] = round(
                100 * (executed - t["failures"] - t["errors"]) / executed, 1) \
                if executed > 0 else None
            t["source"] = c
            print(f"Test results source: {c}", file=sys.stderr)
            return t
        except Exception as e:  # noqa: BLE001 - report and move on
            print(f"warning: could not read test results from {c}: {e}", file=sys.stderr)
    return None


# --------------------------------------------------------------------------
# Metrics, ratings, quality gate
# --------------------------------------------------------------------------

def worst_severity(issues: list[Issue]) -> str | None:
    return max((i.severity for i in issues), key=lambda s: SEV_NUM[s], default=None)


def compute_metrics(issues: list[Issue], radon_data: dict, dup: dict,
                    coverage: float | None, max_complexity: int) -> dict:
    by_type = defaultdict(list)
    for i in issues:
        by_type[i.type].append(i)

    raw = radon_data["raw"]
    ncloc = sum(v.get("sloc", 0) for v in raw.values())
    total_lines = sum(v.get("loc", 0) for v in raw.values())
    comments = sum(v.get("comments", 0) + v.get("multi", 0) for v in raw.values())

    smells = by_type["code_smell"]
    debt_min = sum(REMEDIATION_MIN[i.severity] for i in smells)
    dev_cost = max(ncloc, 1) * DEV_COST_MIN_PER_LINE
    debt_ratio = round(100 * debt_min / dev_cost, 2)
    if debt_ratio <= 5: maint = "A"
    elif debt_ratio <= 10: maint = "B"
    elif debt_ratio <= 20: maint = "C"
    elif debt_ratio <= 50: maint = "D"
    else: maint = "E"

    funcs = radon_data["functions"]
    complexities = [f["complexity"] for f in funcs]
    dup_lines = dup["total_duplicated_lines"]
    dup_density = round(100 * dup_lines / max(total_lines, 1), 1)

    return {
        "ncloc": ncloc,
        "lines": total_lines,
        "files": len(raw),
        "comment_density": round(100 * comments / max(ncloc + comments, 1), 1),
        "bugs": len(by_type["bug"]),
        "vulnerabilities": len(by_type["vulnerability"]),
        "security_hotspots": len(by_type["security_hotspot"]),
        "code_smells": len(smells),
        "issues_by_severity": {s: sum(1 for i in issues if i.severity == s
                                      and i.type != "security_hotspot")
                               for s in SEVERITIES},
        "reliability_rating": RATING_FROM_WORST_SEV[worst_severity(by_type["bug"])],
        "security_rating": RATING_FROM_WORST_SEV[worst_severity(by_type["vulnerability"])],
        "maintainability_rating": maint,
        "technical_debt_minutes": debt_min,
        "technical_debt_ratio": debt_ratio,
        "duplicated_lines": dup_lines,
        "duplicated_lines_density": dup_density,
        "coverage": coverage,
        "functions": len(funcs),
        "complexity_total": sum(complexities),
        "complexity_avg": round(sum(complexities) / max(len(complexities), 1), 1),
        "complex_functions": sorted((f for f in funcs if f["complexity"] > max_complexity),
                                    key=lambda f: -f["complexity"]),
    }


def evaluate_gate(m: dict, g: dict) -> list[dict]:
    sev = m["issues_by_severity"]
    conds = [
        ("blocker_issues", sev["blocker"], "<=", g["max_blocker_issues"]),
        ("critical_issues", sev["critical"], "<=", g["max_critical_issues"]),
        ("reliability_rating", m["reliability_rating"], "rating<=", g["min_reliability_rating"]),
        ("security_rating", m["security_rating"], "rating<=", g["min_security_rating"]),
        ("maintainability_rating", m["maintainability_rating"], "rating<=",
         g["min_maintainability_rating"]),
        ("duplicated_lines_density", m["duplicated_lines_density"], "<=",
         g["max_duplicated_lines_density"]),
    ]
    results = []
    for name, actual, op, threshold in conds:
        ok = RATING_NUM[actual] <= RATING_NUM[threshold] if op == "rating<=" \
            else actual <= threshold
        results.append({"condition": name, "actual": actual, "op": op.replace("rating", ""),
                        "threshold": threshold, "passed": ok, "skipped": False})
    if m["coverage"] is None:
        results.append({"condition": "coverage", "actual": None, "op": ">=",
                        "threshold": g["min_coverage"], "passed": True, "skipped": True})
    else:
        results.append({"condition": "coverage", "actual": m["coverage"], "op": ">=",
                        "threshold": g["min_coverage"],
                        "passed": m["coverage"] >= g["min_coverage"], "skipped": False})
    return results


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

RATING_COLORS = {"A": "#00aa00", "B": "#b0d513", "C": "#eabe06", "D": "#ed7d20", "E": "#d4333f"}


def print_console(m: dict, gate: list[dict], passed: bool) -> None:
    debt_h = m["technical_debt_minutes"] / 60
    cov = f"{m['coverage']}%" if m["coverage"] is not None else "no data"
    print("\n== pyquality report " + "=" * 40)
    print(f" Files {m['files']:>6}   NCLOC {m['ncloc']:,}   comments {m['comment_density']}%")
    print(f" Bugs                {m['bugs']:>5}   Reliability     {m['reliability_rating']}")
    print(f" Vulnerabilities     {m['vulnerabilities']:>5}   Security        {m['security_rating']}")
    print(f" Code smells         {m['code_smells']:>5}   Maintainability {m['maintainability_rating']}"
          f" (debt {debt_h:.1f}h, ratio {m['technical_debt_ratio']}%)")
    print(f" Security hotspots   {m['security_hotspots']:>5}")
    print(f" Duplication         {m['duplicated_lines_density']}% "
          f"({m['duplicated_lines']:,}/{m['lines']:,} lines)")
    print(f" Coverage            {cov}")
    t = m.get("tests")
    if t:
        density = f", success {t['success_density']}%" \
            if t.get("success_density") is not None else ""
        print(f" Tests               {t['tests']} run, {t['failures']} failed, "
              f"{t['errors']} error(s), {t['skipped']} skipped{density}")
    print(f" Complexity          total {m['complexity_total']}, avg {m['complexity_avg']}, "
          f"{len(m['complex_functions'])} function(s) over threshold")
    print(f"\n Quality gate: {'PASSED' if passed else 'FAILED'}")
    for c in gate:
        mark = "-" if c["skipped"] else ("+" if c["passed"] else "x")
        note = " (skipped: no data)" if c["skipped"] else ""
        print(f"   [{mark}] {c['condition']}: {c['actual']} {c['op']} {c['threshold']}{note}")
    print()


def render_html(m: dict, gate: list[dict], passed: bool, issues: list[Issue],
                dup: dict, out_path: str, semantic: list[dict] | None = None) -> None:
    def badge(letter: str) -> str:
        return (f'<span style="background:{RATING_COLORS[letter]};color:#fff;'
                f'border-radius:50%;padding:4px 10px;font-weight:bold">{letter}</span>')

    def card(label: str, value: str, extra: str = "") -> str:
        # `extra` may contain trusted HTML (rating badges); do not escape it.
        return (f'<div class="card"><div class="v">{value}</div>'
                f'<div class="l">{escape(label)}</div><div class="e">{extra}</div></div>')

    cov = f"{m['coverage']}%" if m["coverage"] is not None else "&mdash;"
    tests_card = ""
    if m.get("tests"):
        t = m["tests"]
        density = f" / {t['success_density']}% pass" \
            if t.get("success_density") is not None else ""
        tests_card = card("Tests", str(t["tests"]),
                          f"{t['failures'] + t['errors']} failed / "
                          f"{t['skipped']} skipped{density}")
    banner_color = "#00aa00" if passed else "#d4333f"
    banner_text = "Quality gate passed" if passed else "Quality gate failed"

    gate_rows = "".join(
        f"<tr><td>{escape(c['condition'])}</td><td>{escape(str(c['actual']))}</td>"
        f"<td>{escape(c['op'])} {escape(str(c['threshold']))}</td>"
        f"<td>{'skipped' if c['skipped'] else ('PASS' if c['passed'] else 'FAIL')}</td></tr>"
        for c in gate)

    sorted_issues = sorted(issues, key=lambda i: (-SEV_NUM[i.severity], i.file, i.line))
    issue_rows = "".join(
        f"<tr><td class='sev-{i.severity}'>{i.severity}</td><td>{escape(i.type)}</td>"
        f"<td>{escape(i.rule)}</td><td>{escape(i.file)}:{i.line}</td>"
        f"<td>{escape(i.message[:160])}</td><td>{escape(i.tool)}</td></tr>"
        for i in sorted_issues[:500])

    dup_rows = "".join(
        f"<tr><td>{escape(f)}</td><td>{d['duplicated_lines']}</td>"
        f"<td>{escape(', '.join(f'{a}-{b}' for a, b in d['blocks']))}</td></tr>"
        for f, d in sorted(dup["per_file"].items(),
                           key=lambda kv: -kv[1]["duplicated_lines"]))

    cx_rows = "".join(
        f"<tr><td>{escape(f['name'])}</td><td>{escape(f['file'])}:{f['line']}</td>"
        f"<td>{f['complexity']}</td></tr>" for f in m["complex_functions"][:25])

    semantic_section = ""
    if semantic is not None:
        sem_rows = "".join(
            f"<tr><td>{p['similarity']}</td>"
            f"<td>{escape(p['a']['name'])} &mdash; {escape(p['a']['file'])}:{escape(p['a']['lines'])}</td>"
            f"<td>{escape(p['b']['name'])} &mdash; {escape(p['b']['file'])}:{escape(p['b']['lines'])}</td></tr>"
            for p in semantic[:100])
        semantic_section = (
            "<h2>Semantic duplication candidates (advisory)</h2>"
            "<p style='color:#888'>Embedding-similarity matches; may include "
            "false positives. Not part of the quality gate.</p>"
            "<table><tr><th>Similarity</th><th>Function A</th><th>Function B</th></tr>"
            + (sem_rows or "<tr><td colspan=3>None found</td></tr>") + "</table>")

    html = f"""<!doctype html><html><head><meta charset="utf-8">
<title>pyquality report</title><style>
 body{{font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:24px;color:#222}}
 .banner{{background:{banner_color};color:#fff;padding:14px 20px;border-radius:8px;
          font-size:20px;font-weight:600}}
 .cards{{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}}
 .card{{border:1px solid #ddd;border-radius:8px;padding:14px 18px;min-width:150px}}
 .card .v{{font-size:26px;font-weight:700}} .card .l{{color:#666;margin-top:4px}}
 .card .e{{color:#999;font-size:12px;margin-top:2px}}
 table{{border-collapse:collapse;width:100%;margin:10px 0 30px}}
 th,td{{border-bottom:1px solid #eee;padding:6px 10px;text-align:left;font-size:14px}}
 th{{background:#fafafa}}
 .sev-blocker{{color:#d4333f;font-weight:700}} .sev-critical{{color:#d4333f}}
 .sev-major{{color:#ed7d20}} .sev-minor{{color:#eabe06}} .sev-info{{color:#999}}
 h2{{margin-top:34px}}</style></head><body>
<div class="banner">{banner_text}</div>
<p style="color:#888">Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}
 &middot; {m['files']} files &middot; {m['ncloc']:,} NCLOC</p>
<div class="cards">
{card("Bugs", str(m['bugs']), "Reliability " + badge(m['reliability_rating']))}
{card("Vulnerabilities", str(m['vulnerabilities']), "Security " + badge(m['security_rating']))}
{card("Code smells", str(m['code_smells']),
      f"debt {m['technical_debt_minutes']/60:.1f}h / ratio {m['technical_debt_ratio']}% "
      + badge(m['maintainability_rating']))}
{card("Security hotspots", str(m['security_hotspots']), "review manually")}
{card("Duplication", f"{m['duplicated_lines_density']}%", f"{m['duplicated_lines']:,} lines")}
{card("Coverage", cov, "ingested report")}
{tests_card}
{card("Complexity", str(m['complexity_avg']), f"avg / {len(m['complex_functions'])} over limit")}
</div>
<h2>Quality gate conditions</h2>
<table><tr><th>Condition</th><th>Actual</th><th>Threshold</th><th>Result</th></tr>{gate_rows}</table>
<h2>Issues ({len(issues)}{', first 500 shown' if len(issues) > 500 else ''})</h2>
<table><tr><th>Severity</th><th>Type</th><th>Rule</th><th>Location</th><th>Message</th><th>Tool</th></tr>
{issue_rows}</table>
<h2>Duplicated blocks</h2>
<table><tr><th>File</th><th>Duplicated lines</th><th>Line ranges</th></tr>{dup_rows or
 '<tr><td colspan=3>None detected</td></tr>'}</table>
<h2>Functions over complexity threshold</h2>
<table><tr><th>Function</th><th>Location</th><th>Cyclomatic complexity</th></tr>{cx_rows or
 '<tr><td colspan=3>None</td></tr>'}</table>
{semantic_section}
</body></html>"""
    Path(out_path).write_text(html)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="SonarQube-style analysis for Python")
    ap.add_argument("paths", nargs="*", help="files/directories to analyze")
    ap.add_argument("--config", help="quality_gate.yaml path")
    ap.add_argument("--json", dest="json_out", help="write full JSON report here")
    ap.add_argument("--html", dest="html_out", help="write HTML dashboard here")
    ap.add_argument("--since", help="git ref: analyze only files changed since this ref "
                                    "(new-code / PR mode)")
    ap.add_argument("--no-gate", action="store_true", help="report only; always exit 0")
    ap.add_argument("--semantic-dup", action="store_true",
                    help="also run embedding-based semantic clone detection "
                         "(advisory; requires: pip install pyquality[semantic])")
    args = ap.parse_args()

    try:
        cfg = load_config(args.config)
    except Exception as e:  # noqa: BLE001
        print(f"error: cannot load config: {e}", file=sys.stderr)
        return 2
    a, g = cfg["analysis"], cfg["gate"]
    paths = args.paths or a["paths"]

    if args.since:
        changed = changed_files_since(args.since)
        if not changed:
            print("No changed Python files since", args.since)
            return 0
        paths = changed
        print(f"New-code mode: analyzing {len(paths)} changed file(s) since {args.since}")

    files = discover_files(paths, a["exclude"])
    if not files:
        print("error: no Python files found", file=sys.stderr)
        return 2

    print(f"Analyzing {len(files)} file(s)...", file=sys.stderr)
    issues = run_ruff(paths, a) + run_bandit(paths, a)
    radon_data = run_radon(paths, a)
    dup = detect_duplication(files, a["duplication_min_tokens"])
    coverage = read_coverage(a)
    tests = read_junit(a)

    semantic = None  # None = pass not run/skipped; [] = ran, nothing found
    if args.semantic_dup:
        try:
            from pyquality.semantic import find_semantic_clones
            print("Running semantic clone detection "
                  "(first run downloads the model)...", file=sys.stderr)
            semantic = find_semantic_clones(
                files, a["semantic_model"], a["semantic_threshold"],
                a["semantic_min_lines"])
        except ImportError:
            print("warning: pyquality.semantic unavailable; skipping "
                  "(pip install pyquality[semantic])", file=sys.stderr)

    m = compute_metrics(issues, radon_data, dup, coverage, a["max_complexity"])
    m["tests"] = tests  # advisory; not part of the gate
    gate = evaluate_gate(m, g)
    passed = all(c["passed"] for c in gate)

    print_console(m, gate, passed)
    if args.semantic_dup:
        status = "skipped" if semantic is None else f"{len(semantic)} candidate pair(s)"
        print(f" Semantic duplication (advisory): {status}\n")

    if args.json_out:
        report = {"generated": datetime.now(timezone.utc).isoformat(),
                  "metrics": m, "quality_gate": {"passed": passed, "conditions": gate},
                  "issues": [asdict(i) for i in issues],
                  "duplication": dup["per_file"],
                  "semantic_duplication": {"ran": semantic is not None,
                                           "candidates": semantic or []}}
        Path(args.json_out).write_text(json.dumps(report, indent=2, default=str))
        print(f"JSON report: {args.json_out}")
    if args.html_out:
        render_html(m, gate, passed, issues, dup, args.html_out, semantic=semantic)
        print(f"HTML report: {args.html_out}")

    if args.no_gate:
        return 0
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
