# pyquality — centralized SonarQube-style code quality scanning

One central repo holds all scanning logic; each scanned repo carries only a
~10-line stub workflow. Update rules or thresholds here, and every repo picks
them up on its next run — the same operating model as a central SonarQube
server, without the server or the license.

Built on permissively licensed tools: ruff (MIT), bandit (Apache-2.0),
radon (MIT), coverage.py (Apache-2.0).

## Architecture

```
ckoppang/pyquality (this repo)               each scanned repo
├── src/pyquality/cli.py   <- core analysis  ├── .github/workflows/quality.yml  <- 10-line stub
├── src/pyquality/semantic.py <- optional AI clone pass
├── .github/workflows/                       └── quality_gate.yaml  <- OPTIONAL overrides
│   └── quality.yml        <- reusable
│                             workflow
├── pyproject.toml         <- pip-installable
├── quality_gate.yaml      <- default gate
└── stub/                  <- files to copy into scanned repos
```

- PRs: gate runs on changed files only (`--since` the base branch) — SonarQube's
  "clean as you code" model. Failing the gate fails the check.
- Pushes to main: full-repo scan, report uploaded as a build artifact,
  non-blocking by default (`gate-full-scan: true` to enforce).
- Config resolution: scanned repo's `quality_gate.yaml` / `.pyquality.yaml`
  if present, else the defaults baked into the scanner.

## One-time setup

This repo (`ckoppang/pyquality`) is public, so setup is just tagging a
release: `git tag v1 && git push --tags`. Pin stubs to `@v1`; retag to roll
out rule changes, or use `@v1.1` tags for gradual rollout. Public reusable
workflows are callable from any repo, and checkout needs no token.

If the scanner repo is ever made private (or moved into an org), two extras
apply: allow other repos to use its workflows (Settings → Actions → General →
Access) and provide a fine-grained read-only PAT as a secret named
`scanner-token` in calling repos — the stub's `secrets: inherit` and the
workflow's token fallback already handle it.

## Per-repo rollout (the stub)

Copy `stub/quality.yml` to the target repo as `.github/workflows/quality.yml`.
That's it. Optionally copy `stub/quality_gate.yaml` to the repo root to
override thresholds for that repo (e.g. looser ratings for legacy code).

```yaml
jobs:
  quality:
    uses: ckoppang/pyquality/.github/workflows/quality.yml@v1
    secrets: inherit
```

Available `with:` inputs: `paths`, `python-version`, `coverage-command`,
`gate-full-scan`, `semantic-dup`, `scanner-repo`, `scanner-ref`.

## Local use

```bash
pip install git+https://github.com/ckoppang/pyquality@v1
pyquality                        # scan cwd, console report + gate
pyquality src --html report.html # HTML dashboard
pyquality --since origin/main    # only my changed files

# optional AI semantic-clone pass (advisory; ~1 GB model cached on first run)
pip install "pyquality[semantic] @ git+https://github.com/ckoppang/pyquality@v1"
pyquality src --semantic-dup --html report.html
```

Exit codes: 0 = gate passed, 1 = failed, 2 = analysis error.

## What it measures (SonarQube feature map)

| SonarQube feature | Implementation |
|---|---|
| Bugs / code smells | ruff (pyflakes, bugbear, pylint, simplify, naming rules), classified & severity-mapped |
| Vulnerabilities / hotspots | bandit; LOW-confidence findings become review-only hotspots |
| Complexity | radon cyclomatic complexity + ruff C901 threshold |
| Duplication density | built-in token-based copy/paste detector (literals normalized) |
| Semantic clones (renamed/reworked copies) | optional `--semantic-dup`: code-embedding similarity via jina-code-embeddings-0.5b; advisory only, never gates |
| Coverage | ingests coverage.py JSON, Cobertura, LCOV, JaCoCo, and Clover reports (auto-detected) — covers Python, JS/TS, Java, .NET, C/C++, Rust producers incl. Playwright via monocart-reporter |
| Test execution results | ingests JUnit XML (pytest, Playwright, Jest, Gradle); advisory metrics, not gated |
| A–E ratings, tech-debt ratio | computed with SonarQube's formulas (worst-severity ratings; 30 min/LOC dev cost, A ≤ 5% debt) |
| Quality gate | `gate:` section of quality_gate.yaml; defaults mirror "Sonar way" |
| New-code focus | `--since <git-ref>` |

Full implementation detail — exact rule selection, classification and severity
maps, the duplication algorithm, and every formula — is in [DETECTION.md](DETECTION.md).

Not replicated: multi-language support, history database, PR decoration,
commercial taint-analysis rules. For deeper security coverage, add Semgrep
(`semgrep --config p/python`) as an extra workflow step.

## Verify an install

```bash
pyquality demo --html report.html   # planted issues -> gate FAILS, exit 1
pyquality demo/clean.py             # clean file    -> gate PASSES, exit 0
```

`demo/app.py` plants SQL injection, shell injection, a hardcoded password, an
undefined name, a mutable default, a bare except, high complexity, copy/paste
duplication, and a renamed-identifier clone (`summarize_shipments`) that only
the `--semantic-dup` pass can catch.
