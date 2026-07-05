# Detection reference — what pyquality finds and how

This documents the exact detection logic in `src/pyquality/cli.py` and
`src/pyquality/semantic.py`: which rules run, how findings are classified and
rated, and the formulas behind every metric and gate condition. If you change
severity maps, thresholds, or either duplication algorithm, update this file.

Issue model: every finding is normalized to
`{file, line, rule, type, severity, message, tool}` where
`type ∈ {bug, vulnerability, security_hotspot, code_smell}` and
`severity ∈ {blocker, critical, major, minor, info}`.

## 1. Bugs and code smells (ruff)

Ruff runs with `--isolated` (any ruff config in the scanned repo is deliberately
ignored so all repos are measured identically) plus `--exit-zero`, JSON output, and
two inline settings from `quality_gate.yaml`: `line-length` (default 120) and
`lint.mccabe.max-complexity` (default 10).

Rule groups selected: `F, E, W, B, N, SIM, PLE, PLW, PLR, C90, RET, ARG` —
pyflakes, pycodestyle, bugbear, naming, simplify, pylint (errors/warnings/refactor),
mccabe complexity, return-style, unused arguments. The `S` (flake8-bandit) group is
intentionally excluded; bandit covers security natively and running both would
double-count findings.

Classification is prefix-based with explicit overrides:

| Step | Logic |
|---|---|
| Type | rule code starts with `F`, `B`, or `PLE` → **bug**; anything else → **code_smell** |
| Type overrides | `F401` (unused import), `F841` (unused variable), `B905` → code_smell |
| Default severity | bug → major, code_smell → minor |
| Severity overrides | `F821` undefined name → **blocker**; `F811`, `B006` mutable default, `E722` bare except, `C901` too complex, `PLW0603` global → **major**; `F401`, `F841` → minor |
| Syntax errors | ruff reports these with a null code; recorded as rule `syntax-error`, type bug, severity **blocker** |

To tune: edit `RUFF_SELECT`, `RUFF_BUG_PREFIXES`, `RUFF_TYPE_OVERRIDES`,
`RUFF_SEVERITY_OVERRIDES` at the top of `cli.py`.

## 2. Vulnerabilities and security hotspots (bandit)

Bandit runs recursively with JSON output, the configured exclude dirs (as
`*/dir/*` globs), and skips from `analysis.bandit_skips` (default `["B101"]`,
assert-used, because it fires on every test assert).

Each finding carries bandit's own severity and confidence. Mapping:

| Bandit field | pyquality result |
|---|---|
| severity HIGH / MEDIUM / LOW | critical / major / minor |
| confidence HIGH or MEDIUM | type = **vulnerability** (drives the security rating) |
| confidence LOW | type = **security_hotspot** (reported for human review; excluded from the security rating, severity counts, and gate) |

This mirrors SonarQube's vulnerability-vs-hotspot split: hotspots are "look at
this" items, not automatic failures.

## 3. Complexity (radon + ruff C901)

`radon cc` computes cyclomatic complexity per function; class methods and nested
closures are flattened into the function list. Metrics derived: total complexity,
average per function, and the list of functions above `analysis.max_complexity`
(default 10). Ruff's `C901` independently raises a major code smell for the same
threshold, which is how complexity feeds the gate (via issue counts / debt).

Note: this is *cyclomatic* complexity (branch counting). SonarQube's headline
metric is *cognitive* complexity, which penalizes nesting more; expect scores to
differ on deeply nested code.

## 4. Duplication (built-in token-based CPD)

No external tool; the detector lives in `detect_duplication()`:

1. Each file is tokenized with Python's `tokenize` module. Layout and comment
   tokens (`COMMENT, NL, NEWLINE, INDENT, DEDENT, ENCODING, ENDMARKER`) are
   dropped, so formatting differences never break a match. String literals are
   normalized to `<str>` and numbers to `<num>`, so blocks differing only in
   literal values still match (same as Sonar's CPD). Identifier names are NOT
   normalized — renamed-variable clones are not detected.
2. A sliding window of `analysis.duplication_min_tokens` consecutive tokens
   (default 60) is hashed at every position; window hashes are collected across
   all files.
3. Any hash occurring twice or more marks its token ranges as duplicated — both
   within one file and across files. A same-file guard drops trivially
   self-overlapping repeats (all occurrences inside one window-width bucket).
4. Duplicated token positions are mapped back to source lines; adjacent lines
   (gap ≤ 1) merge into reported blocks per file.

`duplicated_lines_density = 100 × duplicated_lines / total_physical_lines`.

Files that fail to tokenize (syntax errors, encoding issues) are skipped by the
duplication pass only — ruff still reports the syntax error as a blocker bug.

Caveats: matches shorter than the token window are invisible (raise/lower
`duplication_min_tokens` to tune sensitivity); hash collisions are theoretically
possible but not verified token-by-token; density uses physical lines (`loc`),
matching Sonar's duplicated-lines-density definition.

## 5. Size and comment metrics (radon raw)

From `radon raw`: `ncloc` = sum of source lines (`sloc`), `lines` = physical
lines (`loc`), `files` = analyzed file count.
`comment_density = 100 × (comments + multi) / (ncloc + comments)`.

Radon's maintainability index is fetched but does not drive any rating — the
maintainability rating is debt-ratio-based (section 7), matching SonarQube's model.

## 6. Coverage and test results (ingested, not measured)

pyquality does not run tests. It reads existing report files, which makes this
layer largely tool- and language-agnostic. `analysis.coverage_file` wins if
set; otherwise well-known paths are tried in order (`COVERAGE_CANDIDATES`):

| Format | Detected by | Value used | Typical producers |
|---|---|---|---|
| coverage.py JSON | `.json` suffix | `totals.percent_covered` | coverage.py, pytest-cov |
| Cobertura XML | root `line-rate` attribute | `line-rate` × 100 | coverage.py, nyc, coverlet (.NET), gcovr (C/C++), PHPUnit |
| LCOV | `.info` suffix or `lcov` in name | Σ `LH` / Σ `LF` across records | Jest, c8, nyc (JS), grcov (Rust), lcov (C/C++), Playwright via monocart-reporter |
| JaCoCo XML | root tag `report` | report-level `LINE` counter: covered / (covered + missed) | JaCoCo alongside JUnit (Maven/Gradle defaults searched) |
| Clover XML | `project/metrics` element | `coveredstatements` / `statements` | Jest default reporter set, PHPUnit |

If nothing parses, coverage is `null` and its gate condition is skipped —
absent coverage never fails the gate.

Test execution results are ingested separately from **JUnit XML** — the
tool-agnostic *results* format emitted by pytest (`--junitxml`), Playwright
(junit reporter), Jest (jest-junit), Gradle, and Maven. `analysis.test_report`
or auto-detected paths (`JUNIT_CANDIDATES`); both `<testsuites>` and single
`<testsuite>` roots are handled by summing `tests/failures/errors/skipped`
across suites, with
`success_density = 100 × (executed − failures − errors) / executed` where
executed excludes skipped. These metrics are advisory: console line, `tests`
key in the JSON metrics, HTML card — never a gate condition. Note JUnit XML
contains no coverage; a JUnit (Java) team should point the scanner at their
JaCoCo report for the coverage gate.

## 7. Ratings and technical debt (computed)

Reliability (bugs) and Security (vulnerabilities) ratings come from the single
worst open issue of that type — identical to SonarQube:

| Worst severity present | none/info | minor | major | critical | blocker |
|---|---|---|---|---|---|
| Rating | A | B | C | D | E |

Maintainability uses a remediation-effort heuristic over **code smells only**:
blocker 60 min, critical 40, major 20, minor 10, info 5 (`REMEDIATION_MIN`;
SonarQube uses per-rule constants — this is a coarser approximation).

`technical_debt_ratio = 100 × debt_minutes / (ncloc × 30 min)` — 30 min/LOC is
SonarQube's default development cost. Rating bands (Sonar's): A ≤ 5%, B ≤ 10%,
C ≤ 20%, D ≤ 50%, E > 50%.

## 8. Quality gate evaluation

Conditions checked, all from the `gate:` config section:

| Condition | Compares |
|---|---|
| `blocker_issues`, `critical_issues` | severity counts across bugs + vulnerabilities + code smells (hotspots excluded) vs. `max_*_issues` |
| `reliability_rating`, `security_rating`, `maintainability_rating` | computed letter vs. `min_*_rating` (A=1 … E=5; pass if numeric value ≤ threshold's) |
| `duplicated_lines_density` | vs. `max_duplicated_lines_density` |
| `coverage` | ≥ `min_coverage`; auto-skipped when no coverage data |

Gate passes only if every non-skipped condition passes. Exit codes: 0 pass,
1 fail, 2 analysis error (`--no-gate` forces 0).

## 9. New-code mode (`--since <git-ref>`)

`git diff --name-only --diff-filter=ACMR <ref> -- '*.py'` selects added, copied,
modified, or renamed Python files; deleted or missing files are dropped. If
nothing changed, the run exits 0 without scanning. Two differences from
SonarQube's new-code period: granularity is whole changed files (not changed
lines), and both duplication passes (token CPD and `--semantic-dup`) compare
only the changed files against each other, so a block copied from an untouched
file won't register in PR mode (full scans catch it).

## 10. Semantic clone detection (optional, `--semantic-dup`)

Implemented in `src/pyquality/semantic.py`; requires
`pip install pyquality[semantic]`. Addresses the gap noted in section 4:
token-based CPD cannot see clones whose identifiers were renamed or whose
structure was lightly reworked (Type-3/4 clones).

Pipeline: every function/method spanning at least `analysis.semantic_min_lines`
lines (default 5) is extracted via `ast` with its exact source segment; each is
embedded with a code-embedding model (`analysis.semantic_model`, default
`jinaai/jina-code-embeddings-0.5b`, ~1 GB downloaded once to
`~/.cache/huggingface`); embeddings are L2-normalized and all pairwise cosine
similarities computed; pairs at or above `analysis.semantic_threshold`
(default 0.9) are reported sorted by similarity. The jina model's `code2code`
task prompt is used when the model exposes it.

This pass is **advisory by design**: candidates appear in the console count,
the JSON report (`semantic_duplication.candidates`), and an HTML section, but
never in any gate condition — embedding similarity produces false positives on
structurally similar but legitimately distinct functions, and gates must stay
deterministic. If the extra isn't installed or the model can't load, the pass
is skipped with a warning (`semantic_duplication.ran: false`) and the scan is
otherwise unaffected.

Cost: O(n²) similarity over extracted functions — fine for a repo, slow for a
monorepo with tens of thousands of functions. Raise `semantic_min_lines` or
lower scan scope to trim n. In CI, enable per-repo via the stub's
`semantic-dup: true` input; the reusable workflow caches the model between runs.

## 11. Config resolution

CLI `--config` wins; otherwise the first of `.pyquality.yaml`,
`quality_gate.yaml` in the working directory; otherwise built-in defaults
(`DEFAULT_CONFIG` in `cli.py`). User config is merged per-section over the
defaults, so a repo override file only needs the keys it changes.
