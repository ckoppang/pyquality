"""Optional semantic (Type-3/4) clone detection using code embeddings.

Token-based CPD (cli.detect_duplication) only catches copy/paste clones;
rename the variables or restructure the loop and it goes blind. This module
embeds every function with a code-embedding model and flags pairs whose
cosine similarity exceeds a threshold as semantic-duplication candidates.

ADVISORY ONLY: results are added to reports but never feed the quality gate —
embedding similarity has false positives (structurally similar but genuinely
distinct functions), so a human should review candidates.

Requires the 'semantic' extra:  pip install pyquality[semantic]
Default model: jinaai/jina-code-embeddings-0.5b (~1 GB download on first run,
cached in ~/.cache/huggingface afterwards; CPU is fine for typical repos).
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MODEL = "jinaai/jina-code-embeddings-0.5b"


@dataclass
class CodeUnit:
    file: str
    name: str
    line: int
    end_line: int
    source: str


def extract_units(files: list[str], min_lines: int = 5) -> list[CodeUnit]:
    """Pull every function/method spanning >= min_lines out of the files."""
    units: list[CodeUnit] = []
    for f in files:
        try:
            text = Path(f).read_text()
            tree = ast.parse(text)
        except (SyntaxError, ValueError, UnicodeDecodeError, OSError):
            continue  # syntax errors are already reported as blocker bugs
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end = getattr(node, "end_lineno", node.lineno) or node.lineno
                if end - node.lineno + 1 < min_lines:
                    continue
                src = ast.get_source_segment(text, node)
                if src:
                    units.append(CodeUnit(f, node.name, node.lineno, end, src))
    return units


def _default_encoder(model_name: str):
    from sentence_transformers import SentenceTransformer  # 'semantic' extra
    model = SentenceTransformer(model_name, trust_remote_code=True)

    def encode(texts: list[str]):
        try:  # jina code models define task prompts; use code2code if present
            return model.encode(texts, prompt_name="code2code",
                                normalize_embeddings=True)
        except (KeyError, ValueError):
            return model.encode(texts, normalize_embeddings=True)

    return encode


def find_semantic_clones(files: list[str], model_name: str = DEFAULT_MODEL,
                         threshold: float = 0.9, min_lines: int = 5,
                         encoder=None) -> list[dict] | None:
    """Return candidate pairs sorted by similarity (desc).

    Returns None when the pass could not run (missing extra / model load
    failure) so callers can distinguish "skipped" from "ran, found nothing".
    `encoder` is injectable for testing: callable(list[str]) -> 2D array.
    """
    units = extract_units(files, min_lines)
    if len(units) < 2:
        return []

    if encoder is None:
        try:
            encoder = _default_encoder(model_name)
        except ImportError:
            print("warning: semantic duplication needs the 'semantic' extra "
                  "(pip install pyquality[semantic]); skipping", file=sys.stderr)
            return None
        except Exception as e:  # noqa: BLE001 - model load/download failure
            print(f"warning: could not load embedding model {model_name}: {e}; "
                  "skipping semantic pass", file=sys.stderr)
            return None

    import numpy as np
    emb = np.asarray(encoder([u.source for u in units]), dtype=float)
    norms = np.linalg.norm(emb, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    emb = emb / norms
    sims = emb @ emb.T

    pairs = []
    for i in range(len(units)):
        for j in range(i + 1, len(units)):
            s = float(sims[i, j])
            if s < threshold:
                continue
            a, b = units[i], units[j]
            pairs.append({
                "similarity": round(s, 3),
                "a": {"file": a.file, "name": a.name,
                      "lines": f"{a.line}-{a.end_line}"},
                "b": {"file": b.file, "name": b.name,
                      "lines": f"{b.line}-{b.end_line}"},
            })
    pairs.sort(key=lambda p: -p["similarity"])
    return pairs
