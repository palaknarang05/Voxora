"""Tamper experiments on a COPY of an audit log, to show what the hash chain does and does not detect."""
from __future__ import annotations

import json
from typing import List, Sequence, Tuple

from src.reporting.audit import chain_head, verify_chain


def tamper_experiments(lines: Sequence[str]) -> List[Tuple[str, bool, str]]:
    """Returns (what was done, detected?, verifier message). The input is never modified."""
    base = list(lines)
    out: List[Tuple[str, bool, str]] = []
    if len(base) < 4:
        return out
    count, head = chain_head(base)

    def run(label: str, mutated: List[str], **anchor) -> None:
        ok, msg = verify_chain(mutated, **anchor)
        out.append((label, not ok, msg))

    block_idx = next((i for i, ln in enumerate(base) if '"verdict":"BLOCK"' in ln), 1)
    flipped = list(base)
    flipped[block_idx] = flipped[block_idx].replace('"verdict":"BLOCK"', '"verdict":"ALLOW"', 1)
    run(f"edit record {block_idx}: change a BLOCK verdict to ALLOW", flipped)

    redacted = list(base)
    rec = json.loads(redacted[block_idx])
    rec["reason"] = "nothing to see here"
    redacted[block_idx] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    run(f"edit record {block_idx}: rewrite the reason text (hash left as it was)", redacted)

    run("delete a record from the middle", base[:2] + base[3:])
    swapped = list(base)
    swapped[1], swapped[2] = swapped[2], swapped[1]
    run("swap two adjacent records", swapped)
    run("remove the last 3 records, chain only", base[:-3])
    run("remove the last 3 records, checked against the anchored head", base[:-3], expected_head=head, expected_count=count)
    return out
