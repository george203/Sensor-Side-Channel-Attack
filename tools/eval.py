"""Guessing entropy and key rank evaluation."""

import numpy as np
from typing import Optional

from tools.data import get_session


def compute_guessing_entropy(
    scores: Optional[list[float]] = None,
    true_key: Optional[int] = None,
    n_experiments: int = 100,
    max_traces: Optional[int] = None,
) -> dict:
    """Compute guessing entropy — the expected rank of the correct key.

    If scores is provided directly, computes the single-experiment rank.
    If scores is None, re-runs CPA incrementally over [1..max_traces] attack
    traces to produce a GE curve showing convergence.

    Args:
        scores: 256-element list of key candidate scores (higher = better).
                If None, re-runs CPA over increasing trace counts.
        true_key: The correct key byte value. Defaults to session true_key.
        n_experiments: Number of random sub-experiments for GE curve averaging.
        max_traces: Trace count cap for GE curve (None = all attack traces).

    Returns:
        rank (single-experiment) or ge_curve list + final_rank (multi-trace).
    """
    s = get_session()
    true_k = true_key if true_key is not None else s["true_key"]

    if scores is not None:
        arr = np.array(scores)
        rank = int((arr > arr[true_k]).sum()) + 1
        return {
            "true_key": true_k,
            "rank": rank,
            "key_recovered": rank == 1,
            "log2_rank": float(np.log2(rank)) if rank > 0 else 0.0,
        }

    # Build GE curve via repeated CPA on random subsets
    from tools.attacks import run_cpa

    atk_traces = s["atk_traces"]
    n_avail = atk_traces.shape[0]
    cap = min(max_traces or n_avail, n_avail)

    step_counts = _ge_steps(cap)
    ge_curve: list[float] = []

    rng = np.random.default_rng(42)
    all_idx = np.arange(n_avail)

    for n in step_counts:
        ranks = []
        for _ in range(n_experiments):
            idx = rng.choice(all_idx, size=n, replace=False)
            result = _cpa_on_subset(s, idx)
            arr = np.array(result)
            rank = int((arr > arr[true_k]).sum()) + 1
            ranks.append(rank)
        ge_curve.append(float(np.mean(ranks)))

    final_rank = ge_curve[-1] if ge_curve else 256.0
    return {
        "true_key": true_k,
        "ge_curve": ge_curve,
        "trace_counts": step_counts,
        "final_rank": final_rank,
        "key_recovered": final_rank <= 1.5,
    }


def _ge_steps(cap: int) -> list[int]:
    """Return logarithmically spaced trace counts from 100 to cap."""
    if cap <= 100:
        return [cap]
    steps = np.unique(np.logspace(2, np.log10(cap), num=20, dtype=int))
    return [int(x) for x in steps]


def _cpa_on_subset(s: dict, idx: np.ndarray) -> list[float]:
    """Run a single CPA pass over the given trace indices; return 256 scores."""
    from tools.data import SBOX

    traces = s["atk_traces"][idx]
    plaintexts = s["atk_plaintexts"][idx]
    byte = s["target_byte"]
    poi = s.get("poi_indices")
    if poi is not None:
        traces = traces[:, poi]

    sbox_lut = np.array(SBOX, dtype=np.uint8)
    pt_bytes = plaintexts[:, byte].astype(np.uint8)

    T = traces.astype(np.float64)
    T_c = T - T.mean(axis=0, keepdims=True)
    std_T = np.sqrt((T_c ** 2).sum(axis=0)) + 1e-12

    scores = np.zeros(256)
    for k in range(256):
        sbox_out = sbox_lut[pt_bytes ^ k]
        hw = np.array([bin(x).count("1") for x in sbox_out], dtype=np.float64)
        hw_c = hw - hw.mean()
        std_hw = np.sqrt((hw_c ** 2).sum()) + 1e-12
        corr = (hw_c @ T_c) / (std_hw * std_T)
        scores[k] = float(np.abs(corr).max())
    return scores.tolist()
