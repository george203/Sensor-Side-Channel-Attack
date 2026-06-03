"""SNR computation and POI selection."""

import numpy as np
from typing import Literal, Optional

from tools.data import get_session


def compute_snr(
    n_traces: Optional[int] = None,
) -> dict:
    """Compute Signal-to-Noise Ratio per trace sample using profiling data.

    SNR = Var_y(E[X|Y=y]) / E_y[Var(X|Y=y)]

    Args:
        n_traces: Use only the first n_traces profiling traces (None = all).
    """
    s = get_session()
    traces = s["prof_traces"]
    labels = s["prof_labels"]

    if n_traces is not None:
        traces = traces[:n_traces]
        labels = labels[:n_traces]

    unique_labels = np.unique(labels)
    n_samples = traces.shape[1]

    cond_means = np.zeros((len(unique_labels), n_samples), dtype=np.float64)
    cond_vars = np.zeros((len(unique_labels), n_samples), dtype=np.float64)

    for i, lbl in enumerate(unique_labels):
        mask = labels == lbl
        subset = traces[mask].astype(np.float64)
        cond_means[i] = subset.mean(axis=0)
        cond_vars[i] = subset.var(axis=0)

    signal_var = cond_means.var(axis=0)
    noise_var = cond_vars.mean(axis=0)

    with np.errstate(divide="ignore", invalid="ignore"):
        snr = np.where(noise_var > 0, signal_var / noise_var, 0.0)

    peak_idx = int(snr.argmax())
    return {
        "snr": snr.tolist(),
        "max_snr": float(snr[peak_idx]),
        "peak_sample_index": peak_idx,
        "n_samples": n_samples,
        "n_classes": int(len(unique_labels)),
        "n_traces_used": int(len(labels)),
    }


def select_poi(
    method: Literal["snr", "sost", "ttest"] = "snr",
    n_points: int = 20,
    n_traces: Optional[int] = None,
) -> dict:
    """Select Points of Interest from profiling traces.

    Args:
        method: POI selection criterion — 'snr', 'sost', or 'ttest'.
        n_points: Number of POI samples to select.
        n_traces: Limit profiling traces used for selection.

    Returns:
        JSON dict including selected indices and their scores.
        Also stores poi_indices in the session for downstream tools.
    """
    s = get_session()
    traces = s["prof_traces"]
    labels = s["prof_labels"]

    if n_traces is not None:
        traces = traces[:n_traces]
        labels = labels[:n_traces]

    if method == "snr":
        result = compute_snr(n_traces=n_traces)
        scores = np.array(result["snr"])

    elif method == "sost":
        # Sum of Squared T-statistics between all pairs of classes
        unique = np.unique(labels)
        n_samples = traces.shape[1]
        scores = np.zeros(n_samples)
        class_means = {}
        class_vars = {}
        class_counts = {}
        for lbl in unique:
            mask = labels == lbl
            subset = traces[mask].astype(np.float64)
            class_means[lbl] = subset.mean(axis=0)
            class_vars[lbl] = subset.var(axis=0)
            class_counts[lbl] = int(mask.sum())

        for i, a in enumerate(unique):
            for b in unique[i + 1 :]:
                na, nb = class_counts[a], class_counts[b]
                diff = class_means[a] - class_means[b]
                pooled_se = np.sqrt(class_vars[a] / na + class_vars[b] / nb + 1e-12)
                t = diff / pooled_se
                scores += t ** 2

    elif method == "ttest":
        # Welch t-test: split into two random halves (fixed vs. random split by label)
        unique = np.unique(labels)
        n_samples = traces.shape[1]
        # Group A: first half of classes, Group B: second half
        half = len(unique) // 2
        group_a_mask = np.isin(labels, unique[:half])
        group_b_mask = np.isin(labels, unique[half:])
        a = traces[group_a_mask].astype(np.float64)
        b = traces[group_b_mask].astype(np.float64)
        na, nb = len(a), len(b)
        mean_diff = a.mean(axis=0) - b.mean(axis=0)
        pooled_se = np.sqrt(a.var(axis=0) / na + b.var(axis=0) / nb + 1e-12)
        scores = np.abs(mean_diff / pooled_se)

    else:
        raise ValueError(f"Unknown method: {method!r}")

    top_indices = np.argsort(scores)[::-1][:n_points].tolist()
    s["poi_indices"] = top_indices

    return {
        "method": method,
        "n_points": n_points,
        "poi_indices": top_indices,
        "poi_scores": [float(scores[i]) for i in top_indices],
        "max_score": float(scores[np.array(top_indices)].max()),
    }


def select_mask_poi(n_points: int = 10) -> dict:
    """Select samples that leak the mask value for the current target byte.

    Uses SNR computed with HW(mask) as the label — identifies trace locations
    where the random mask value is visible in the power consumption. These POIs
    are needed for second-order CPA attacks against masked implementations.

    Returns:
        poi_indices, poi_scores, max_score — does NOT overwrite session poi_indices.
    """
    s = get_session()
    prof_traces = s["prof_traces"].astype(np.float64)
    prof_masks = s.get("prof_masks")
    if prof_masks is None:
        raise ValueError("prof_masks not in session; reload data with load_ascad")

    target_byte = s["target_byte"]
    raw_mask = prof_masks[:, target_byte].astype(np.uint8)

    # Use raw mask values (256 classes) for best discrimination
    unique_vals = np.unique(raw_mask)
    n_samples = prof_traces.shape[1]
    cond_means = np.zeros((len(unique_vals), n_samples))
    cond_vars = np.zeros((len(unique_vals), n_samples))
    for i, val in enumerate(unique_vals):
        idx = raw_mask == val
        subset = prof_traces[idx]
        cond_means[i] = subset.mean(axis=0)
        cond_vars[i] = subset.var(axis=0)

    signal_var = cond_means.var(axis=0)
    noise_var = cond_vars.mean(axis=0)
    with np.errstate(divide="ignore", invalid="ignore"):
        snr = np.where(noise_var > 0, signal_var / noise_var, 0.0)

    top_indices = np.argsort(snr)[::-1][:n_points].tolist()
    return {
        "poi_indices": top_indices,
        "poi_scores": [float(snr[i]) for i in top_indices],
        "max_score": float(snr[np.array(top_indices)].max()),
        "n_points": n_points,
        "note": "Use these with run_cpa_2nd as poi_mask argument",
    }
