"""CPA and template attacks against AES."""

import numpy as np
from typing import Literal, Optional

from tools.data import SBOX, get_session


def _hw(x: np.ndarray) -> np.ndarray:
    """Hamming weight via lookup table."""
    lut = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint8)
    return lut[x]


def _build_hypotheses(
    plaintexts: np.ndarray,
    target_byte: int,
    leakage_model: str,
) -> np.ndarray:
    """Return hypothesis matrix H of shape (256, n_traces)."""
    sbox_lut = np.array(SBOX, dtype=np.uint8)
    pt_bytes = plaintexts[:, target_byte].astype(np.uint8)  # (n_traces,)

    H = np.zeros((256, len(pt_bytes)), dtype=np.float32)
    for k in range(256):
        sbox_out = sbox_lut[pt_bytes ^ k]
        if leakage_model == "hw_sbox":
            H[k] = _hw(sbox_out)
        elif leakage_model == "id_sbox":
            H[k] = sbox_out.astype(np.float32)
        elif leakage_model == "hd":
            sbox_in = pt_bytes ^ k
            H[k] = _hw(sbox_out ^ sbox_in)
        else:
            raise ValueError(f"Unknown leakage model: {leakage_model!r}")
    return H


def run_cpa(
    n_attack: Optional[int] = None,
    target_byte: Optional[int] = None,
    leakage_model: Literal["hw_sbox", "id_sbox", "hd"] = "hw_sbox",
    use_poi: bool = True,
) -> dict:
    """Correlation Power Analysis attack.

    Args:
        n_attack: Number of attack traces to use (None = all loaded).
        target_byte: Target AES key byte (None = use session default).
        leakage_model: Leakage hypothesis model.
        use_poi: If True and poi_indices are set in session, restrict to those samples.

    Returns:
        best_guess, scores for all 256 candidates, top-5 list, and max correlation.
    """
    s = get_session()
    traces = s["atk_traces"]
    plaintexts = s["atk_plaintexts"]
    byte = target_byte if target_byte is not None else s["target_byte"]

    if n_attack is not None:
        traces = traces[:n_attack]
        plaintexts = plaintexts[:n_attack]

    poi = s.get("poi_indices") if use_poi else None
    if poi is not None:
        traces = traces[:, poi]

    n_traces, n_samples = traces.shape
    H = _build_hypotheses(plaintexts, byte, leakage_model)  # (256, n_traces)

    # Vectorised Pearson correlation: corr[k, s] = corr(H[k], traces[:, s])
    T = traces.astype(np.float64)
    Hf = H.astype(np.float64)
    T_c = T - T.mean(axis=0, keepdims=True)  # (n_traces, n_samples)
    H_c = Hf - Hf.mean(axis=1, keepdims=True)  # (256, n_traces)

    cov = H_c @ T_c  # (256, n_samples)
    std_H = np.sqrt((H_c ** 2).sum(axis=1, keepdims=True))  # (256, 1)
    std_T = np.sqrt((T_c ** 2).sum(axis=0, keepdims=True))  # (1, n_samples)
    corr = cov / (std_H * std_T + 1e-12)  # (256, n_samples)

    abs_corr = np.abs(corr)
    # Key score = max |correlation| across all samples
    scores = abs_corr.max(axis=1)  # (256,)
    best_guess = int(scores.argmax())
    top5 = sorted(range(256), key=lambda k: scores[k], reverse=True)[:5]

    return {
        "best_guess": best_guess,
        "best_guess_hex": hex(best_guess),
        "scores": scores.tolist(),
        "max_correlation": float(scores[best_guess]),
        "top5_guesses": top5,
        "top5_hex": [hex(k) for k in top5],
        "leakage_model": leakage_model,
        "n_traces": n_traces,
        "n_samples": n_samples,
        "poi_used": poi is not None,
    }


def run_cpa_2nd(
    poi_mask: list[int],
    n_attack: Optional[int] = None,
    target_byte: Optional[int] = None,
) -> dict:
    """Second-order Correlation Power Analysis against first-order Boolean masking.

    For each mask sample s_m in poi_mask, computes the 2nd-order combined signal:
      z[i, s] = (trace[i, s_m] - mean) * (trace[i, s] - mean)  for all 700 target samples s

    Then runs CPA over all 700 target samples and takes the maximum correlation per
    key candidate.  No poi_target needed — the tool finds the best target sample automatically.

    Args:
        poi_mask: Sample indices where the mask value leaks (from select_mask_poi).
        n_attack: Number of attack traces (None = all).
        target_byte: Override session target byte.
    """
    s = get_session()
    traces = s["atk_traces"].astype(np.float64)
    plaintexts = s["atk_plaintexts"]
    byte = target_byte if target_byte is not None else s["target_byte"]

    if n_attack is not None:
        traces = traces[:n_attack]
        plaintexts = plaintexts[:n_attack]

    t_c = traces - traces.mean(axis=0)  # (n, 700)
    H = _build_hypotheses(plaintexts, byte, "hw_sbox").astype(np.float64)
    H_c = H - H.mean(axis=1, keepdims=True)   # (256, n)
    H_norm = np.linalg.norm(H_c, axis=1)       # (256,)

    # For each mask POI, compute 2nd-order CPA over all target samples, keep best
    scores = np.zeros(256)
    best_target_sample = -1
    for s_m in poi_mask:
        z = t_c[:, s_m:s_m + 1] * t_c   # (n, 700)
        z_c = z - z.mean(axis=0)
        z_norms = np.linalg.norm(z_c, axis=0) + 1e-12  # (700,)
        num = H_c @ z_c                  # (256, 700)
        corr = np.abs(num) / (H_norm[:, None] * z_norms[None, :])  # (256, 700)
        candidate_scores = corr.max(axis=1)  # (256,)
        if candidate_scores.max() > scores.max():
            scores = candidate_scores
            best_target_sample = int(corr[int(candidate_scores.argmax())].argmax())

    best_guess = int(scores.argmax())
    top5 = sorted(range(256), key=lambda k: scores[k], reverse=True)[:5]

    return {
        "best_guess": best_guess,
        "best_guess_hex": hex(best_guess),
        "scores": scores.tolist(),
        "max_correlation": float(scores[best_guess]),
        "top5_guesses": top5,
        "top5_hex": [hex(k) for k in top5],
        "leakage_model": "hw_sbox_2nd_order",
        "n_traces": int(len(traces)),
        "n_poi_mask": int(len(poi_mask)),
        "best_target_sample": best_target_sample,
    }


def run_template(
    n_poi: int = 20,
    poi_indices: Optional[list[int]] = None,
    n_attack: Optional[int] = None,
    target_byte: Optional[int] = None,
) -> dict:
    """Template attack (multivariate Gaussian).

    Profiling phase builds per-class Gaussian templates over POI samples.
    Attack phase accumulates log-likelihoods for each of the 256 key hypotheses.

    Args:
        n_poi: Number of POIs to use if poi_indices not provided (taken from session or SNR).
        poi_indices: Explicit POI sample indices. Overrides session poi_indices.
        n_attack: Number of attack traces (None = all).
        target_byte: Target byte (None = session default).
    """
    from tools.analysis import compute_snr, select_poi

    s = get_session()
    prof_traces = s["prof_traces"]
    prof_labels = s["prof_labels"]
    atk_traces = s["atk_traces"]
    atk_plaintexts = s["atk_plaintexts"]
    byte = target_byte if target_byte is not None else s["target_byte"]

    # Resolve POIs
    if poi_indices is not None:
        poi = np.array(poi_indices, dtype=int)
    elif s.get("poi_indices") is not None:
        poi = np.array(s["poi_indices"], dtype=int)
    else:
        poi_result = select_poi(method="snr", n_points=n_poi)
        poi = np.array(poi_result["poi_indices"], dtype=int)

    prof_sub = prof_traces[:, poi].astype(np.float64)
    atk_sub = atk_traces[:n_attack, poi].astype(np.float64) if n_attack else atk_traces[:, poi].astype(np.float64)
    atk_pt = atk_plaintexts[:n_attack] if n_attack else atk_plaintexts

    # Build templates: one Gaussian per SBox output class (0-255)
    sbox_lut = np.array(SBOX, dtype=np.uint8)
    unique_classes = np.unique(prof_labels)
    templates: dict[int, dict] = {}
    for c in unique_classes:
        mask = prof_labels == c
        subset = prof_sub[mask]
        mu = subset.mean(axis=0)
        cov = np.cov(subset.T) if subset.shape[0] > 1 else np.eye(len(poi))
        templates[int(c)] = {"mean": mu, "cov": cov}

    # Pooled covariance for regularisation (avoids per-class inversion failures)
    pooled_cov = sum(t["cov"] for t in templates.values()) / len(templates)
    pooled_cov += np.eye(len(poi)) * 1e-4  # ridge
    cov_inv = np.linalg.inv(pooled_cov)

    # Precompute log-likelihood contributions for each class
    # log P(t | class c) = -0.5 * (t - mu_c)^T Cov^{-1} (t - mu_c)
    def log_likelihood(trace: np.ndarray, mu: np.ndarray) -> float:
        d = trace - mu
        return float(-0.5 * d @ cov_inv @ d)

    # Attack: accumulate log-likelihoods over attack traces
    scores = np.zeros(256)
    pt_bytes = atk_pt[:, byte].astype(np.uint8)
    for i, trace in enumerate(atk_sub):
        for k in range(256):
            cls = int(sbox_lut[pt_bytes[i] ^ k])
            if cls in templates:
                scores[k] += log_likelihood(trace, templates[cls]["mean"])

    best_guess = int(scores.argmax())
    top5 = sorted(range(256), key=lambda k: scores[k], reverse=True)[:5]

    return {
        "best_guess": best_guess,
        "best_guess_hex": hex(best_guess),
        "scores": scores.tolist(),
        "top5_guesses": top5,
        "top5_hex": [hex(k) for k in top5],
        "n_poi": int(len(poi)),
        "poi_indices": poi.tolist(),
        "n_attack": int(len(atk_sub)),
        "n_classes_profiled": len(unique_classes),
    }
