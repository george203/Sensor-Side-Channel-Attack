"""Manual (non-agent) CPA baseline — ground-truth key recovery for comparison."""

import argparse
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

# Ensure repo root is on path when run directly
sys.path.insert(0, str(Path(__file__).parent.parent))

from tools.data import SBOX, load_ascad
from tools.analysis import compute_snr, select_poi
from tools.attacks import run_cpa
from tools.eval import compute_guessing_entropy


def main() -> None:
    parser = argparse.ArgumentParser(description="Manual CPA baseline against ASCAD")
    parser.add_argument("h5_path", help="Path to ASCAD .h5 file")
    parser.add_argument("--n-prof", type=int, default=45000)
    parser.add_argument("--n-atk", type=int, default=5000)
    parser.add_argument("--target-byte", type=int, default=2)
    parser.add_argument("--model", default="hw_sbox", choices=["hw_sbox", "id_sbox", "hd"])
    parser.add_argument("--n-poi", type=int, default=0, help="POI samples (0 = all)")
    parser.add_argument("--plot", action="store_true")
    args = parser.parse_args()

    print(f"[+] Loading ASCAD: {args.h5_path}")
    summary = load_ascad(
        path=args.h5_path,
        n_profiling=args.n_prof,
        n_attack=args.n_atk,
        target_byte=args.target_byte,
    )
    print(f"    {summary}")

    if args.n_poi > 0:
        print(f"[+] Selecting {args.n_poi} POIs via SNR")
        poi_result = select_poi(method="snr", n_points=args.n_poi)
        print(f"    Best POI score: {poi_result['max_score']:.4f}")

    print(f"[+] Running CPA (model={args.model})")
    cpa = run_cpa(leakage_model=args.model, use_poi=args.n_poi > 0)
    true_key = summary["true_key_byte"]
    print(f"    Best guess : {cpa['best_guess']} ({cpa['best_guess_hex']})")
    print(f"    True key   : {true_key} ({hex(true_key)})")
    print(f"    Top-5      : {cpa['top5_hex']}")
    print(f"    Max |corr| : {cpa['max_correlation']:.4f}")

    ge_result = compute_guessing_entropy(scores=cpa["scores"])
    print(f"    Rank       : {ge_result['rank']}  (recovered={ge_result['key_recovered']})")

    if not ge_result["key_recovered"]:
        print("[!] Key NOT recovered in single experiment — running GE curve")
        ge_curve = compute_guessing_entropy(max_traces=args.n_atk)
        print(f"    Final GE   : {ge_curve['final_rank']:.2f}")

        if args.plot:
            plt.figure(figsize=(8, 4))
            plt.plot(ge_curve["trace_counts"], ge_curve["ge_curve"])
            plt.axhline(1, color="green", linestyle="--", label="GE=1")
            plt.xlabel("Attack traces")
            plt.ylabel("Guessing Entropy")
            plt.title(f"CPA GE curve — byte {args.target_byte}, model {args.model}")
            plt.legend()
            plt.tight_layout()
            plt.savefig("baseline/ge_curve.png", dpi=150)
            print("    Saved baseline/ge_curve.png")
    else:
        print("[+] Key recovered!")

    if args.plot and ge_result["key_recovered"]:
        snr_result = compute_snr()
        plt.figure(figsize=(10, 3))
        plt.plot(snr_result["snr"])
        plt.xlabel("Sample index")
        plt.ylabel("SNR")
        plt.title(f"SNR — byte {args.target_byte}")
        plt.tight_layout()
        plt.savefig("baseline/snr.png", dpi=150)
        print("    Saved baseline/snr.png")


if __name__ == "__main__":
    main()
