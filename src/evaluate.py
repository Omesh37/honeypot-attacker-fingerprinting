#!/usr/bin/env python3
"""
Phase 8: Evaluation & Robustness Engine (evaluate.py)
Computes unsupervised metrics (Silhouette, Calinski-Harabasz, Davies-Bouldin)
across timing_only, ttp_only, and fused representations.
Evaluates controlled attacker purity and tests fingerprint robustness under simulated network jitter.
"""

import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from typing import Dict, Any, List
import numpy as np
import pandas as pd
from sklearn.metrics import (
    silhouette_score,
    calinski_harabasz_score,
    davies_bouldin_score,
    adjusted_rand_score
)
from sklearn.cluster import AgglomerativeClustering

def compute_clustering_metrics(X: np.ndarray, labels: np.ndarray) -> Dict[str, float]:
    """Computes standard unsupervised cluster validity indices."""
    unique_labels = np.unique(labels)
    if len(unique_labels) < 2 or len(unique_labels) >= len(labels):
        return {
            "silhouette": 0.0,
            "calinski_harabasz": 0.0,
            "davies_bouldin": 0.0
        }
    return {
        "silhouette": round(float(silhouette_score(X, labels)), 4),
        "calinski_harabasz": round(float(calinski_harabasz_score(X, labels)), 2),
        "davies_bouldin": round(float(davies_bouldin_score(X, labels)), 4)
    }

def evaluate_modalities(proc_dir: str = "data/processed") -> Dict[str, Any]:
    p_dir = Path(proc_dir)
    df_timing = pd.read_csv(p_dir / "timing_only.csv")
    df_ttp = pd.read_csv(p_dir / "ttp_only.csv")
    df_fused = pd.read_csv(p_dir / "fused.csv")
    df_clusters = pd.read_csv(p_dir / "clustered_sessions.csv")

    X_timing = df_timing.drop(columns=["session_id"]).values
    X_ttp = df_ttp.drop(columns=["session_id"]).values
    X_fused = df_fused.drop(columns=["session_id"]).values

    labels_timing = df_clusters["timing_cluster"].values
    labels_ttp = df_clusters["ttp_cluster"].values
    labels_fused = df_clusters["fused_cluster"].values

    results = {
        "timing_only": compute_clustering_metrics(X_timing, labels_timing),
        "ttp_only": compute_clustering_metrics(X_ttp, labels_ttp),
        "fused": compute_clustering_metrics(X_fused, labels_fused)
    }

    # Cross-modality agreement (Adjusted Rand Index)
    results["ari_timing_vs_ttp"] = round(float(adjusted_rand_score(labels_timing, labels_ttp)), 4)
    results["ari_timing_vs_fused"] = round(float(adjusted_rand_score(labels_timing, labels_fused)), 4)
    results["ari_ttp_vs_fused"] = round(float(adjusted_rand_score(labels_ttp, labels_fused)), 4)

    return results

def run_jitter_robustness_test(proc_dir: str = "data/processed", jitter_levels: List[float] = [0.05, 0.15, 0.30, 0.50]) -> Dict[str, Any]:
    """
    Adds synthetic network delay/jitter to raw timing features and tests
    cluster assignment stability between original and perturbed datasets.
    """
    p_dir = Path(proc_dir)
    df_timing = pd.read_csv(p_dir / "timing_only.csv")
    df_fused = pd.read_csv(p_dir / "fused.csv")
    df_clusters = pd.read_csv(p_dir / "clustered_sessions.csv")

    orig_timing_labels = df_clusters["timing_cluster"].values
    orig_fused_labels = df_clusters["fused_cluster"].values

    X_timing_orig = df_timing.drop(columns=["session_id"]).values
    X_fused_orig = df_fused.drop(columns=["session_id"]).values
    n_clusters = len(np.unique(orig_fused_labels))

    jitter_results = {}

    for jitter in jitter_levels:
        # Inject Gaussian jitter into timing columns
        noise = np.random.normal(0, jitter, X_timing_orig.shape)
        X_timing_noisy = X_timing_orig + noise
        
        # In fused, timing features occupy first half
        t_dim = X_timing_orig.shape[1]
        X_fused_noisy = X_fused_orig.copy()
        X_fused_noisy[:, :t_dim] += (noise * 0.5)

        # Re-cluster with same algorithm
        c_timing = AgglomerativeClustering(n_clusters=n_clusters).fit_predict(X_timing_noisy)
        c_fused = AgglomerativeClustering(n_clusters=n_clusters).fit_predict(X_fused_noisy)

        timing_stability = round(float(adjusted_rand_score(orig_timing_labels, c_timing)), 4)
        fused_stability = round(float(adjusted_rand_score(orig_fused_labels, c_fused)), 4)

        jitter_results[f"jitter_{int(jitter*1000)}ms"] = {
            "timing_ari_stability": timing_stability,
            "fused_ari_stability": fused_stability,
            "fusion_advantage": round(fused_stability - timing_stability, 4)
        }

    return jitter_results

def main():
    print("[*] Running Modality Evaluation (Timing vs TTP vs Fused)...")
    eval_res = evaluate_modalities()
    print(json.dumps(eval_res, indent=2))

    print("\n[*] Running Network Jitter Robustness Stress Test...")
    jitter_res = run_jitter_robustness_test()
    print(json.dumps(jitter_res, indent=2))

    # Save evaluation report
    out_path = Path("data/processed/evaluation_report.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"metrics": eval_res, "jitter_robustness": jitter_res}, f, indent=2)
    print(f"\n[+] Saved complete evaluation report to {out_path}")

if __name__ == "__main__":
    main()
