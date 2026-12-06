#!/usr/bin/env python3
"""
Phase 7: Hierarchical Clustering Module (cluster.py)
Performs Agglomerative Hierarchical Clustering (Ward/Complete linkage) on:
  - timing_only
  - ttp_only
  - fused
Generates dendrograms and derives readable behavioral labels
(e.g., "Cluster C-01: Automated Miner (Fast/Batch Dropper)").
"""

import json
import pickle
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from typing import Dict, List, Tuple, Any, Optional
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.cluster.hierarchy import dendrogram, linkage, fcluster
from sklearn.cluster import AgglomerativeClustering

class HoneypotClusterer:
    def __init__(self, n_clusters: int = 4, linkage_method: str = "ward"):
        self.n_clusters = n_clusters
        self.linkage_method = linkage_method
        self.models: Dict[str, Any] = {}
        self.linkage_matrices: Dict[str, np.ndarray] = {}
        self.centroids: Dict[str, Dict[int, np.ndarray]] = {}
        self.cluster_labels_summary: Dict[str, Dict[int, str]] = {}

    def fit_modality(self, df_modality: pd.DataFrame, modality_name: str) -> pd.DataFrame:
        """
        Fits hierarchical clustering for a specific feature set (timing, ttp, or fused).
        Computes cluster labels, centroids, and semantic descriptions.
        """
        session_ids = df_modality["session_id"].values
        feature_cols = [c for c in df_modality.columns if c != "session_id"]
        X = df_modality[feature_cols].values

        # 1. Compute Scipy linkage matrix for dendrogram representation
        Z = linkage(X, method=self.linkage_method)
        self.linkage_matrices[modality_name] = Z

        # 2. Sklearn AgglomerativeClustering
        model = AgglomerativeClustering(n_clusters=self.n_clusters, linkage=self.linkage_method)
        cluster_assignments = model.fit_predict(X)
        self.models[modality_name] = {
            "model": model,
            "feature_cols": feature_cols,
            "linkage": Z
        }

        # 3. Compute cluster centroids
        centroids = {}
        for c_id in range(self.n_clusters):
            mask = (cluster_assignments == c_id)
            if np.sum(mask) > 0:
                centroids[c_id] = np.mean(X[mask], axis=0)
            else:
                centroids[c_id] = np.zeros(X.shape[1])
        self.centroids[modality_name] = centroids

        # 4. Generate readable label heuristic
        labels_map = self._generate_readable_labels(df_modality, cluster_assignments, modality_name)
        self.cluster_labels_summary[modality_name] = labels_map

        # Build output dataframe
        df_out = pd.DataFrame({
            "session_id": session_ids,
            f"{modality_name}_cluster": cluster_assignments,
            f"{modality_name}_label": [labels_map[c] for c in cluster_assignments]
        })
        return df_out

    def _generate_readable_labels(self, df: pd.DataFrame, clusters: np.ndarray, modality: str) -> Dict[int, str]:
        """Derives semantic archetype names based on characteristic feature means."""
        labels = {}
        cols = [c for c in df.columns if c != "session_id"]
        
        for c_id in range(self.n_clusters):
            mask = (clusters == c_id)
            count = int(np.sum(mask))
            if count == 0:
                labels[c_id] = f"Cluster {c_id}: Empty"
                continue

            sub_mean = df.loc[mask, cols].mean()
            
            if modality == "timing":
                # Check bot typing, paste ratio, flight time
                is_bot = sub_mean.get("t_is_bot_typing", 0.0)
                paste = sub_mean.get("t_paste_ratio", 0.0)
                median_flight = sub_mean.get("t_flight_time_median", 0.0)
                if is_bot > 0.5:
                    labels[c_id] = f"Cluster T-{c_id:02d}: Automated Bot (Batch/Zero-Flight)"
                elif paste > 0.4:
                    labels[c_id] = f"Cluster T-{c_id:02d}: Script Kiddie (Paste-Heavy Burst)"
                elif median_flight > 0:
                    labels[c_id] = f"Cluster T-{c_id:02d}: Human Operator (Interactive/Deliberate)"
                else:
                    labels[c_id] = f"Cluster T-{c_id:02d}: Mixed Keystroke Profile"

            elif modality == "ttp":
                # Check downloads, execution, canary, honeypot checks
                canary = sub_mean.get("p_canary_triggered", 0.0)
                checks = sub_mean.get("p_honeypot_check_count", 0.0)
                downloads = sub_mean.get("p_download_count", 0.0)
                handover = sub_mean.get("p_bot_to_human_handover", 0.0)

                if canary > 0.3:
                    labels[c_id] = f"Cluster P-{c_id:02d}: Credential Harvester (Canary Triggered)"
                elif handover > 0.3:
                    labels[c_id] = f"Cluster P-{c_id:02d}: Bot-to-Human Handover Vector"
                elif checks > 0.5:
                    labels[c_id] = f"Cluster P-{c_id:02d}: Reconnaissance & Evasion Sandbox Prober"
                elif downloads > 0.2:
                    labels[c_id] = f"Cluster P-{c_id:02d}: Tool Transfer & Malware Dropper"
                else:
                    labels[c_id] = f"Cluster P-{c_id:02d}: General Interactive Shell Exploration"

            else: # Fused
                bot = sub_mean.get("t_is_bot_typing", 0.0)
                canary = sub_mean.get("p_canary_triggered", 0.0)
                checks = sub_mean.get("p_honeypot_check_count", 0.0)
                downloads = sub_mean.get("p_download_count", 0.0)
                paste = sub_mean.get("t_paste_ratio", 0.0)

                if canary > 0.25:
                    labels[c_id] = f"Cluster F-{c_id:02d}: Credential Harvester (Canary Target)"
                elif bot > 0.4 and downloads > 0.2:
                    labels[c_id] = f"Cluster F-{c_id:02d}: Automated Botnet Dropper (Wget/Curl)"
                elif paste > 0.3:
                    labels[c_id] = f"Cluster F-{c_id:02d}: Script Kiddie (Pasted Exploit Chains)"
                elif checks > 0.3:
                    labels[c_id] = f"Cluster F-{c_id:02d}: Human Recon & Anti-Honeypot Evasion"
                else:
                    labels[c_id] = f"Cluster F-{c_id:02d}: Standard Interactive Attacker"

        return labels

    def plot_dendrogram(self, modality_name: str, output_path: Optional[str] = None):
        """Draws hierarchical clustering dendrogram."""
        if modality_name not in self.linkage_matrices:
            return
        Z = self.linkage_matrices[modality_name]
        plt.figure(figsize=(10, 5))
        plt.title(f"Hierarchical Clustering Dendrogram ({modality_name.upper()} Features)")
        plt.xlabel("Session Index")
        plt.ylabel("Ward Distance Cut-Off")
        dendrogram(Z, truncate_mode="lastp", p=20, leaf_rotation=45., leaf_font_size=9., show_contracted=True)
        plt.tight_layout()
        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            plt.savefig(output_path, dpi=150)
            plt.close()
        else:
            plt.show()

    def save(self, filepath: str = "models/clusterer.pkl"):
        p = Path(filepath)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "n_clusters": self.n_clusters,
            "linkage_method": self.linkage_method,
            "models": self.models,
            "linkage_matrices": self.linkage_matrices,
            "centroids": self.centroids,
            "cluster_labels_summary": self.cluster_labels_summary
        }
        with open(p, "wb") as f:
            pickle.dump(data, f)

    @staticmethod
    def load(filepath: str = "models/clusterer.pkl") -> 'HoneypotClusterer':
        with open(filepath, "rb") as f:
            data = pickle.load(f)
        obj = HoneypotClusterer(n_clusters=data["n_clusters"], linkage_method=data["linkage_method"])
        obj.models = data["models"]
        obj.linkage_matrices = data["linkage_matrices"]
        obj.centroids = data["centroids"]
        obj.cluster_labels_summary = data["cluster_labels_summary"]
        return obj

def run_clustering(proc_dir: str = "data/processed", n_clusters: int = 4) -> pd.DataFrame:
    p_dir = Path(proc_dir)
    df_timing = pd.read_csv(p_dir / "timing_only.csv")
    df_ttp = pd.read_csv(p_dir / "ttp_only.csv")
    df_fused = pd.read_csv(p_dir / "fused.csv")

    clusterer = HoneypotClusterer(n_clusters=n_clusters)

    print("[*] Running Hierarchical Clustering on timing_only...")
    res_timing = clusterer.fit_modality(df_timing, "timing")
    clusterer.plot_dendrogram("timing", "models/dendrogram_timing.png")

    print("[*] Running Hierarchical Clustering on ttp_only...")
    res_ttp = clusterer.fit_modality(df_ttp, "ttp")
    clusterer.plot_dendrogram("ttp", "models/dendrogram_ttp.png")

    print("[*] Running Hierarchical Clustering on fused representation...")
    res_fused = clusterer.fit_modality(df_fused, "fused")
    clusterer.plot_dendrogram("fused", "models/dendrogram_fused.png")

    # Merge all assignments
    merged = pd.merge(res_timing, res_ttp, on="session_id")
    merged = pd.merge(merged, res_fused, on="session_id")

    # Add raw session info if available
    if (p_dir / "sessions.csv").exists():
        sess_df = pd.read_csv(p_dir / "sessions.csv")
        merged = pd.merge(sess_df[["session_id", "src_ip", "duration", "commands_count", "download_count"]], merged, on="session_id")

    out_csv = p_dir / "clustered_sessions.csv"
    merged.to_csv(out_csv, index=False)
    clusterer.save("models/clusterer.pkl")

    print(f"[+] Clustering complete. Results saved to {out_csv}")
    print("[+] Discovered Cluster Labels:")
    for mod, lbls in clusterer.cluster_labels_summary.items():
        print(f"  [{mod.upper()}]:")
        for cid, lbl in lbls.items():
            print(f"    - {lbl}")

    return merged

if __name__ == "__main__":
    run_clustering()
