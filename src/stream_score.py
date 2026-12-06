#!/usr/bin/env python3
"""
Phase 9: Real-Time Stream Scoring Engine (stream_score.py)
Monitors cowrie.json for session-close events or processes on-demand session events.
Extracts keystroke and TTP features, applies saved fusion scaling,
computes distance to cluster centroids, IsolationForest anomaly scores,
and classifies sessions into:
  - Known Profile (Normal)
  - Borderline Drift (Suspicious)
  - Novel Attack Pattern (High Anomaly)
"""

import argparse
import json
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from typing import Dict, Any, Optional
import numpy as np
from sklearn.ensemble import IsolationForest

from src.keystroke_features import extract_keystroke_features_single
from src.ttp_features import extract_ttp_features_single
from src.fusion import FeatureFusionPipeline
from src.cluster import HoneypotClusterer

class StreamScorer:
    def __init__(
        self,
        fusion_model_path: str = "models/fusion_pipeline.pkl",
        clusterer_model_path: str = "models/clusterer.pkl",
        anomaly_threshold_high: float = 2.5,
        anomaly_threshold_med: float = 1.6
    ):
        self.pipeline_path = Path(fusion_model_path)
        self.clusterer_path = Path(clusterer_model_path)
        self.anomaly_high = anomaly_threshold_high
        self.anomaly_med = anomaly_threshold_med

        self.pipeline: Optional[FeatureFusionPipeline] = None
        self.clusterer: Optional[HoneypotClusterer] = None
        self.iso_forest: Optional[IsolationForest] = None
        
        self._load_models()

    def _load_models(self):
        if self.pipeline_path.exists():
            self.pipeline = FeatureFusionPipeline.load(str(self.pipeline_path))
        if self.clusterer_path.exists():
            self.clusterer = HoneypotClusterer.load(str(self.clusterer_path))
            # Fit an Isolation Forest on existing training data if available
            try:
                import pandas as pd
                df_fused = pd.read_csv("data/processed/fused.csv")
                X = df_fused.drop(columns=["session_id"]).values
                self.iso_forest = IsolationForest(contamination=0.1, random_state=42).fit(X)
            except Exception:
                pass

    def score_session(self, session: Dict[str, Any]) -> Dict[str, Any]:
        """
        Takes a raw session dictionary (with commands and tty packets),
        extracts features, normalizes, finds nearest cluster, and calculates anomaly score.
        """
        if not self.pipeline or not self.clusterer:
            self._load_models()
            if not self.pipeline or not self.clusterer:
                raise RuntimeError("Models not yet trained. Run fusion.py and cluster.py first.")

        sess_id = session.get("session_id", "unknown")
        
        # 1. Feature Extraction
        t_feat = extract_keystroke_features_single(session)
        p_feat = extract_ttp_features_single(session)

        # 2. Scaling & Fusion
        scaled_vectors = self.pipeline.transform_single(t_feat, p_feat)
        x_fused = scaled_vectors["fused"]
        x_timing = scaled_vectors["timing"]
        x_ttp = scaled_vectors["ttp"]

        # 3. Find Nearest Cluster in Fused space
        fused_centroids = self.clusterer.centroids.get("fused", {})
        min_dist = float("inf")
        nearest_cluster = 0

        for c_id, centroid in fused_centroids.items():
            dist = float(np.linalg.norm(x_fused - centroid))
            if dist < min_dist:
                min_dist = dist
                nearest_cluster = c_id

        # 4. Nearest clusters in separate spaces
        timing_centroids = self.clusterer.centroids.get("timing", {})
        timing_cluster = min(timing_centroids.keys(), key=lambda c: np.linalg.norm(x_timing - timing_centroids[c]))

        ttp_centroids = self.clusterer.centroids.get("ttp", {})
        ttp_cluster = min(ttp_centroids.keys(), key=lambda c: np.linalg.norm(x_ttp - ttp_centroids[c]))

        # 5. Isolation Forest Score
        iso_score = 0.5
        if self.iso_forest:
            # decision_function: lower means more abnormal
            raw_score = float(self.iso_forest.decision_function([x_fused])[0])
            iso_score = round(max(0.0, min(1.0, 0.5 - raw_score)), 3)

        # 6. Anomaly classification
        dist_score = round(min_dist, 3)
        if dist_score > self.anomaly_high or iso_score > 0.8:
            status = "Novel Attack Pattern"
            alert_level = "HIGH"
        elif dist_score > self.anomaly_med or iso_score > 0.6:
            status = "Borderline Drift"
            alert_level = "MEDIUM"
        else:
            status = "Known Profile"
            alert_level = "LOW"

        fused_label = self.clusterer.cluster_labels_summary.get("fused", {}).get(nearest_cluster, f"Cluster F-{nearest_cluster}")

        return {
            "session_id": sess_id,
            "src_ip": session.get("src_ip", "unknown"),
            "fused_cluster": nearest_cluster,
            "fused_cluster_label": fused_label,
            "timing_cluster": timing_cluster,
            "ttp_cluster": ttp_cluster,
            "centroid_distance": dist_score,
            "isolation_score": iso_score,
            "status": status,
            "alert_level": alert_level,
            "commands_count": len(session.get("commands", [])),
            "canary_triggered": p_feat.get("canary_triggered", 0),
            "honeypot_checks": p_feat.get("honeypot_check_count", 0),
            "bot_typing": t_feat.get("is_bot_typing", 0),
            "flight_time_median": t_feat.get("flight_time_median", 0.0),
            "timestamp": session.get("end_time") or time.strftime("%Y-%m-%dT%H:%M:%SZ")
        }

    def watch_cowrie_json(self, json_path: str = "data/raw/cowrie.json", poll_interval: float = 2.0):
        """Watches live cowrie.json for session.closed events."""
        p = Path(json_path)
        print(f"[*] Starting live session monitor on {p}...")
        
        last_pos = p.stat().st_size if p.exists() else 0
        from src.parse_logs import decode_ttylog
        
        while True:
            if not p.exists():
                time.sleep(poll_interval)
                continue

            current_size = p.stat().st_size
            if current_size > last_pos:
                with open(p, "r", encoding="utf-8") as f:
                    f.seek(last_pos)
                    lines = f.readlines()
                    last_pos = f.tell()

                for line in lines:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except Exception:
                        continue

                    if "session.closed" in ev.get("eventid", ""):
                        sess_id = ev.get("session")
                        print(f"\n[!] Detected closed session: {sess_id}. Scoring...")
                        # Parse this session
                        from src.parse_logs import parse_cowrie_json
                        sessions = parse_cowrie_json(p, Path("data/raw/tty"))
                        sess = next((s for s in sessions if s["session_id"] == sess_id), None)
                        if sess:
                            result = self.score_session(sess)
                            print(json.dumps(result, indent=2))
            time.sleep(poll_interval)

def test_stream_scorer():
    scorer = StreamScorer()
    from src.parse_logs import parse_cowrie_json
    raw_dir = Path("data/raw")
    if (raw_dir / "cowrie.json").exists():
        sessions = parse_cowrie_json(raw_dir / "cowrie.json", raw_dir / "tty")
        if sessions:
            sample = sessions[0]
            score_res = scorer.score_session(sample)
            print("[+] Live Stream Scoring Sample Result:")
            print(json.dumps(score_res, indent=2))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Honeypot Real-Time Stream Scorer")
    parser.add_argument("--test", action="store_true", help="Score sample session and exit")
    parser.add_argument("--watch", action="store_true", help="Watch cowrie.json continuously")
    args = parser.parse_args()

    if args.watch:
        scorer = StreamScorer()
        scorer.watch_cowrie_json()
    else:
        test_stream_scorer()
