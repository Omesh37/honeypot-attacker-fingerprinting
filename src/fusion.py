#!/usr/bin/env python3
"""
Phase 6: Feature Fusion Module (fusion.py)
Separately normalizes keystroke timing features and command TTP features using RobustScaler.
Applies weighted fusion and generates timing_only.csv, ttp_only.csv, and fused.csv.
Saves fitted scalers for online stream scoring.
"""

import pickle
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from typing import Dict, List, Tuple, Any, Optional
import numpy as np
import pandas as pd
from sklearn.preprocessing import RobustScaler, StandardScaler

TIMING_FEATURE_COLS = [
    "flight_time_median",
    "flight_time_mean",
    "flight_time_std",
    "flight_time_iqr",
    "paste_ratio",
    "backspace_rate",
    "time_to_first_cmd",
    "learning_curve_ratio",
    "is_bot_typing"
]

TTP_FEATURE_COLS = [
    "total_commands",
    "unique_command_ratio",
    "download_count",
    "file_hash_count",
    "honeypot_check_count",
    "canary_triggered",
    "bot_to_human_handover",
    "ttp_discovery",
    "ttp_tool_transfer",
    "ttp_permission_change",
    "ttp_execution",
    "ttp_persistence",
    "ttp_cleanup",
    "ttp_honeypot_check"
]

class FeatureFusionPipeline:
    def __init__(self, timing_weight: float = 0.5, ttp_weight: float = 0.5):
        self.timing_weight = timing_weight
        self.ttp_weight = ttp_weight
        self.timing_scaler = RobustScaler()
        self.ttp_scaler = RobustScaler()
        self.fitted = False
        self.timing_cols = TIMING_FEATURE_COLS
        self.ttp_cols = TTP_FEATURE_COLS

    def fit_transform(self, df_timing: pd.DataFrame, df_ttp: pd.DataFrame) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
        """
        Fits scalers on timing and TTP dataframes, merges by session_id,
        and generates timing_only, ttp_only, and fused representations.
        """
        # Ensure session_id matches
        merged = pd.merge(df_timing, df_ttp, on="session_id", suffixes=("_timing", "_ttp"))
        session_ids = merged["session_id"].values
        
        # Select available columns
        t_cols = [c for c in self.timing_cols if c in merged.columns]
        p_cols = [c for c in self.ttp_cols if c in merged.columns]
        
        self.timing_cols = t_cols
        self.ttp_cols = p_cols

        # Extract matrices
        X_timing = merged[t_cols].fillna(0.0).values
        X_ttp = merged[p_cols].fillna(0.0).values

        # Separate normalization
        X_timing_scaled = self.timing_scaler.fit_transform(X_timing)
        X_ttp_scaled = self.ttp_scaler.fit_transform(X_ttp)
        self.fitted = True

        # Weighting
        X_timing_weighted = X_timing_scaled * self.timing_weight
        X_ttp_weighted = X_ttp_scaled * self.ttp_weight

        # Fused matrix concatenation
        X_fused = np.hstack([X_timing_weighted, X_ttp_weighted])

        # Convert back to dataframes
        df_timing_out = pd.DataFrame(X_timing_scaled, columns=[f"t_{c}" for c in t_cols])
        df_timing_out.insert(0, "session_id", session_ids)

        df_ttp_out = pd.DataFrame(X_ttp_scaled, columns=[f"p_{c}" for c in p_cols])
        df_ttp_out.insert(0, "session_id", session_ids)

        fused_cols = [f"t_{c}" for c in t_cols] + [f"p_{c}" for c in p_cols]
        df_fused_out = pd.DataFrame(X_fused, columns=fused_cols)
        df_fused_out.insert(0, "session_id", session_ids)

        return df_timing_out, df_ttp_out, df_fused_out

    def transform_single(self, timing_feat: Dict[str, Any], ttp_feat: Dict[str, Any]) -> Dict[str, np.ndarray]:
        """Transforms a single newly arrived session for online scoring."""
        if not self.fitted:
            raise RuntimeError("Pipeline must be fitted before transforming single sessions.")
            
        x_t = np.array([[timing_feat.get(c, 0.0) for c in self.timing_cols]], dtype=float)
        x_p = np.array([[ttp_feat.get(c, 0.0) for c in self.ttp_cols]], dtype=float)

        x_t_scaled = self.timing_scaler.transform(x_t)
        x_p_scaled = self.ttp_scaler.transform(x_p)

        x_fused = np.hstack([x_t_scaled * self.timing_weight, x_p_scaled * self.ttp_weight])

        return {
            "timing": x_t_scaled[0],
            "ttp": x_p_scaled[0],
            "fused": x_fused[0]
        }

    def save(self, filepath: str = "models/fusion_pipeline.pkl"):
        p = Path(filepath)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "timing_scaler": self.timing_scaler,
            "ttp_scaler": self.ttp_scaler,
            "timing_weight": self.timing_weight,
            "ttp_weight": self.ttp_weight,
            "timing_cols": self.timing_cols,
            "ttp_cols": self.ttp_cols,
            "fitted": self.fitted
        }
        with open(p, "wb") as f:
            pickle.dump(data, f)

    @staticmethod
    def load(filepath: str = "models/fusion_pipeline.pkl") -> 'FeatureFusionPipeline':
        with open(filepath, "rb") as f:
            data = pickle.load(f)
        obj = FeatureFusionPipeline(timing_weight=data["timing_weight"], ttp_weight=data["ttp_weight"])
        obj.timing_scaler = data["timing_scaler"]
        obj.ttp_scaler = data["ttp_scaler"]
        obj.timing_cols = data["timing_cols"]
        obj.ttp_cols = data["ttp_cols"]
        obj.fitted = data["fitted"]
        return obj

def run_fusion(proc_dir: str = "data/processed") -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    from src.parse_logs import parse_cowrie_json
    from src.keystroke_features import extract_all_keystroke_features
    from src.ttp_features import extract_all_ttp_features
    
    raw_dir = Path("data/raw")
    p_dir = Path(proc_dir)
    p_dir.mkdir(parents=True, exist_ok=True)
    
    print("[*] Loading raw sessions for feature extraction...")
    sessions = parse_cowrie_json(raw_dir / "cowrie.json", raw_dir / "tty")
    if not sessions:
        raise ValueError(f"No sessions found in {raw_dir / 'cowrie.json'}")
        
    print(f"[+] Extracting timing features from {len(sessions)} sessions...")
    df_timing_raw = extract_all_keystroke_features(sessions)
    
    print(f"[+] Extracting TTP features from {len(sessions)} sessions...")
    df_ttp_raw = extract_all_ttp_features(sessions)
    
    # Save raw features
    df_timing_raw.to_csv(p_dir / "timing_raw.csv", index=False)
    df_ttp_raw.to_csv(p_dir / "ttp_raw.csv", index=False)
    
    print("[*] Executing separate scaling and weighted fusion...")
    pipeline = FeatureFusionPipeline(timing_weight=0.5, ttp_weight=0.5)
    df_timing_only, df_ttp_only, df_fused = pipeline.fit_transform(df_timing_raw, df_ttp_raw)
    
    # Save processed representations
    df_timing_only.to_csv(p_dir / "timing_only.csv", index=False)
    df_ttp_only.to_csv(p_dir / "ttp_only.csv", index=False)
    df_fused.to_csv(p_dir / "fused.csv", index=False)
    
    # Save pipeline object
    pipeline.save("models/fusion_pipeline.pkl")
    print(f"[+] Feature fusion complete. Generated:")
    print(f"    - {p_dir / 'timing_only.csv'} ({df_timing_only.shape})")
    print(f"    - {p_dir / 'ttp_only.csv'} ({df_ttp_only.shape})")
    print(f"    - {p_dir / 'fused.csv'} ({df_fused.shape})")
    print(f"[+] Saved pipeline model to models/fusion_pipeline.pkl")
    
    return df_timing_only, df_ttp_only, df_fused

if __name__ == "__main__":
    run_fusion()
