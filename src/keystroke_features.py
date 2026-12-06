#!/usr/bin/env python3
"""
Phase 4: Keystroke & Timing Feature Extraction (keystroke_features.py)
Computes inter-keystroke intervals (flight time), medians, percentiles,
paste indicators, backspace rates, time-to-first-command, and learning curves.
"""

from typing import Dict, List, Any, Optional
import numpy as np
import pandas as pd

def extract_keystroke_features_single(session: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extracts keystroke dynamics from a single session dictionary.
    Handles sessions with and without TTY log recordings.
    """
    sess_id = session.get("session_id", "unknown")
    tty_packets = session.get("tty_packets", [])
    duration = float(session.get("duration", 0.0))
    commands = session.get("commands", [])
    
    # Defaults for pure bot / no-keystroke sessions
    features = {
        "session_id": sess_id,
        "keystroke_count": 0,
        "flight_time_mean": 0.0,
        "flight_time_median": 0.0,
        "flight_time_std": 0.0,
        "flight_time_p25": 0.0,
        "flight_time_p75": 0.0,
        "flight_time_iqr": 0.0,
        "paste_events_count": 0,
        "paste_ratio": 0.0,
        "backspace_count": 0,
        "backspace_rate": 0.0,
        "time_to_first_cmd": 0.0,
        "learning_curve_ratio": 1.0,
        "is_bot_typing": 1,
        "typing_duration": 0.0
    }
    
    # Calculate time to first command
    cmd_ts = session.get("command_timestamps", [])
    start_ts = session.get("start_time")
    if cmd_ts and start_ts:
        try:
            from datetime import datetime
            t0 = datetime.fromisoformat(start_ts.replace("Z", "+00:00")).timestamp()
            t1 = datetime.fromisoformat(cmd_ts[0].replace("Z", "+00:00")).timestamp()
            features["time_to_first_cmd"] = max(0.0, t1 - t0)
        except Exception:
            pass

    if not tty_packets:
        # Check command pacing as fallback for command-level flight time
        if len(cmd_ts) >= 2:
            try:
                from datetime import datetime
                ts_list = [datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp() for t in cmd_ts]
                gaps = np.diff(ts_list)
                gaps = gaps[gaps >= 0]
                if len(gaps) > 0:
                    features["flight_time_median"] = float(np.median(gaps))
                    features["flight_time_mean"] = float(np.mean(gaps))
            except Exception:
                pass
        return features

    # Process TTY packets
    timestamps = []
    backspace_count = 0
    paste_events = 0
    char_count = 0
    
    for pkt in tty_packets:
        rel_ts = pkt.get("timestamp_rel", 0.0)
        data = pkt.get("data", "")
        pkt_len = pkt.get("length", len(data))
        char_count += pkt_len
        
        # Check for backspace / delete (\x08, \x7f, ^H)
        backspace_count += data.count("\x08") + data.count("\x7f") + data.count("\b")
        
        # Check for pasted chunks: packet with > 12 chars arriving in single read
        if pkt_len > 12:
            paste_events += 1
            
        timestamps.append(rel_ts)

    features["keystroke_count"] = char_count
    features["backspace_count"] = backspace_count
    features["paste_events_count"] = paste_events
    
    if len(commands) > 0:
        features["paste_ratio"] = min(1.0, paste_events / len(commands))
    if char_count > 0:
        features["backspace_rate"] = backspace_count / max(1, char_count)
        
    if len(timestamps) >= 2:
        gaps = np.diff(timestamps)
        # Filter negative or absurdly high pauses (> 120s between keys usually idle)
        valid_gaps = gaps[(gaps >= 0.001) & (gaps <= 120.0)]
        
        if len(valid_gaps) > 0:
            p25 = float(np.percentile(valid_gaps, 25))
            p75 = float(np.percentile(valid_gaps, 75))
            med = float(np.median(valid_gaps))
            mean = float(np.mean(valid_gaps))
            std = float(np.std(valid_gaps))
            
            features["flight_time_mean"] = round(mean, 4)
            features["flight_time_median"] = round(med, 4)
            features["flight_time_std"] = round(std, 4)
            features["flight_time_p25"] = round(p25, 4)
            features["flight_time_p75"] = round(p75, 4)
            features["flight_time_iqr"] = round(p75 - p25, 4)
            features["typing_duration"] = round(float(timestamps[-1] - timestamps[0]), 2)
            
            # Learning curve: comparison of median speed in first half vs second half
            half = len(valid_gaps) // 2
            if half > 0:
                first_half_med = float(np.median(valid_gaps[:half]))
                second_half_med = float(np.median(valid_gaps[half:]))
                if second_half_med > 0:
                    features["learning_curve_ratio"] = round(first_half_med / second_half_med, 3)

            # Bot indicator: If median flight time is near zero (< 20ms) or zero variance
            if med < 0.035 and std < 0.05:
                features["is_bot_typing"] = 1
            else:
                features["is_bot_typing"] = 0
                
            # If time_to_first_cmd was 0, estimate from first packet
            if features["time_to_first_cmd"] == 0.0:
                features["time_to_first_cmd"] = round(timestamps[0], 2)
        else:
            features["is_bot_typing"] = 1
    else:
        features["is_bot_typing"] = 1

    return features

def extract_all_keystroke_features(sessions: List[Dict[str, Any]]) -> pd.DataFrame:
    """Extracts keystroke feature matrix from list of sessions."""
    rows = [extract_keystroke_features_single(s) for s in sessions]
    return pd.DataFrame(rows)

if __name__ == "__main__":
    from src.parse_logs import parse_cowrie_json
    from pathlib import Path
    
    raw_dir = Path("data/raw")
    if (raw_dir / "cowrie.json").exists():
        sessions = parse_cowrie_json(raw_dir / "cowrie.json", raw_dir / "tty")
        df_keys = extract_all_keystroke_features(sessions)
        print(f"[+] Extracted keystroke features for {len(df_keys)} sessions.")
        print(df_keys.head())
