#!/usr/bin/env python3
"""
Session Replay & Pipeline Demonstration Tool (replay_session.py)
Replays an attack session through the complete pipeline:
  Raw Events -> Keystrokes -> TTP Vector -> Scaled Fusion -> Clustering -> Anomaly Scoring -> Disagreement Check
Prints a forensic breakdown explaining why the session was flagged.
"""

import argparse
import json
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.parse_logs import parse_cowrie_json
from src.stream_score import StreamScorer
from src.disagreement import DisagreementEngine

def replay_session(session_id: str = None, json_path: str = "data/raw/cowrie.json"):
    raw_path = Path(json_path)
    tty_path = raw_path.parent / "tty"
    
    if not raw_path.exists():
        print(f"[-] Error: {raw_path} not found. Run scripts/generate_sample_logs.py first.")
        return

    sessions = parse_cowrie_json(raw_path, tty_path)
    if not sessions:
        print("[-] No sessions available to replay.")
        return

    target = None
    if session_id:
        target = next((s for s in sessions if s["session_id"] == session_id), None)
        if not target:
            print(f"[-] Session {session_id} not found in dataset. Replaying first available.")
            target = sessions[0]
    else:
        target = sessions[0]

    print("=" * 75)
    print(f"[*] REPLAYING ATTACK SESSION: {target['session_id']}")
    print(f"[*] Attacker IP:  {target['src_ip']}")
    print(f"[*] Total Duration: {target['duration']}s | Commands Count: {len(target['commands'])}")
    print(f"[*] TTY Keystroke Recording Available: {target['ttylog_available']}")
    print("=" * 75)

    print("\n[+] Stage 1: Simulating Inbound Command & Keystroke Stream:")
    for idx, cmd in enumerate(target["commands"]):
        time.sleep(0.1) # Smooth visual playback
        print(f"    [{idx+1:02d}] $ {cmd}")

    print("\n[+] Stage 2: Feature Extraction & Scaled Fusion:")
    scorer = StreamScorer()
    score_res = scorer.score_session(target)
    
    print(f"    - Median Keystroke Flight Time: {score_res['flight_time_median']:.3f}s")
    print(f"    - Pure Bot Batch Indicator:    {score_res['bot_typing']}")
    print(f"    - Anti-Honeypot Evasion Checks: {score_res['honeypot_checks']}")
    print(f"    - Canary Token Opened:         {score_res['canary_triggered']}")

    print("\n[+] Stage 3: Real-Time Clustering & Anomaly Scoring:")
    print(f"    - Assigned Fused Cluster:      {score_res['fused_cluster_label']}")
    print(f"    - Centroid Distance:           {score_res['centroid_distance']}")
    print(f"    - Isolation Forest Score:      {score_res['isolation_score']}")
    print(f"    - Threat Anomaly Status:       [{score_res['alert_level']}] {score_res['status']}")

    print("\n[+] Stage 4: Multi-Modality Disagreement Engine:")
    engine = DisagreementEngine()
    disagree_res = engine.evaluate_disagreement(score_res, target)
    print(f"    - Timing Model Assignment:    Cluster T-{disagree_res['timing_cluster']:02d}")
    print(f"    - TTP Model Assignment:       Cluster P-{disagree_res['ttp_cluster']:02d}")
    print(f"    - Fused Model Assignment:     Cluster F-{disagree_res['fused_cluster']:02d}")
    print(f"    - Disagreement Level:         [{disagree_res['badge']}] (Score: {disagree_res['disagreement_score']})")
    print(f"\n[+] FORENSIC ROOT-CAUSE DIAGNOSIS:")
    print(f"    >>> {disagree_res['explanation']}")
    print("=" * 75)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Replay Honeypot Attack Session")
    parser.add_argument("--session", type=str, help="Specific session ID to replay")
    args = parser.parse_args()
    replay_session(args.session)
