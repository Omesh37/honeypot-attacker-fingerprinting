#!/usr/bin/env python3
"""
Phase 10: Multi-Modality Disagreement Engine (disagreement.py)
Compares cluster assignments across:
  - Timing model
  - TTP model
  - Fused model
Calculates disagreement score (0, 1, 2) and diagnoses root cause explanations:
  - Automated bot with human operator takeover
  - Known actor experimenting with novel tools
  - Novel actor employing off-the-shelf automated scripts
  - Stealth evasion attempt (deliberate typing jitter)
"""

import json
from typing import Dict, Any, List, Optional
import pandas as pd

class DisagreementEngine:
    def __init__(self):
        pass

    def evaluate_disagreement(self, session_score: Dict[str, Any], session_raw: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Calculates disagreement between timing, ttp, and fused cluster assignments.
        Returns disagreement score, status badge, and forensic root-cause analysis.
        """
        c_time = session_score.get("timing_cluster")
        c_ttp = session_score.get("ttp_cluster")
        c_fused = session_score.get("fused_cluster")

        # Disagreement calculation
        # If all 3 match -> score 0
        # If 2 match -> score 1
        # If all 3 differ -> score 2
        unique_clusters = len({c_time, c_ttp, c_fused})
        if unique_clusters == 1:
            disagreement_score = 0
            badge = "CONGRUENT"
            level = "LOW"
        elif unique_clusters == 2:
            disagreement_score = 1
            badge = "MODERATE_DISAGREEMENT"
            level = "MEDIUM"
        else:
            disagreement_score = 2
            badge = "HIGH_DISAGREEMENT"
            level = "CRITICAL"

        # Forensic Root Cause Diagnosis
        explanation = self._diagnose_reason(session_score, session_raw, disagreement_score)

        return {
            "session_id": session_score.get("session_id"),
            "disagreement_score": disagreement_score,
            "badge": badge,
            "alert_level": level,
            "timing_cluster": c_time,
            "ttp_cluster": c_ttp,
            "fused_cluster": c_fused,
            "explanation": explanation
        }

    def _diagnose_reason(self, score: Dict[str, Any], raw: Optional[Dict[str, Any]], disagreement_score: int) -> str:
        bot_typing = score.get("bot_typing", 0)
        flight_med = score.get("flight_time_median", 0.0)
        checks = score.get("honeypot_checks", 0)
        canary = score.get("canary_triggered", 0)
        commands = raw.get("commands", []) if raw else []

        if disagreement_score == 0:
            return "High-confidence congruent classification: behavioral TTPs and typing cadence align perfectly with known attacker archetype."

        # Scenario 1: Bot with Human Takeover
        if score.get("timing_cluster") != score.get("ttp_cluster"):
            if bot_typing == 1 and any("cat /proc" in c or "ls -la" in c or "crontab" in c for c in commands):
                return "Root Cause: Hybrid Botnet-to-Human Handover. Automated dropper connected initially, followed by manual interactive reconnaissance by human operator."

        # Scenario 2: Evasion Specialist / Slow Bot
        if bot_typing == 0 and flight_med > 0.4 and any("wget" in c or "curl" in c for c in commands):
            return "Root Cause: Deliberate Throttle/Evasion. Automated downloader payloads observed, but paced with artificial inter-keystroke pauses to evade heuristic bot filters."

        # Scenario 3: Script Kiddie pasting advanced tool
        if score.get("timing_cluster") != score.get("fused_cluster") and any("chmod" in c and "./" in c for c in commands):
            return "Root Cause: Modality Shift (Tool Drift). Typing characteristics resemble human interactive novice, but executed high-impact canned exploit script via clipboard paste."

        # Scenario 4: Canary harvesting by known bot IP
        if canary == 1 and score.get("ttp_cluster") != score.get("fused_cluster"):
            return "Root Cause: Credential Exfiltration Pivot. General scanner deviated to target sensitive honey-tokens (~/.aws/credentials or passwords.txt)."

        if disagreement_score == 2:
            return "Root Cause: High Behavioral Discordance. Keystroke timing, command sequences, and overall fingerprint contradict each other. Likely novel adversary or polymorphic attack tooling."

        return "Root Cause: Modality Drift. Discrepancy observed between keystroke cadence and executed command sequence."

    def evaluate_batch(self, df_clustered: pd.DataFrame) -> pd.DataFrame:
        """Evaluates batch clustered sessions dataframe."""
        results = []
        for _, row in df_clustered.iterrows():
            item_score = {
                "session_id": row["session_id"],
                "timing_cluster": row.get("timing_cluster"),
                "ttp_cluster": row.get("ttp_cluster"),
                "fused_cluster": row.get("fused_cluster"),
                "bot_typing": 0,
                "flight_time_median": 0.2,
                "honeypot_checks": 0,
                "canary_triggered": 0
            }
            res = self.evaluate_disagreement(item_score)
            results.append(res)
        return pd.DataFrame(results)

if __name__ == "__main__":
    engine = DisagreementEngine()
    test_score = {
        "session_id": "sess_test_99",
        "timing_cluster": 0,
        "ttp_cluster": 2,
        "fused_cluster": 1,
        "bot_typing": 1,
        "flight_time_median": 0.01,
        "honeypot_checks": 3,
        "canary_triggered": 0
    }
    test_raw = {
        "commands": ["id", "uname -a", "cat /proc/cpuinfo", "ls -la /home"]
    }
    eval_out = engine.evaluate_disagreement(test_score, test_raw)
    print("[+] Disagreement Engine Evaluation:")
    print(json.dumps(eval_out, indent=2))
