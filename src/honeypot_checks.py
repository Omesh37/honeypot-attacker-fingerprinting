#!/usr/bin/env python3
"""
Honeypot Checks, Evasion Detector & Deception Correlator (honeypot_checks.py)
Scans session activity for sandbox/honeypot detection techniques,
canary token triggers, and watermarked honey-file interactions.
"""

import json
import re
from pathlib import Path
from typing import Dict, List, Any

DEFAULT_CHECKS = [
    "cat /proc/cpuinfo",
    "uptime",
    "dmesg",
    "lscpu",
    "ls /proc",
    "cat /proc/mounts",
    "cat /proc/version",
    "nproc",
    "free",
    "ps aux",
    "top",
    "df -h",
    "lspci",
    "lsmod",
    "dmidecode",
    "systemd-detect-virt",
    "virt-what"
]

class HoneypotCheckAnalyzer:
    def __init__(self, config_path: str = "configs/honeypot_checks.json", watermark_path: str = "configs/watermark_registry.json"):
        self.checks = self._load_checks(config_path)
        self.watermarks = self._load_watermarks(watermark_path)

    def _load_checks(self, path: str) -> List[str]:
        p = Path(path)
        if p.exists():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    return json.load(f).get("honeypot_checks", DEFAULT_CHECKS)
            except Exception:
                pass
        return DEFAULT_CHECKS

    def _load_watermarks(self, path: str) -> Dict[str, Any]:
        p = Path(path)
        if p.exists():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def analyze_session(self, commands: List[str]) -> Dict[str, Any]:
        """
        Analyzes a session's commands for:
          - Evasion check commands
          - Canary token references
          - Stolen watermark references
        """
        detected_checks = []
        watermark_hits = []
        
        for cmd in commands:
            cmd_clean = cmd.strip().lower()
            for chk in self.checks:
                if chk.lower() in cmd_clean:
                    detected_checks.append(chk)
                    
            for wm_name, meta in self.watermarks.items():
                if wm_name.lower() in cmd_clean:
                    watermark_hits.append({
                        "filename": wm_name,
                        "origin_session": meta.get("session_id"),
                        "matched_command": cmd
                    })

        detected_checks = list(set(detected_checks))
        return {
            "checks_detected": detected_checks,
            "check_count": len(detected_checks),
            "evasion_awareness_score": min(1.0, len(detected_checks) / 4.0),
            "watermark_hits": watermark_hits,
            "watermark_detected": len(watermark_hits) > 0
        }

if __name__ == "__main__":
    analyzer = HoneypotCheckAnalyzer()
    sample_cmds = ["uname -a", "cat /proc/cpuinfo", "uptime", "cat /proc/mounts", "cat /etc/passwd"]
    res = analyzer.analyze_session(sample_cmds)
    print("[+] Honeypot Check Analysis Result:")
    print(json.dumps(res, indent=2))
