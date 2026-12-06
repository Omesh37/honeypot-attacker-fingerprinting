#!/usr/bin/env python3
"""
Phase 5: Command (TTP) Feature Extraction (ttp_features.py)
Maps honeypot shell commands into MITRE ATT&CK tactical categories,
computes category frequencies, honeypot-checks, canary access,
and detects bot-to-human handover shifts.
"""

import json
import re
from pathlib import Path
from typing import Dict, List, Any, Optional
import numpy as np
import pandas as pd

DEFAULT_CATEGORIES = {
    "Discovery": [
        "whoami", "id", "uname", "ls", "ps", "top", "free", "df", "hostname", "netstat",
        "ss", "ip", "ifconfig", "arp", "route", "cat /etc/issue", "cat /etc/passwd",
        "cat /etc/shadow", "cat /proc/cpuinfo", "lscpu", "uptime", "w", "last"
    ],
    "Tool Transfer": [
        "wget", "curl", "tftp", "ftp", "scp", "rsync", "nc", "ncat", "netcat", "socat"
    ],
    "Permission Change": [
        "chmod", "chown", "chgrp", "setfacl", "umask"
    ],
    "Execution": [
        "./", "sh", "bash", "zsh", "python", "python3", "perl", "ruby", "nohup", "eval"
    ],
    "Persistence": [
        "crontab", ".bashrc", ".profile", ".bash_profile", "systemctl enable",
        "/etc/cron", "authorized_keys", "/etc/rc.local"
    ],
    "Cleanup": [
        "rm", "history -c", "shred", "truncate", "killall", "pkill", "rmdir"
    ],
    "Honeypot-check": [
        "cat /proc/cpuinfo", "uptime", "dmesg", "lscpu", "ls /proc", "cat /proc/mounts",
        "nproc", "free", "systemd-detect-virt", "virt-what", "dmidecode", "lspci"
    ]
}

DEFAULT_CANARY_TRIGGERS = [
    ".aws/credentials", "passwords.txt", "backup_keys.pem", "id_rsa", "database.env",
    "secret_token.txt", ".docker/config.json", "canarytokens"
]

def load_categories(config_path: str = "configs/honeypot_checks.json") -> Dict[str, List[str]]:
    cfg = Path(config_path)
    if cfg.exists():
        try:
            with open(cfg, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data.get("command_categories", DEFAULT_CATEGORIES)
        except Exception:
            pass
    return DEFAULT_CATEGORIES

def classify_command(cmd: str, categories: Dict[str, List[str]]) -> List[str]:
    """Matches a command string against category keywords."""
    cmd_lower = cmd.lower()
    matched = []
    for cat, keywords in categories.items():
        for kw in keywords:
            # Word boundary or substring matching
            if re.search(r'\b' + re.escape(kw) + r'\b', cmd_lower) or kw in cmd_lower:
                matched.append(cat)
                break
    return matched if matched else ["Other"]

def detect_bot_to_human_handover(session: Dict[str, Any]) -> int:
    """
    Detects if a session starts with automated/instant commands and later
    transitions into interactive human typing.
    Criteria:
      1. First 2-3 commands executed with zero/sub-second flight times.
      2. Followed by a pause > 10s.
      3. Subsequent commands typed with human flight times (median > 100ms).
    """
    tty_packets = session.get("tty_packets", [])
    if len(tty_packets) < 5:
        return 0
        
    timestamps = [p.get("timestamp_rel", 0.0) for p in tty_packets]
    if len(timestamps) < 10:
        return 0
        
    gaps = np.diff(timestamps)
    # Check if there is an idle handover gap between 10s and 120s
    handover_gaps = [i for i, g in enumerate(gaps) if 10.0 <= g <= 180.0]
    if not handover_gaps:
        return 0
        
    split_idx = handover_gaps[0]
    first_half = gaps[:split_idx]
    second_half = gaps[split_idx+1:]
    
    if len(first_half) >= 2 and len(second_half) >= 5:
        first_med = np.median(first_half)
        second_med = np.median(second_half)
        # Shift from automated machine speed to human typing
        if first_med < 0.05 and second_med > 0.12:
            return 1
            
    return 0

def extract_ttp_features_single(session: Dict[str, Any], categories: Optional[Dict[str, List[str]]] = None) -> Dict[str, Any]:
    """Extracts TTP behavioral vector for a single session."""
    if categories is None:
        categories = load_categories()
        
    sess_id = session.get("session_id", "unknown")
    commands = session.get("commands", [])
    downloads = session.get("download_urls", [])
    hashes = session.get("file_hashes", [])
    
    cat_counts = {f"ttp_{cat.lower().replace(' ', '_').replace('-', '_')}": 0 for cat in categories.keys()}
    cat_counts["ttp_other"] = 0
    
    canary_triggered = 0
    honeypot_check_count = 0
    
    for cmd in commands:
        cmd_cats = classify_command(cmd, categories)
        for c in cmd_cats:
            k = f"ttp_{c.lower().replace(' ', '_').replace('-', '_')}"
            if k in cat_counts:
                cat_counts[k] += 1
            else:
                cat_counts["ttp_other"] += 1
                
        # Honeypot checks count
        if "Honeypot-check" in cmd_cats:
            honeypot_check_count += 1
            
        # Check canary access
        cmd_low = cmd.lower()
        for c_file in DEFAULT_CANARY_TRIGGERS:
            if c_file.lower() in cmd_low:
                canary_triggered = 1
                break

    unique_cmds = len(set(commands))
    total_cmds = len(commands)
    handover_flag = detect_bot_to_human_handover(session)
    
    features = {
        "session_id": sess_id,
        "total_commands": total_cmds,
        "unique_commands": unique_cmds,
        "unique_command_ratio": round(unique_cmds / max(1, total_cmds), 3),
        "download_count": len(downloads),
        "file_hash_count": len(hashes),
        "honeypot_check_count": honeypot_check_count,
        "canary_triggered": canary_triggered,
        "bot_to_human_handover": handover_flag
    }
    
    # Merge category frequencies
    features.update(cat_counts)
    return features

def extract_all_ttp_features(sessions: List[Dict[str, Any]]) -> pd.DataFrame:
    """Extracts TTP feature matrix from all sessions."""
    categories = load_categories()
    rows = [extract_ttp_features_single(s, categories) for s in sessions]
    return pd.DataFrame(rows)

if __name__ == "__main__":
    from src.parse_logs import parse_cowrie_json
    raw_dir = Path("data/raw")
    if (raw_dir / "cowrie.json").exists():
        sessions = parse_cowrie_json(raw_dir / "cowrie.json", raw_dir / "tty")
        df_ttp = extract_all_ttp_features(sessions)
        print(f"[+] Extracted TTP features for {len(df_ttp)} sessions.")
        print(df_ttp.head())
