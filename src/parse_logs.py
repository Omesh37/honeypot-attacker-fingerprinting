#!/usr/bin/env python3
"""
Phase 3: Log Parsing Module (parse_logs.py)
Reads cowrie.json line-by-line and decodes binary Cowrie ttylog files.
Aggregates events per session and generates data/processed/sessions.csv.
"""

import json
import os
import struct
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional
import pandas as pd

# Real Cowrie ttylog format (see cowrie/core/ttylog.py): every record has a
# 24-byte header struct "<iLiiLL" = (op, tty, length, direction, sec, usec),
# followed by `length` bytes of data.
REAL_TTY_STRUCT = "<iLiiLL"
REAL_TTY_SIZE = struct.calcsize(REAL_TTY_STRUCT)
OP_OPEN, OP_CLOSE, OP_WRITE, OP_EXEC = 1, 2, 3, 4
TYPE_INPUT, TYPE_OUTPUT, TYPE_INTERACT = 1, 2, 3


def _is_real_cowrie_ttylog(raw: bytes) -> bool:
    """Real Cowrie logs start with an OP_OPEN record (op=1, tty=0, len=0)."""
    if len(raw) < REAL_TTY_SIZE:
        return False
    op, tty, length, direction, _sec, _usec = struct.unpack(REAL_TTY_STRUCT, raw[:REAL_TTY_SIZE])
    return op == OP_OPEN and tty == 0 and length == 0 and direction == 0


def _decode_real_cowrie_ttylog(raw: bytes) -> List[Dict[str, Any]]:
    """
    Decode a genuine Cowrie ttylog. Only attacker INPUT records (keystrokes)
    are kept, because OUTPUT records are the honeypot echoing text back and
    would pollute the timing features. Times are relative to the OP_OPEN record.
    """
    entries: List[Dict[str, Any]] = []
    pos, t_open = 0, None
    while pos + REAL_TTY_SIZE <= len(raw):
        op, _tty, length, direction, sec, usec = struct.unpack(
            REAL_TTY_STRUCT, raw[pos:pos + REAL_TTY_SIZE])
        pos += REAL_TTY_SIZE
        abs_t = sec + usec / 1_000_000.0
        if op == OP_OPEN:
            t_open = abs_t
            continue
        data = raw[pos:pos + length]
        pos += length
        if op == OP_WRITE and direction == TYPE_INPUT:
            if t_open is None:
                t_open = abs_t
            entries.append({
                "sec": sec, "usec": usec,
                "timestamp_rel": abs_t - t_open,
                "length": length,
                "data": data.decode("utf-8", errors="replace"),
                "direction": "input",
            })
    return entries


def _decode_legacy_ttylog(raw: bytes) -> List[Dict[str, Any]]:
    """Format written by scripts/generate_sample_logs.py: '<III' (len, sec, usec) + data."""
    entries: List[Dict[str, Any]] = []
    pos = 0
    while pos + 12 <= len(raw):
        length, sec, usec = struct.unpack("<III", raw[pos:pos + 12])
        pos += 12
        data = raw[pos:pos + length]
        pos += length
        entries.append({
            "sec": sec, "usec": usec,
            "timestamp_rel": sec + (usec / 1_000_000.0),
            "length": length,
            "data": data.decode("utf-8", errors="replace"),
        })
    return entries


def decode_ttylog(ttylog_path: Path) -> List[Dict[str, Any]]:
    """
    Decode a ttylog file. Auto-detects the genuine Cowrie format (24-byte
    header) versus the simplified synthetic format (12-byte header).
    """
    if not ttylog_path.exists() or ttylog_path.stat().st_size == 0:
        return []
    raw = ttylog_path.read_bytes()
    if _is_real_cowrie_ttylog(raw):
        return _decode_real_cowrie_ttylog(raw)
    return _decode_legacy_ttylog(raw)


def parse_cowrie_json(json_path: Path, tty_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """
    Parses cowrie.json line-by-line, grouping events by session ID.
    Merges TTY log keystrokes when tty_dir is provided.
    """
    sessions: Dict[str, Dict[str, Any]] = {}

    if not json_path.exists():
        print(f"[-] Warning: {json_path} does not exist.")
        return []

    with open(json_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            
            sess_id = ev.get("session")
            if not sess_id:
                continue
                
            if sess_id not in sessions:
                sessions[sess_id] = {
                    "session_id": sess_id,
                    "src_ip": ev.get("src_ip", "unknown"),
                    "start_time": ev.get("timestamp"),
                    "end_time": ev.get("timestamp"),
                    "duration": 0.0,
                    "usernames": [],
                    "passwords": [],
                    "login_success": False,
                    "commands": [],
                    "command_timestamps": [],
                    "download_urls": [],
                    "file_hashes": [],
                    "events_count": 0,
                    "ttylog_available": False,
                    "ttylog_name": None,
                    "tty_packets": []
                }
            
            s = sessions[sess_id]
            s["events_count"] += 1
            ts = ev.get("timestamp")
            if ts:
                s["end_time"] = ts
                
            event_id = ev.get("eventid", "")
            
            # Login events
            if "login.success" in event_id:
                s["login_success"] = True
                if ev.get("username"): s["usernames"].append(ev.get("username"))
                if ev.get("password"): s["passwords"].append(ev.get("password"))
            elif "login.failed" in event_id:
                if ev.get("username"): s["usernames"].append(ev.get("username"))
                if ev.get("password"): s["passwords"].append(ev.get("password"))
                
            # Command events
            elif "command.input" in event_id:
                cmd = ev.get("input", "").strip()
                if cmd:
                    s["commands"].append(cmd)
                    s["command_timestamps"].append(ts)
                    
            # File download events
            elif "file_download" in event_id:
                if ev.get("url"): s["download_urls"].append(ev.get("url"))
                if ev.get("shasum"): s["file_hashes"].append(ev.get("shasum"))
                elif ev.get("sha256"): s["file_hashes"].append(ev.get("sha256"))
                
            # Real Cowrie announces the TTY file name here
            elif "log.closed" in event_id:
                if ev.get("ttylog"):
                    s["ttylog_name"] = os.path.basename(ev.get("ttylog"))

            # Session closed
            elif "session.closed" in event_id:
                dur = ev.get("duration")
                if dur is not None:
                    s["duration"] = float(dur)

    # Attach TTY recordings if tty_dir is supplied
    for sess_id, s in sessions.items():
        # Compute duration fallback if missing
        if s["duration"] <= 0 and s["start_time"] and s["end_time"]:
            try:
                t0 = datetime.fromisoformat(s["start_time"].replace("Z", "+00:00"))
                t1 = datetime.fromisoformat(s["end_time"].replace("Z", "+00:00"))
                s["duration"] = max(0.0, (t1 - t0).total_seconds())
            except Exception:
                pass
                
        if tty_dir:
            # Real Cowrie: file name comes from the cowrie.log.closed event.
            # Synthetic data: file is named after the session id.
            tty_file = tty_dir / (s.get("ttylog_name") or sess_id)
            if not tty_file.exists():
                tty_file = tty_dir / sess_id
            if tty_file.exists():
                s["tty_packets"] = decode_ttylog(tty_file)
                s["ttylog_available"] = len(s["tty_packets"]) > 0

    return list(sessions.values())

def sessions_to_dataframe(sessions: List[Dict[str, Any]]) -> pd.DataFrame:
    """Converts structured session objects into tabular sessions.csv."""
    rows = []
    for s in sessions:
        rows.append({
            "session_id": s["session_id"],
            "src_ip": s["src_ip"],
            "start_time": s["start_time"],
            "end_time": s["end_time"],
            "duration": s["duration"],
            "login_success": int(s["login_success"]),
            "username": s["usernames"][0] if s["usernames"] else "",
            "commands_count": len(s["commands"]),
            "commands": " ; ".join(s["commands"]),
            "download_count": len(s["download_urls"]),
            "downloads": " ; ".join(s["download_urls"]),
            "file_hashes": " ; ".join(s["file_hashes"]),
            "ttylog_available": int(s["ttylog_available"]),
            "keystrokes_recorded": sum(p.get("length", 1) for p in s.get("tty_packets", []))
        })
    return pd.DataFrame(rows)

def main():
    raw_dir = Path("data/raw")
    proc_dir = Path("data/processed")
    proc_dir.mkdir(parents=True, exist_ok=True)
    
    json_path = raw_dir / "cowrie.json"
    tty_dir = raw_dir / "tty"
    
    print(f"[*] Parsing logs from {json_path}...")
    sessions = parse_cowrie_json(json_path, tty_dir)
    print(f"[+] Extracted {len(sessions)} sessions.")
    
    df = sessions_to_dataframe(sessions)
    out_csv = proc_dir / "sessions.csv"
    df.to_csv(out_csv, index=False)
    print(f"[+] Saved sessions summary to {out_csv} ({len(df)} rows)")

if __name__ == "__main__":
    main()