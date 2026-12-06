#!/usr/bin/env python3
"""
Dynamic Honeypot Watermark Manager
Generates uniquely identifiable honeypot files per session or per honeypot instance,
enabling correlation when an attacker downloads or distributes stolen artifacts.
"""

import hashlib
import json
import secrets
from pathlib import Path
from typing import Dict, Optional

class WatermarkManager:
    def __init__(self, registry_path: str = "configs/watermark_registry.json"):
        self.registry_path = Path(registry_path)
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        self.registry: Dict[str, dict] = self._load()

    def _load(self) -> dict:
        if self.registry_path.exists():
            try:
                with open(self.registry_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _save(self):
        with open(self.registry_path, "w", encoding="utf-8") as f:
            json.dump(self.registry, f, indent=2)

    def generate_watermark_for_session(self, session_id: str, base_name: str = "backup") -> str:
        """
        Creates a unique filename and fingerprint embedded for this session.
        Example: backup_7f3a.zip
        """
        token = secrets.token_hex(2)
        unique_filename = f"{base_name}_{token}.zip"
        watermark_hash = hashlib.sha256(f"{session_id}:{token}".encode()).hexdigest()
        
        self.registry[unique_filename] = {
            "session_id": session_id,
            "token": token,
            "hash": watermark_hash
        }
        self._save()
        return unique_filename

    def check_file(self, filename_or_path: str) -> Optional[dict]:
        """Checks if a referenced filename matches a generated watermark."""
        name = Path(filename_or_path).name
        return self.registry.get(name)

if __name__ == "__main__":
    wm = WatermarkManager()
    sample_file = wm.generate_watermark_for_session("sess_demo_101", "db_dump")
    print(f"[+] Created watermark file: {sample_file}")
    res = wm.check_file(sample_file)
    print(f"[+] Registry check: {res}")
