#!/usr/bin/env python3
"""
Deploy Canary Tokens and Fake Credentials
Generates convincing fake credentials in Cowrie's honeyfs to detect credential harvesting.
"""

import json
import os
import secrets
from pathlib import Path

def create_canaries(honeyfs_root: str = "honeyfs"):
    base_path = Path(honeyfs_root)
    base_path.mkdir(parents=True, exist_ok=True)
    
    # 1. Fake AWS Credentials
    aws_dir = base_path / "root" / ".aws"
    aws_dir.mkdir(parents=True, exist_ok=True)
    aws_key_id = f"AKIA{secrets.token_hex(8).upper()}"
    aws_secret = secrets.token_urlsafe(32)
    aws_content = f"""[default]
aws_access_key_id = {aws_key_id}
aws_secret_access_key = {aws_secret}
region = us-east-1
"""
    (aws_dir / "credentials").write_text(aws_content, encoding="utf-8")
    
    # 2. Fake Password File
    passwords_file = base_path / "root" / "passwords.txt"
    pw_content = f"""# Internal Database Admin Passwords - DO NOT COMMIT
prod-postgres-main: admin / P@ssw0rd_{secrets.token_hex(4)}!
corp-vpn-backup: ops_user / Secr3t_{secrets.token_hex(4)}#
redis-master: auth_token={secrets.token_hex(16)}
"""
    passwords_file.write_text(pw_content, encoding="utf-8")
    
    # 3. Fake API Token / Env
    env_file = base_path / "var" / "www" / ".env"
    env_file.parent.mkdir(parents=True, exist_ok=True)
    env_content = f"""APP_ENV=production
APP_SECRET=base64:{secrets.token_urlsafe(24)}
DB_HOST=10.0.4.15
DB_PASSWORD=Pr0d_DB_{secrets.token_hex(4)}
CANARY_TOKEN=canary_token_http://canarytokens.org/generate?token={secrets.token_hex(8)}
"""
    env_file.write_text(env_content, encoding="utf-8")
    
    # Manifest for tracking
    manifest = {
        "aws_access_key_id": aws_key_id,
        "canary_files": [
            str(aws_dir / "credentials"),
            str(passwords_file),
            str(env_file)
        ],
        "created_at": "2026-09-23T00:00:00Z"
    }
    
    manifest_path = Path("configs") / "active_canaries.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        
    print(f"[+] Successfully deployed canary files into {honeyfs_root}")
    print(f"[+] Tracking manifest saved to {manifest_path}")

if __name__ == "__main__":
    create_canaries()
