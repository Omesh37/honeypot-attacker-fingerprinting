from pathlib import Path
from src.parse_logs import parse_cowrie_json
MINE = {"127.0.0.1", "152.58.32.103"}   # your own test sessions
s = parse_cowrie_json(Path("export/log/cowrie.json"), Path("export/tty"))
for x in s:
    ip = x["src_ip"]
    tag = "MINE    " if ip in MINE else "EXTERNAL"
    masked = ".".join(ip.split(".")[:2]) + ".x.x"
    print(tag, masked, "login_ok:", x["login_success"], "cmds:", len(x["commands"]),
          "tty_packets:", len(x["tty_packets"]), "duration:", x["duration"])
