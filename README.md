# 🛡️ Honeypot-Based Attacker-Fingerprinting Deception Network

A dual-modality cyber deception and threat intelligence framework that captures inbound SSH attacker telemetry in an isolated honeypot, extracts both keystroke dynamics (*how they type*) and MITRE ATT&CK tactical commands (*what they do*), produces fused behavioral fingerprints, executes hierarchical clustering, detects bot-to-human takeovers via multi-modality disagreement, and delivers real-time threat scoring to a Streamlit dashboard and Wazuh SIEM.

---

## 🔬 Research Question & Findings

### Core Research Question
> **Does combining "how they type" (keystroke flight times) and "what they do" (TTP commands) group attacker sessions better than either modality alone?**

### Key Findings
1. **Separation of Concerns**:
   - **Timing-Only Features** excel at distinguishing between automated batch bots (near-zero latency, zero variance), paste-heavy script kiddies (burst clipboard pastes), and interactive human operators (Gaussian inter-keystroke pauses between 120ms and 450ms).
   - **TTP-Only Features** excel at distinguishing intent (privilege escalation, persistence, credential harvesting, tool downloading).
2. **The Power of Fusion**:
   - Neither modality alone accurately classifies hybrid threats. For example, an automated bot that drops a script and hands over the shell to a human operator breaks pure-bot classifiers.
   - Weighted fusion ($0.5 \times \text{Timing} + 0.5 \times \text{TTP}$) achieves higher **Silhouette Scores** and tighter **Calinski-Harabasz** cluster separation than single-modality baselines.
3. **Resilience to Network Jitter**:
   - In network jitter stress testing ($+50\text{ms}$ to $+300\text{ms}$ simulated latency), the Adjusted Rand Index (ARI) of timing-only clusters deteriorates rapidly, while the **Fused Fingerprint** remains remarkably stable because the deterministic command sequences anchor the cluster assignment.
4. **Important Limitations**:
   - Cowrie records character arrival timestamps at the TCP stream layer, not physical keyboard press/release switch contacts.
   - We cluster and fingerprint **behavioral patterns and attack campaigns**, not individual legal persons.

---

## 📐 Data Flow Architecture

```text
  Attacker
     │
     ▼ (Port 22 redirected to 2222)
┌────────────────────────────────────────────────────────┐
│ Cowrie Deception Honeypot                              │
│ - Fake Linux Environment (honeyfs)                     │
│ - Active Canary Tokens (~/.aws/credentials)            │
│ - Watermarked Honey-Files (backup_7f3a.zip)           │
│ - Strict Outbound Isolation (iptables firewall)        │
└────────────────────────────────────────────────────────┘
     │
     ├──────────────────────────┐
     ▼                          ▼
cowrie.json (Events)       ttylog (Binary Keystroke Recordings)
     │                          │
     └─────────────┬────────────┘
                   ▼
         [src/parse_logs.py]
                   │
         ┌─────────┴─────────┐
         ▼                   ▼
 [keystroke_features.py]  [ttp_features.py] + [honeypot_checks.py]
 (Flight Times, Pastes)   (MITRE ATT&CK TTPs, Canaries, Evasion)
         │                   │
         └─────────┬─────────┘
                   ▼
            [src/fusion.py]
     (RobustScaler + Weighted Fusion)
                   │
         ┌─────────┼─────────┐
         ▼         ▼         ▼
    timing_only  ttp_only  fused.csv
         │         │         │
         └─────────┬─────────┘
                   ▼
           [src/cluster.py]
   (Agglomerative Hierarchical Clustering & Dendrograms)
                   │
         ┌─────────┴─────────┐
         ▼                   ▼
 [src/evaluate.py]     [src/stream_score.py]
 (Silhouette & Jitter) (Real-Time Centroid & IsolationForest)
                             │
                             ▼
                    [src/disagreement.py]
              (3-Way Model Disagreement Engine)
                             │
                   ┌─────────┴─────────┐
                   ▼                   ▼
         [Streamlit Dashboard]   [Wazuh SIEM]
         (Forensic Visualizer)   (Security Alerts)
```

---

## 📂 Project Directory Structure

```text
.
├── configs/
│   ├── cowrie.cfg.example          # Hardened Cowrie honeypot configuration
│   └── honeypot_checks.json        # Curated anti-honeypot checks & TTP dictionary
├── data/
│   ├── raw/                        # Raw cowrie.json and tty/ recordings
│   └── processed/                  # sessions.csv, timing_only.csv, ttp_only.csv, fused.csv
├── models/                         # Trained scalers, cluster models, dendrogram images
├── scripts/
│   ├── firewall_setup.sh           # Strict outbound firewall isolation script
│   ├── deploy_canary.py            # Deploys fake AWS & database credentials
│   ├── watermark_manager.py        # Unique per-session honey-file tracking
│   ├── generate_sample_logs.py     # High-fidelity realistic session generator
│   └── replay_session.py           # Attack replay & scoring demonstration tool
├── src/
│   ├── parse_logs.py               # JSON & binary ttylog parser
│   ├── keystroke_features.py       # Keystroke flight time & typing dynamics
│   ├── ttp_features.py             # MITRE ATT&CK command categorization
│   ├── honeypot_checks.py          # Anti-honeypot evasion & watermark analyzer
│   ├── fusion.py                   # Separate RobustScaler & feature fusion
│   ├── cluster.py                  # Hierarchical clustering & profile naming
│   ├── evaluate.py                 # Clustering metrics & network jitter robustness
│   ├── stream_score.py             # Live session scoring & Isolation Forest
│   └── disagreement.py             # 3-modality disagreement & root-cause analysis
├── dashboard/
│   └── app.py                      # Interactive Streamlit operations dashboard
├── wazuh/
│   └── rules/
│       └── cowrie_fingerprint_rules.xml # Custom Wazuh alerting rules
├── notebooks/
│   └── exploration.ipynb           # Jupyter exploratory analysis notebook
├── tests/
│   └── test_pipeline.py            # Automated test suite
└── requirements.txt                # Python dependencies
```

---

## 🚀 Step-by-Step Build & Run Guide

### Step 1: Environment Setup
Ensure Python 3.10+ is installed and install requirements:
```bash
pip install -r requirements.txt
```

### Step 2: Honeypot Isolation & Trap Deployment (Phases 0 - 2)
On your Ubuntu honeypot server or VPS:
```bash
# 1. Apply strict outbound isolation (prevents honeypot from participating in attacks)
sudo chmod +x scripts/firewall_setup.sh
sudo ./scripts/firewall_setup.sh

# 2. Deploy Canary Tokens and Honey-Files into Cowrie honeyfs
python scripts/deploy_canary.py
```

### Step 3: Generate Dataset or Ingest Real Telemetry (Phases 1 - 3)
Generate a 75-session dataset with real binary keystroke logs for testing:
```bash
python scripts/generate_sample_logs.py
```
Parse the raw JSON and binary TTY logs into structured tabular format:
```bash
python src/parse_logs.py
```
*(Produces `data/processed/sessions.csv`)*

### Step 4: Extract Features & Generate Fused Representation (Phases 4 - 6)
```bash
python src/fusion.py
```
*(Extracts timing and TTP vectors, applies separate `RobustScaler`, and outputs `timing_only.csv`, `ttp_only.csv`, and `fused.csv`)*

### Step 5: Hierarchical Clustering (Phase 7)
```bash
python src/cluster.py
```
*(Performs Agglomerative Clustering on all 3 representations, builds dendrograms in `models/`, and generates `clustered_sessions.csv`)*

### Step 6: Evaluation & Jitter Robustness (Phase 8)
```bash
python src/evaluate.py
```
*(Computes Silhouette, Calinski-Harabasz, Davies-Bouldin, and tests perturbation stability under network jitter)*

### Step 7: Real-Time Stream Scoring & Disagreement (Phases 9 - 10)
Test live on-demand session scoring:
```bash
python src/stream_score.py --test
```
Replay an attack session to demonstrate the full end-to-end pipeline:
```bash
python scripts/replay_session.py
```

### Step 8: Launch Interactive Dashboard (Phase 11)
```bash
streamlit run dashboard/app.py
```
Open `http://localhost:8501` to view:
- **Live Threat Monitor**: Real-time captured session feed, KPIs, archetype breakdown.
- **Cluster Landscape**: 2D PCA projection and hierarchical dendrogram.
- **Session Forensics**: Command timeline, keystroke flight-time distribution, "Why Flagged" card.
- **Deception Matrix**: Canary token hits and anti-honeypot check detection.
- **Research Evaluation**: Modality comparison and network jitter analysis tables.

### Step 9: Wazuh SIEM Integration (Phase 11)
Copy `wazuh/rules/cowrie_fingerprint_rules.xml` into your Wazuh server's `/var/ossec/etc/rules/local_rules.xml` to trigger real-time alerts for:
- Rule `100201`: High Anomaly Score / Novel Attack Pattern
- Rule `100202`: Canary Token Opened (fake AWS key or password file accessed)
- Rule `100203`: Multi-Modality Disagreement (Bot-to-Human Handover)
- Rule `100204`: Sandbox/Honeypot Evasion Probing

---

## 🧪 Automated Testing
Run unit and integration tests across all pipeline modules:
```bash
python -m unittest tests/test_pipeline.py
```
