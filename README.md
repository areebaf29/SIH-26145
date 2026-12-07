# 🛡️ NEXGUARD

[Run the interactive Windows/Linux demo](demo/README.md) · [Watch the recorded dashboard](demo/console-demo.mp4)

<div align="center">

### AI-POWERED REAL-TIME CYBERSECURITY & FORENSIC MONITORING

**Smart India Hackathon 2026 · Problem Statement ID: SIH26145**

<p>
  <img src="https://img.shields.io/badge/SIH-2026-0A0A0A?style=for-the-badge">
  <img src="https://img.shields.io/badge/AI%2FML-Threat%20Detection-0A0A0A?style=for-the-badge">
  <img src="https://img.shields.io/badge/Critical%20Infrastructure-Security-0A0A0A?style=for-the-badge">
  <img src="https://img.shields.io/badge/Blockchain-Forensic%20Integrity-0A0A0A?style=for-the-badge">
</p>

> **Observe Everything. Detect Threats Locally. Preserve Evidence.**

</div>

---

## Current status

NexGuard provides a local API liveness check, versioned telemetry validation, offline Ethernet PCAP replay, a Linux passive sensor, an optional Windows/Linux endpoint agent, authenticated PostgreSQL ingestion, a network feature exporter, and rule-based findings. Model training, evidence processing, and the SOC dashboard are later phases.

[Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Progress](docs/PROGRESS.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## 🌐 What is NexGuard?

**NexGuard** is an AI-powered cybersecurity monitoring and threat detection platform designed for **critical infrastructure networks**.

It combines:

- 🧠 AI/ML-based threat detection
- 📡 Real-time network traffic monitoring
- 🔒 One-way monitoring architecture
- 🚨 Threat classification and alerts
- 🔗 Blockchain-backed forensic integrity
- 🖥️ Security visualization

> **Core principle:** the monitoring system observes the production network without becoming a pathway back into it.

---

## 🚨 Problem → Solution

Critical infrastructure requires continuous security monitoring, but connecting analytics systems directly to production infrastructure can introduce additional attack surface.

NexGuard addresses this by combining **one-way traffic observation + an isolated monitoring enclave + local AI inference + tamper-evident forensic records**.

```text
🌐 PRODUCTION NETWORK
          │
          │  ONE-WAY TRAFFIC
          ▼
📡 PASSIVE COPY → ONE-WAY LINK
          │
          ▼
🔒 ISOLATED MONITORING ENCLAVE
          │
          ├── 📦 Traffic Capture
          ├── ⚙️ Preprocessing
          ├── 🧠 AI/ML Detection
          ├── 🎯 Threat Classification
          ├── 🚨 Real-Time Alerts
          └── 🔗 Blockchain Integrity

          ✕ NO RETURN PATH
```

---

## 🏗️ System Architecture

<div align="center">

<img src="docs/assets/architecture.svg"
     alt="NexGuard colorful system architecture"
     width="100%">

<p><b>Figure 1 — NexGuard System Architecture</b></p>

</div>

---

## ⚡ Core Capabilities

| Capability | Purpose |
|---|---|
| 📡 Real-Time Monitoring | Analyze mirrored network traffic |
| 🧠 AI/ML Detection | Identify suspicious or anomalous behavior |
| 🎯 Threat Classification | Categorize detected activity |
| 🚨 Alerting | Surface actionable security events |
| 🔒 Network Isolation | Keep analytics separated from production |
| 🔗 Blockchain Integrity | Support tamper-evident forensic verification |
| 🖥️ Dashboard | Centralize security visibility |

---

## 🧠 AI-Powered Threat Detection

```mermaid
flowchart LR
    A["📡 Raw Traffic"]
    --> B["📦 Packet / Flow Capture"]
    --> C["⚙️ Feature Extraction"]
    --> D["🧹 Preprocessing"]
    --> E["🔢 Feature Engineering"]
    --> F["🧠 ML Model"]
    --> G["🔎 Anomaly Detection"]
    --> H["🎯 Threat Classification"]
    --> I["🚨 Alert Generation"]
```

### Detection Pipeline

| Stage | Function |
|---|---|
| 📡 Capture | Acquire mirrored traffic |
| ⚙️ Preprocessing | Clean and normalize data |
| 🔢 Feature Engineering | Extract relevant network features |
| 🧠 ML Inference | Analyze behavior |
| 🔎 Detection | Identify suspicious activity |
| 🎯 Classification | Categorize threats |
| 🚨 Alerting | Generate security alerts |

---

## 🎯 Threat Categories

NexGuard can target threat classes such as:

| Threat | Detection Focus |
|:---:|---|
| 💥 DDoS / DoS | Abnormal traffic volume and patterns |
| 🔎 Port Scanning | Suspicious port probing |
| 🔑 Brute Force | Repeated authentication attempts |
| 🦠 Malicious Traffic | Suspicious communication patterns |
| 🚨 Network Intrusion | Abnormal connection behavior |
| 📈 Anomalies | Deviations from normal behavior |
| 🎯 C2 Communication | Suspicious command-and-control patterns |

> Exact threat classes depend on the datasets and models used in the implementation.

---

## 🔗 Forensic Integrity

The evidence design starts with hashes and signed manifests. A blockchain ledger is an optional anchor if the deployment requires it. The following diagram illustrates that option.

```text
🚨 Threat Detected
       ↓
📋 Security Event
       ↓
🔐 Evidence Hash
       ↓
🔗 Blockchain Ledger
       ↓
✅ Tamper-Evident Record
       ↓
🔍 Future Verification
```

---

## 🚨 Real-Time Alerting

Example security event:

```text
┌─────────────────────────────────────┐
│          🚨 SECURITY ALERT          │
├─────────────────────────────────────┤
│ Threat       : Port Scan            │
│ Severity     : HIGH                 │
│ Source       : 192.168.x.x          │
│ Destination  : 10.x.x.x             │
│ Protocol     : TCP                  │
│ Confidence   : 97%                  │
│ Status       : INVESTIGATION        │
└─────────────────────────────────────┘
```

---

## 🔄 End-to-End Workflow

```mermaid
flowchart TD
    A["🌐 Production Network"]
    --> B["📡 One-Way Traffic"]
    --> C["🔒 Monitoring Enclave"]
    --> D["📦 Capture"]
    --> E["⚙️ Preprocess"]
    --> F["🧠 AI Detection"]
    --> G{"Threat?"}

    G -->|No| H["✅ Normal Traffic"]
    G -->|Yes| I["🚨 Generate Alert"]

    I --> J["📋 Forensic Record"]
    J --> K["🔐 Hash Evidence"]
    K --> L["🔗 Blockchain"]

    I --> M["🖥️ Dashboard"]
```

---

## 🧩 Technology Stack

| Layer | Technology |
|:---:|---|
| 🧠 AI/ML | Python · Machine Learning |
| 📊 Data | Pandas · NumPy |
| 📡 Network | Packet / Flow Analysis |
| ⚙️ Backend | Python Backend / REST API |
| 🖥️ Frontend | Web Dashboard |
| 🔗 Blockchain | Integrity Layer |
| 🔒 Deployment | Local / On-Premise |

---

## 📂 Repository Structure

```text
SIH-26145/
├── src/nexguard/          # API, telemetry contract, passive sensor, and endpoint agent
├── tests/                 # API and contract tests
├── docs/                  # Project context, architecture, roadmap, and progress
├── dataset/               # Dataset planning
├── .github/workflows/     # CI
├── pyproject.toml
└── uv.lock
```

## 🚀 Getting Started

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and use Python 3.12.

```bash
git clone https://github.com/areebaf29/SIH-26145.git
cd SIH-26145
uv sync --locked
uv run --locked pytest
uv run --locked uvicorn nexguard.api:create_app --factory --host 127.0.0.1 --port 8100
```

From a second terminal, check liveness with:

```bash
curl http://127.0.0.1:8100/healthz
```

Expected response is `{"status":"ok"}`. For local API documentation, set `NEXGUARD_ENABLE_API_DOCS=true` in the server process environment and visit `/docs`.

---

## Passive sensor

Install with `uv sync --locked`. The sensor streams schema-v1 flow events as JSON Lines on stdout and writes health reports to stderr. It can run independently of the API.

Replay an authorized classic Ethernet PCAP. Replace the file path and scope IDs with your own. These example UUIDs are for the lab.

```sh
uv run --locked nexguard-sensor replay authorized.pcap --organization-id 10000000-0000-4000-8000-000000000001 --site-id 10000000-0000-4000-8000-000000000002 --source-id 10000000-0000-4000-8000-000000000003 > flows.jsonl
```

A healthy run ends with a `completed` report. Check the exit code before using the output because malformed input can stop a replay after earlier batches have been written. PCAPNG and non-Ethernet captures require conversion to classic Ethernet PCAP before use.

Run live only on an approved receive interface. Run the installed command from a dedicated Linux process with scoped `CAP_NET_RAW`. The example collects for a minute. Omitting `--duration-seconds` runs until stopped.

```sh
.venv/bin/nexguard-sensor live --interface RECEIVE_INTERFACE --duration-seconds 60 --organization-id 10000000-0000-4000-8000-000000000001 --site-id 10000000-0000-4000-8000-000000000002 --source-id 10000000-0000-4000-8000-000000000003 > flows.jsonl
```

Check `socket_drops`, `frames_skipped`, and `events_emitted` in live health reports. The collector uses the interface as configured by the operator. Any required mirror or receive-interface changes are site administration tasks. A site must verify physical one-way enforcement separately.

## Optional endpoint agent

Run on a lab host where you have permission to collect aggregate CPU, memory, and uptime metrics. Endpoint monitoring uses its own path and stays outside the strict passive SIH sensor topology.

Install the agent extra, then collect two samples. Use a private working directory for the spool. These scope IDs are for lab use. Reuse the same IDs for the same source and assign a fresh source ID to each distinct endpoint.

```sh
uv sync --locked --extra agent
uv run --locked --extra agent nexguard-agent --spool endpoint.sqlite --samples 2 --organization-id 20000000-0000-4000-8000-000000000001 --site-id 20000000-0000-4000-8000-000000000002 --source-id 20000000-0000-4000-8000-000000000003
```

Health JSON appears in the terminal. Inspect the latest locally queued event with:

```sh
uv run --locked --extra agent python -c "import sqlite3; db=sqlite3.connect('endpoint.sqlite'); row=db.execute('SELECT payload FROM queue ORDER BY sequence DESC LIMIT 1').fetchone(); print(row[0] if row else 'queue empty')"
```

Omit `--samples` to keep the agent collecting until stopped. It runs independently of the API and the browser. For unattended local operation, run the installed console command from a supervised user process, such as a systemd user service or a Windows Task Scheduler task, with its working directory set to your private state dir. Phase 3 provides the resident process. Service installation and a production enrollment flow remain future work.

By default the samples stay in SQLite. On approved endpoint networks, `--receiver` enables outbound delivery and requires the token in the `NEXGUARD_AGENT_TOKEN` environment variable. Use HTTPS and the platform trust store for non-loopback receivers. The only plain HTTP targets accepted are the literal lab loopback hosts `127.0.0.1` and `::1`. The endpoint receiver becomes available when PostgreSQL and source credentials are configured. [Agent delivery contract](docs/ARCHITECTURE.md#phase-3-optional-endpoint-agent)

Run tests for both the sensor and agent with `uv run --locked --extra agent pytest`.

## Telemetry ingestion

Use the [Phase 4 lab runbook](docs/INGESTION.md) to start PostgreSQL, run migrations, provision source-scoped tokens, and send events from the endpoint agent and the passive flow uploader. A default API process without ingestion settings still serves `/healthz`.

## Network features

Use the [Phase 5 feature runbook](docs/FEATURES.md) to export repeatable feature windows and address-independent behavioural fingerprints from stored network flows.

## Rule-based findings

Use the [Phase 6 rule runbook](docs/RULES.md) to evaluate exported network features and inspect the measurements and thresholds behind each finding.

## 📊 Dataset

Potential network-security datasets include:

- CICIDS
- UNSW-NB15
- NSL-KDD
- Other relevant intrusion-detection datasets

Large datasets should **not** be committed directly to the repository. Document sources and preprocessing in `dataset/README.md`.

---

## 🔬 Research Areas

- Critical Infrastructure Security
- Network Intrusion Detection
- AI-Based Threat Detection
- Anomaly Detection
- OT/IT Security
- Passive Network Monitoring
- Data Diodes
- Digital Forensics
- Blockchain Evidence Integrity

---

## 📈 Future Scope

- 🧠 Advanced deep-learning models
- 🔎 Zero-day anomaly detection
- 🤖 Automated incident correlation
- 🌐 Threat-intelligence integration
- 🔬 Explainable AI
- 🕵️ Automated forensic investigation
- 🏭 Multi-site monitoring
- ⚡ Edge-based inference
- 🧩 Advanced OT/ICS protocol analysis

---

## 👥 Team NexGuard

| Member | Role | GitHub |
|---|---|---|
| Areeba Fatima | AI / ML | [@areebaf29](https://github.com/areebaf29) |
| Pulkit Maheshwari | Blockchain | [@Pulkit-ops](https://github.com/Pulkit-ops) |
| Ayush Dhumal | Backend | [@ayushlegend-123](https://github.com/ayushlegend-123) |
| Jayu Sihora | Frontend | [@Jayshihora](https://github.com/Jayshihora) |
| Kirtan Maniar | Cybersecurity | [@kirtanmaniar06-hub](https://github.com/kirtanmaniar06-hub) |
| Sakshi Aru | Research / Integration | [@arusakshi](https://github.com/arusakshi) |

---

## 📜 License

This project is developed as part of **Smart India Hackathon 2026**.

---

<div align="center">

# 🛡️ NEXGUARD

### SEE → ANALYZE → DETECT → ALERT → PRESERVE

**AI-Powered Cybersecurity for Critical Infrastructure**

⭐ Star the repository to follow the project.

</div>
