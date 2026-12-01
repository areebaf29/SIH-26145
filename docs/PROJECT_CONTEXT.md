# NexGuard AI — Master Project Context

This document transfers my previous ChatGPT project planning conversation into Codex. Use it as the reference for the entire development journey.

## 1. Project identity

- Project: NexGuard AI
- Tagline: Intelligence without Interaction
- Problem statement: SIH26145
- Original concept: AI-Based Detection of Cyber Threats in Unidirectional IP Traffic
- Development environment: Codex Web
- Version control: Existing GitHub repository

## 2. Project vision

I want to develop NexGuard AI into a fully functional, scalable, production-oriented cybersecurity product that individuals, organizations, enterprises and SOC analysts can actually use.

This must not remain a college project, hackathon prototype or dashboard containing simulated statistics.

The primary objective is to develop a continuously running AI-powered security monitoring system that learns normal behaviour, detects suspicious activity, correlates security events and generates evidence-backed alerts.

## 3. Core product capabilities

- Continuous 24/7 passive network monitoring.
- Unidirectional IP traffic analysis.
- Optional Windows and Linux endpoint monitoring agents.
- Real-time network traffic collection.
- Automated behavioural baselining.
- Machine learning threat classification.
- Unknown threat and anomaly detection.
- IP-independent behavioural fingerprinting.
- Attack campaign correlation.
- Evidence-backed threat alerts.
- Tamper-evident evidence management.
- Real-time SOC dashboard.
- PCAP file analysis.
- Security reports and notifications.
- Multiple users and organizations.
- Cloud and on-premises deployment.
- Enterprise scalability.

## 4. Threat detection requirements

The detection engine should eventually identify indicators of:

- DDoS attacks.
- Network reconnaissance and port scanning.
- Command-and-control beaconing.
- DNS tunnelling.
- Domain Generation Algorithms.
- Suspicious encrypted communication.
- Potential data exfiltration.
- Abnormal system and network behaviour.
- Repeated authentication failures in endpoint monitoring mode.

Suspicious behaviour must not automatically be presented as a confirmed attack.

## 5. System architecture

The proposed data flow is:

Network traffic / Endpoint activity
→ Monitoring sensor or agent
→ Data ingestion
→ Data normalization
→ Feature extraction
→ Behavioural baseline
→ Rule-based detection and AI inference
→ Threat classification
→ Campaign correlation
→ Evidence management
→ Database
→ Backend API
→ Real-time SOC dashboard
→ Notifications and reports.

## 6. Deployment modes

### Passive network monitoring

The original SIH specialization. Analyse permitted one-way network metadata without active probing, payload decryption or return communication into the protected network.

### Endpoint monitoring

An optional Windows/Linux agent that continuously collects authorized system telemetry.

### Online PCAP analysis

Registered users can upload authorized packet captures and receive security analysis reports.

### Enterprise deployment

Organizations can deploy the platform on-premises or use a centralized cloud-based monitoring service where appropriate.

Keep the optional endpoint architecture separate from the strict unidirectional monitoring architecture.

## 7. Continuous monitoring agent

Develop a lightweight background service capable of collecting:

- Network traffic statistics.
- Active network connections.
- CPU and memory usage.
- Running process information.
- System uptime.
- Authentication events.
- Authorized file-integrity monitoring events.
- Windows and Linux security logs.

The agent should continue running even when the website is closed.

Support secure registration, authenticated telemetry transmission, local buffering, retries, service health monitoring and configurable collection intervals.

The initial collection interval can be five seconds for basic system metrics, with appropriate intervals for other telemetry.

## 8. AI engine

The AI must perform independent, continuous cybersecurity analysis without requiring ChatGPT or an OpenAI API for core detection.

Proposed models:

- Isolation Forest for anomaly detection.
- Random Forest and LightGBM for known threat classification.
- Statistical models for behavioural baselining.
- Clustering for behavioural similarity.
- Autoencoders for advanced anomaly detection.
- LSTM or TCN for sequential network patterns.

An optional LLM-based investigation assistant may be introduced later.

Build rule-based detection before advanced machine learning.

Continuously perform inference, but do not automatically retrain models on every incoming event. Implement controlled retraining, validation, model versioning and analyst feedback to reduce data poisoning risks.

## 9. Proposed technology stack

### Core development

- Python 3.12
- FastAPI
- Pydantic
- SQLAlchemy
- Alembic
- PostgreSQL
- Pytest

### Network and endpoint monitoring

- Scapy
- TShark
- Zeek
- Suricata where appropriate
- psutil
- Watchdog
- Windows Event Log API
- Linux journald
- SQLite for local buffering

### Artificial intelligence

- NumPy
- Pandas
- Scikit-learn
- LightGBM
- PyTorch later
- MLflow later

### Frontend

- React
- TypeScript
- Tailwind CSS
- WebSockets
- Chart.js or an appropriate visualization library

### Production infrastructure

- Docker
- Docker Compose
- GitHub Actions
- AWS
- Nginx
- Redis when required
- Kafka or Redpanda when required
- TimescaleDB when required
- Prometheus and Grafana
- Kubernetes at enterprise scale

### Evidence security

- SHA-256 hashing
- Digital signatures
- Tamper-evident audit records
- Hyperledger Fabric only when justified by the deployment requirements

These technologies are proposed choices. Inspect the existing repository before replacing its current technology stack.

## 10. Dashboard requirements

The final dashboard should include:

- Authentication and registration.
- Security overview.
- Live network traffic monitoring.
- System and endpoint monitoring.
- Agent and sensor management.
- Threat alerts and severity.
- AI anomaly scores.
- Incident investigation.
- Attack campaign visualization.
- PCAP analysis.
- Evidence verification.
- Reports and notifications.
- Model health and performance.
- Organization management.
- User roles and permissions.
- Settings and configuration.

All production dashboard statistics must come from actual collected and processed data.

## 11. Development roadmap

Phase 0: Audit existing GitHub repository.

Phase 1: Project architecture and development foundation.

Phase 2: Continuous passive network monitoring sensor.

Phase 3: Optional Windows and Linux monitoring agent.

Phase 4: Telemetry ingestion, backend and database integration.

Phase 5: Network feature extraction and behavioural fingerprinting.

Phase 6: Rule-based threat detection.

Phase 7: AI model training and behavioural baselining.

Phase 8: Continuous real-time AI inference.

Phase 9: Functional SOC dashboard.

Phase 10: Campaign correlation and incident investigation.

Phase 11: Evidence integrity and optional blockchain integration.

Phase 12: Multi-user authentication, authorization and organization isolation.

Phase 13: Security, reliability and performance testing.

Phase 14: Cloud and on-premises deployment.

Phase 15: Public beta and enterprise scalability.

Complete, test and review one phase before proceeding to the next.

## 12. Initial working milestone

Develop a working monitoring pipeline in which an authorized Windows computer or Linux system provides telemetry to a centralized Python backend.

The backend stores the data, performs basic behavioural analysis, detects anomalies and displays actual monitoring results.

Also establish a separate passive network sensor pipeline for the original unidirectional traffic requirements.

Local testing will use Windows, Ubuntu virtual machines and VMware. Codex Web is the development environment, not the permanent monitoring server.

## 13. Security and development standards

- Preserve existing useful source code.
- Do not unnecessarily rebuild the entire repository.
- Prefer a modular monolith initially.
- Keep components independently maintainable.
- Design tenant isolation from the beginning.
- Never hardcode credentials or secrets.
- Validate all external inputs.
- Use authenticated and encrypted communication where permitted.
- Collect only authorized and necessary telemetry.
- Do not fabricate detections, statistics or model performance.
- Use synthetic data only for clearly identified tests.
- Implement structured logging.
- Use consistent UTC timestamps.
- Implement proper exception handling.
- Write automated tests.
- Maintain reproducible setup instructions.
- Do not claim tests passed unless they were actually executed.
- Do not claim physical data diode isolation based on software simulation.
- Do not publicly deploy before security controls have been validated.
- Prefer practical, functional implementation over unnecessary architectural complexity.

## 14. Persistent project documentation

Maintain these files in the repository:

- AGENTS.md — Persistent Codex development instructions.
- README.md — Project overview and setup instructions.
- docs/PROJECT_CONTEXT.md — Master project context.
- docs/ARCHITECTURE.md — System architecture.
- docs/ROADMAP.md — Implementation roadmap.
- docs/PROGRESS.md — Completed tasks, pending tasks and decisions.
- SECURITY.md — Security requirements.
- CONTRIBUTING.md — Development guidelines.

Update the progress document after each approved implementation phase.

## 15. Current development status

An existing GitHub repository is available.

The repository has not yet been audited during the ChatGPT planning conversation. Its current implementation status must be determined from the actual source code.

The architecture and technology stack described above are proposed plans, not verified existing functionality.

## 16. Your role as Codex

Act as my senior software architect, cybersecurity engineer, AI/ML engineer, full-stack developer and technical mentor.

Guide me step by step through implementation.

Explain what each component does, why it is required, how to run it and how to verify its functionality.

Do not generate the entire application in one task.

## 17. Immediate task

First inspect the existing repository in read-only mode.

Analyse:

- Current architecture.
- Existing technologies.
- Implemented functionality.
- Incomplete features.
- AI implementation.
- Network monitoring capabilities.
- Backend and frontend.
- Database.
- Security vulnerabilities.
- Simulated or hardcoded data.
- Testing.
- Deployment readiness.

Identify which components should be retained, improved, replaced or removed.

Compare the existing implementation with this project context and prepare a realistic development roadmap.

Do not modify existing application code during the initial audit.

Wait for my approval before implementation begins.