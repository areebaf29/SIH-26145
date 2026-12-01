# NexGuard AI repository instructions

## Before implementing a feature

Read the relevant sections of these repository documents and inspect the current code and tests:

- [Project context](docs/PROJECT_CONTEXT.md) for product goals, operating modes, and engineering standards.
- [Architecture](docs/ARCHITECTURE.md) for component boundaries, data flows, and security decisions.
- [Roadmap](docs/ROADMAP.md) for phase order and acceptance criteria.
- [Progress](docs/PROGRESS.md) for completed work, verification, known limitations, and the next approved work.

Architecture and roadmap details are planned for Phase 1. Until those files exist, use the architecture and roadmap sections in the project context and check the progress log for the current status.

Work within the approved phase and review its results before starting the next phase. Preserve the passive SIH26145 monitoring boundary: collect authorized traffic metadata without active probing, payload decryption, or a return path into the protected network. Keep optional endpoint monitoring separate from that boundary. Distinguish lab verification from physical one-way enforcement.

## After each approved development phase

Update [docs/PROGRESS.md](docs/PROGRESS.md) before reporting the phase complete. Keep earlier entries and record:

- The phase, status, and completed work.
- The checks and test commands actually run, their results, and any skipped or blocked checks with reasons.
- Architectural decisions and why they were made.
- Known limitations and remaining verification.
- Concrete next steps and any approval still needed.

Record phases as complete only when their acceptance criteria have been met. Use real observations for product metrics and label synthetic test data clearly.
