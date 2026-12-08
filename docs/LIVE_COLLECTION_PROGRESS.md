# Live traffic development progress

Branch: `feature/real-log-import`. Presentation demo remains on `main`.

## Completed first milestone

- Installable, dependency-free Python collector package for macOS/Linux.
- Explicit interface capture through the system tcpdump, or classic-PCAP input.
- Metadata-only CSV output compatible with the existing six-feature pipeline.
- Directional five-tuple aggregation and five-minute UTC window boundaries.
- Partial-window markers, bounded packet reads/state, no overwrite, private output.
- Seven offline tests for parsing, validation, aggregation and feature compatibility.
- Built a wheel and installed the CLI in a separate environment on macOS.

No real network capture was started during development. Offline tests use constructed headers. Linux execution and real-interface capture remain unverified; code targets both systems but is not yet a supported deployment release.

## Next milestones

- [ ] Test authorized capture on macOS and Linux interfaces; measure loss/overhead.
- [ ] Define and validate a consistent real-data training baseline and cutoff.
- [ ] Add source configuration and explicit Demo / Collected traffic modes.
- [ ] Add safe authenticated ingestion, per-source identity, provenance and deduplication.
- [ ] Connect completed flow windows to an isolated dashboard dataset.
- [ ] Show collector health, last received time, skipped packets, and capture drops.
- [ ] Add idle-window flushing, bounded retention, rotation, recovery, and service packaging.
- [ ] Perform end-to-end evaluation with separate reviewed lab sessions.

Real rule enforcement is outside this collection milestone. The current synthetic precision/recall must not be displayed as measured real-traffic performance.

## Presentation isolation

Development uses a separate Git worktree. This branch does not modify `AiDemo/`, the Mac launcher, dependencies, accounts, or the presentation database. It is not merged into `main`. Review the draft pull request to track subsequent work.
