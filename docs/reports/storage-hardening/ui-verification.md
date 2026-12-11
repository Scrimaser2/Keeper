# UI verification

Status: **NOT RUN at Phase 0**.

The security tab currently exposes manual compaction, but the callback launches an untracked goroutine for each invocation and only updates a status label on completion. There is no storage-usage view, auto-compaction preference, progress, cancellation, resource-wait reason, or operation identity. UI changes are not considered complete until the actual macOS application is built, launched, and exercised.

Required real-app scenarios: resize window; empty/small/large and fragmented containers; mass deletion; auto/manual compaction; cancellation; insufficient disk space; repeated clicks; switch containers; app close during work; refreshed statistics after completion. Capture app version, tested fixture sizes, steps, and observed outcomes. Do not use fabricated progress values.
