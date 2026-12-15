# UI verification

Status: **visual smoke check PASS; functional storage and compaction scenarios NOT RUN because the native file chooser could not enumerate the system temp directory through the available UI automation surface.** This does not satisfy the project's complete UI verification gate.

## Build and environment

- Application: Library 2.3.0, built from the `codex/storage-hardening-automatic-compaction` worktree on Darwin 25.3.0 / `darwin/amd64` under VirtualApple.
- Build: universal `arm64` + `x86_64`, ad-hoc signed; `codesign --verify --deep --strict` and `lipo -archs` succeeded.
- The app was launched as a real native application and the normal access screen was completed with a temporary local test code. No production container or key was used.
- Test fixture sources were prepared under `/private/tmp/keeper-ui-verify`: an auto-compaction source with a real README and a 3 MiB test file, a manual-compaction source with 8 MiB and 60 MiB files, and an empty source. Three test containers were created with the app's CLI. They were not opened in the GUI.

## Scenarios observed

| Scenario | Result | Observation |
|---|---|---|
| Launch and access screen | PASS | Real bundled app launched and accepted a temporary local access code. |
| Library layout and storage panel | PASS (visual only) | Russian library tabs, storage section, manual compact button, automatic toggle/settings, cancel control, and empty-state prompt rendered. The former synthetic terminal/operations panel was absent. |
| Navigate to and open a real test container | NOT RUN | The Fyne file chooser opened and keyboard navigation reached `/private`. Pointer scroll/click calls returned `noWindowsAvailable`; a keyboard attempt to enter `/private/tmp` timed out while the chooser enumerated that directory. No test container was loaded. |
| Real storage size/accounting refresh | NOT RUN | No test container was loaded into the visible library. |
| Auto/manual compaction, cancellation, insufficient space, repeated actions, container switch, close during work | NOT RUN | These require a loaded container and were not simulated. |
| Resize and responsive layout | NOT RUN | The native window could be observed at its default size only. |

The screenshots/state were captured from the running native app through CUA. The 3 MiB and 8 MiB / 60 MiB test fixture sources and containers were created under `/private/tmp/keeper-ui-verify`, were not opened, and were removed after the attempt. CUA later timed out while reading the still-open native chooser and could not dismiss it. On the 2026-12-15 follow-up, the user unlocked macOS; CUA could control Finder but timed out when binding the Library app window (`timeoutReached` and then `cgWindowNotFound`). A further retry still listed Library as running, timed out binding the exact worktree app path, and could no longer bind Finder (`cgWindowNotFound`). No test container was loaded. The user was asked to close the stale test app so it can be relaunched cleanly. The visual smoke check is evidence only for the initial library screen; it is not evidence that the full feature flow works in the UI. Re-run the remaining scenarios on a responsive native UI automation surface before claiming UI completion.
