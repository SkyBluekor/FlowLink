# 0.3.0 — optional elevated input architecture (design, not implemented)

## User experience
- Keep the main window unchanged except for the existing connection status.
- When the privileged component is available, place one advanced-input entry in a compact settings surface. Default off. UAC/lock-screen control require separate explicit local choices. Do not present controls before their backend exists.
- Installation, activation, revocation and removal need clear local Windows administrator approval. No automatic approval of elevation dialogs, no changes to UAC policy.
- Distinguish a failed input, an unavailable desktop, and a paused feature. The ordinary path remains usable without installing any service.

## Security and architecture gates before shipping
The current unsigned per-user EXE in LocalAppData and its updater are not a suitable privileged executable or trust root. Keep network transport, clipboard, discovery, update downloads and the ordinary UI unprivileged. Any optional privileged component must have narrowly scoped responsibilities and a separate administrator-protected install/update/uninstall path. Do not elevate a user-writable binary or accept executable paths, commands or arbitrary files from a peer. Require verified release provenance, protected service configuration, authenticated authorization of the current local user/session and peer, explicit opt-in, and prompt revocation/disconnect on session changes. Do not expose a new privileged network listener. Fail closed for unknown desktops, unpaired peers, stale session tokens, missing consent or component failure. Never record credentials, key contents, or clipboard contents from privileged screens. A security review and real Windows tests are release prerequisites.

## Milestones
1. Implement and test ordinary desktop detection, pause, return, stale-event discard and recovery. This is 0.2.7.
2. Design and review component trust boundaries, local authorization and secure packaging, without enabling privileged remote input in the existing unsigned app.
3. Validate the separate consent UI, install/uninstall and revocation behavior, then implementation of the approved elevated input feature.
4. Validate using two actual Windows PCs: Mem Reduct, Task Manager, ordinary elevated windows, UAC approve/cancel with explicit consent, UAC denied/no consent, lock/unlock with separate opt-in, disconnect during dialog, restart, privilege mismatch, stale packets, service failure, malicious/unpaired peer, update/rollback, and no regression in games, full-screen video, text/image/file clipboard. Test refusal when authorization is absent. Record observed results, not just build success.

References: Microsoft PowerToys Mouse Without Borders service-mode documentation (https://learn.microsoft.com/windows/powertoys/mouse-without-borders), Windows desktop access rights (https://learn.microsoft.com/windows/win32/winstation/desktop-security-and-access-rights), and UAC behavior (https://learn.microsoft.com/windows/security/application-security/application-control/user-account-control/how-it-works).

## Implemented development groundwork

- `internal/servicepolicy`: portable authorization policy and negative tests. Elevated-window, UAC, and locked-desktop scopes are independent; live grants are bound to local user/logon/session, authenticated peer identity, link epoch, current consent revision, verified prerequisites, and a short expiry. This is a policy library only. No trusted Windows evidence collector, local service IPC, consent persistence, privileged runtime, or input backend is connected yet. Do not expose its evidence/consent structs to network input.
- `tools/Test-ServiceArtifact.ps1`: read-only artifact preflight for a regular local FlowLinkService.exe, requiring an independently trusted digest and signer certificate pin, valid Authenticode signature, and matching digest/publisher. Reject unsigned or mismatched inputs. This does not install a service or prove protected directory ownership/ACLs; installer must independently verify those and prevent races. No signed service package or trusted publisher pin exists yet. Windows CI exercises negative cases without elevating.
- Do not add a user-facing toggle until the real backend and authorization evidence are available. The existing ordinary desktop flow remains unaffected.

- `cmd/flowlinkservice`: separate Windows SCM host, with start/stop/shutdown, session-change invalidation and no privileged network listener. `internal/servicestate` owns live grant lifecycle. CI builds it separately and exercises start/stop/restart under LocalService on a disposable runner. Not included in regular release ZIP.
- `internal/wininput`: actual Win32 keyboard, button and absolute cursor translation/execution extracted from the ordinary app. The existing desktop gate stays in place; tests cover keyboard translation and x64 INPUT layout. The service host cannot use this backend to inject input into a different desktop.

Remaining implementation dependencies: trusted Windows evidence collection, protected signed package and installer, authenticated local IPC and approved interactive-session input backend. No privileged input capability is shipped by these changes.

- `internal/servicestatus`: read-only SCM status query using fixed service identity and query-only permissions. The ordinary app logs changes in the existing diagnostic log. CI checks absent/running/stopped states against a real preview service. This is status discovery, not authentication of an input channel, and cannot enable privileged input.
