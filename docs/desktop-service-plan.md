# FlowLink 0.3.0 — optional privileged input preview

## Implemented
- A separate LocalSystem SCM service host with session-change invalidation and a local-only named-pipe broker.
- The receiving app connects only after its authenticated TLS pairing link is established. The broker accepts one fixed Program Files FlowLink executable for the active console user's SID, session and logon ID; remote clients never connect to the privileged pipe.
- Per-scope consent is stored under HKLM and requires an elevated helper plus a second explicit confirmation. Elevated apps, UAC secure desktop and lock/logon screen scopes are independent and default off.
- Separate SYSTEM desktop agents are started only for consented desktops: Default for elevated apps; Winlogon for UAC/lock screen. The agent checks the active input desktop and foreground process before each input event.
- The service checks consent for each event, invalidates grants on session changes and periodically reconciles agents with current consent.
- A separate advanced settings window is reachable from the tray. The main window remains unchanged.
- Install/remove scripts protect the Program Files directory, configure a LocalSystem service and preserve the per-user DPAPI pairing data. Service-mode package is included in the Windows ZIP.
- CI: Linux race tests, Windows tests/builds, service start/stop/restart, status probe, and invalid-artifact rejection.

## Known limits / release gate
- No Authenticode publisher certificate is available; these are unsigned development builds. Do not represent the service as independently security-audited.
- Windows CI cannot prove real UAC/Winlogon desktop behavior on the user's hardware. Validate on two physical Windows PCs before relying on it.
- Lock-screen behavior depends on Windows version and session state and must be tested separately from UAC.
- Validate approve/cancel, no consent, scope revocation, user switch, lock/unlock, disconnect during prompt, service crash/restart, stale input release, both roles, game protection, text/image/file clipboard and rollback.
- The current service identity is a fixed local pipe plus installed app path/SID/session/logon verification. Remote peers never get the service pipe. The local app only opens it after TLS pairing. Continue independent review of the trust boundary before public stable release.

## Install / remove
Extract the full Windows ZIP. On the PC that receives remote mouse/keyboard input, run `Install-ServiceMode.cmd` and approve the Windows administrator prompt. Then open tray > 고급 입력 제어 and enable only the required scopes. To remove, run `Remove-ServiceMode.cmd`. The regular per-user `Install.cmd` remains available when service mode is not wanted.

## 0.3.1 secure desktop handoff correction

- The app's peer-availability heartbeat previously used only Default-desktop readiness. During a consented UAC/Winlogon transition this advertised the receiver as paused even when the privileged agent had passed its live probe. The sender therefore refused the handoff. Heartbeats now consider either ordinary-desktop readiness or a successful privileged-agent probe.
- The service reconciles helper processes every second and publishes live Default/Winlogon process readiness to the protected runtime status registry values. Advanced Input polls this status and distinguishes an SCM-running service from a ready desktop agent.
- This addresses the confirmed availability-advertisement defect. It does not replace physical two-PC verification of UAC approve/cancel, lock/unlock, disconnection, and game/clipboard regression behavior.
