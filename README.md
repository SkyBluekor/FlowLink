<div align="center">
  <img src="assets/FlowLink-icon.png" alt="FlowLink icon" width="144">
  <h1>FlowLink</h1>
  <p>Seamless control across Windows PCs.</p>
  <p>한 세트의 마우스와 키보드로 두 Windows PC를 자연스럽게 제어하세요.</p>
</div>

> Development preview 0.3.13 · Windows 10/11 x64. 선택형 관리자 서비스 모드 포함. 실제 두 PC에서 UAC/잠금 화면 동작 검증 및 독립 보안 감사는 아직 필요합니다.

## Features / 주요 기능

- Screen-edge mouse and keyboard sharing from one primary PC to another.
- Bidirectional text, bitmap image and file/folder clipboard sharing (Ctrl+C / Ctrl+V).
- Game-aware boundary protection, configurable exceptions and emergency return (Ctrl+Alt+F12).
- TLS 1.3, pinned certificate fingerprint, per-device pairing and DPAPI-protected local settings.
- Tray mode, startup on login, saved pairing and reconnection.
- Optional SYSTEM service on the input-receiving PC, with separate local consent for elevated apps, UAC secure desktop and lock/logon screen. Default off; install/remove requires Windows administrator approval.
- Separate input and file channels; diagnostic logs without clipboard or keystroke content.

## Getting started / 설치

1. Disable PowerToys Mouse Without Borders on both PCs.
2. Build the app or download the Windows ZIP from a published release when available. Extract the entire archive, then run `Install.cmd` on both PCs.
3. On the receiving PC, start receiving and copy its pairing code. Enter it on the primary PC and connect. Choose the receiving PC's screen position.
4. Optional: on the PC that receives remote mouse/keyboard input, run `Install-ServiceMode.cmd` from the extracted ZIP. This installs the protected Program Files app and LocalSystem service after UAC approval. Open tray > **고급 입력 제어** and enable only the scopes you explicitly want. UAC and lock-screen scopes remain off by default. To remove it, run `Remove-ServiceMode.cmd`.
5. Keep the code private. Minimize or close to the tray; use Full Exit to shut down.

Use a trusted private LAN only. Allow TCP/UDP 47642 on the private network as needed. Never expose the listener to the internet. See [the Korean user guide](README.txt) for detailed instructions and limitations.

## Updates / 업데이트

Per-user installs: click **업데이트 확인**; the app downloads the official EXE, verifies GitHub's SHA-256 digest, asks before replacing, and rolls back if startup fails. Service-mode installs: the same button requests administrator approval, then `FlowLinkUpdate.ps1` stops the service, verifies and replaces both app and service binaries, restarts them, and rolls back on failure. Pairing and DPAPI settings are preserved. Both PCs are updated separately. Preview code and Windows runtime behavior require testing.

## Build / 개발

Go 1.23 or later; no third-party Go dependencies. On Windows x64:

```powershell
.\Build.cmd
```

Portable protocol and queue tests: `go test ./...`. To rebuild the checked-in Windows resource object after changing the artwork, install Python Pillow and clang, then run `python make_icon.py`, `clang --target=x86_64-w64-windows-gnu -x assembler -c icon.s.tmp -o icon_windows_amd64.syso`, and `python fix_icon_coff.py`. The committed `.syso` is used by normal builds.

## Freeze diagnostics / 멈춤 진단

Both PCs continuously record bounded, rotating diagnostic logs in `%LOCALAPPDATA%\FlowLink\diagnostics.log` and `diagnostics.log.1` (approximately 4 MiB each). A background watchdog samples every second and records periodic snapshots every five seconds, and faster during detected stalls. The tray menu includes **멈춤 진단 기록** and **진단 로그 폴더**. Provide both PCs' logs after a freeze. Snapshots contain aggregate input counters, queue depth, control state, RTT, UI/clipboard/transport/receiver work duration, cursor failures, active file transfer count, CPU load and available RAM. Only when cursor placement cannot be confirmed, a diagnostic event records requested/observed cursor coordinates, virtual-screen/clip rectangles and the foreground process name; normal mouse movement and keystroke values, clipboard contents, file names and pairing codes are not logged. Movement coalescing means queued/sent/processed counts are not directly comparable packet-for-packet. A full process or OS hang may prevent recording until recovery. GPU utilization is not sampled.

## 0.3.13 changes

- Open **앱별 정책 관리** in the main window or **앱별 전환 정책** in the tray. Select a running visible app, browse to an executable, or type its filename. Choose **전환 허용**, **전환 차단**, or **기본값 / 삭제**. All default-protected games and user overrides are visible; an explicit Allow overrides default game protection and any previous custom block. Default restores the built-in decision (ordinary apps return to allowed). Existing custom blocks are preserved; changes are saved per PC and take effect immediately in Smart mode.
- If a foreground process cannot be opened for its path, use its read-only process snapshot name instead. Show the app and policy when recording edge diagnostics.
- A small measured sender cursor offset during parking is acceptable because the measured position is the anchor. Keep the strict receiver confirmation and all desktop/held-input safety gates. Report cursor clipping separately from app-policy blocks. Allow is not a way to bypass a protected desktop, Windows cursor confinement or input authorization.

## 0.3.12 changes

- The controller only keeps suppressing local input while the receiver input worker renews a handoff-specific acknowledgement. A connected TLS socket is not enough. The controller fails open after roughly 1.2 seconds without a matching fresh acknowledgement (worker stalls may include up to 650 ms of remaining freshness). Update both PCs before switching.
- Stale input older than 1.2 seconds is discarded rather than replayed. Persistent input rejection safely returns control. Ctrl+Alt+F12 and tray Input Recovery also work on the receiving PC.
- Smart protects only named known games and explicit additional executable names; all other apps are allowed even if maximized or borderless. Free ignores application protection. Current PC fixed prevents outbound handoff and rejects inbound control on that PC. Connection, input desktop, held keys/buttons, edge/corner and cursor safety checks still apply.
- Status shows the current executable, policy decision, and edge/safety reason. Receiver return requires movement into the display (24 px), at least 150 ms after entry, deliberate outward horizontal pressure at the joining edge, no held key/button, and no corner/taskbar protection.

## 0.3.11 changes

- Keep control when local cursor movement occurs without a physical mouse-hook event. Use Input Recovery for a manual hook reinstall. Returning to the ordinary input desktop still reinstalls the hooks.
- Arm edge return after the cursor moves into the receiving display. Keep control over the Windows taskbar and notification overflow.
- Recheck pending cursor placement when an incoming click arrives. Record whether an unconfirmed cursor blocked the click and why the receiver returned control.

## 0.3.10 changes

- Route the first mouse button press on an inactive elevated window through the approved service. The input agent checks the actual local mouse target on the ordinary desktop for button presses and releases. Update the receiving app and service together.

## 0.3.9 changes

- Restore the controller cursor once when returning control. Retry a temporary placement failure while the mouse is still parked on the same input desktop.
- Recheck smart protection on foreground changes and retry a pending edge handoff as soon as the active window is classified.
- Record the stage, error category, OS error code when available, and elapsed time for connection and LAN discovery failures. Connection diagnostics omit addresses and pairing data.

## 0.3.3 changes — broker authentication and liveness

- Use read-only local SCM identity (running PID, own-process service, exact configured executable, and LocalSystem account) to authenticate the named-pipe server, without opening a SYSTEM process from the ordinary app. Reject mismatches rather than relaxing Windows service or process permissions.
- Require a separate non-input health response and recheck the pipe identity. The UI distinguishes a running service/agent from a live broker connection. Health never grants input permissions.
- Keep initial broker connection and retries off the main network path; log the failure stage and Windows error code. Scope broker connections to the current link.
- These are targeted broker corrections, not an independent security audit or proof that physical UAC/lock-screen input is working. Service mode remains an unsigned development preview.

## 0.3.1 changes — secure desktop handoff hotfix

- Correctly advertise an approved, live Winlogon/UAC input agent as available to the paired controller. Previously the heartbeat incorrectly marked every non-Default desktop as paused even when the privileged agent had accepted its probe; this prevented the controller from handing off input.
- Refresh consented Default/Winlogon helper processes every second and expose their actual process readiness in Advanced Input. The UI no longer treats SCM service-running state alone as proof that the desktop agents are ready.
- Add regression tests for ordinary, consented secure, and unavailable desktop availability.

## 0.3.0 changes — optional privileged input preview

- Separate Windows SCM service and SYSTEM desktop agents for the Default and Winlogon desktops.
- The receiving app connects to a local-only named pipe; the service verifies the installed app path, user SID, session and logon identity, then checks per-scope local consent before forwarding input.
- Advanced Input is a separate compact window, not additional controls on the main screen. Elevated-window, UAC and lock/logon scopes are independent and default off. Consent changes require a Windows administrator elevation prompt and a separate confirmation.
- Service mode is optional and only needed on the PC receiving remote input. Install/remove scripts use a protected Program Files directory and keep the desktop app at normal user integrity.
- Windows CI builds the app and service, tests SCM start/stop/restart and checks that absent/invalid service artifacts are rejected. Real two-PC UAC, lock/unlock, disconnect, game and clipboard regression tests are still required. This is an unsigned development preview, not a security-audited product.

## Historical 0.2.7 changes — desktop transition groundwork

- Read-only input desktop detection, fail-closed on an inaccessible or non-default desktop (UAC/lock-screen transitions).
- Keep the authenticated connection alive while pausing remote input, returning control, dropping stale handoff input and canceling deferred paste. The normal screen requires a fresh boundary crossing after recovery.
- Compact status in the existing connection panel; no additional main-screen controls. Compatible availability hint in existing ping/pong messages; both peers should update.
- At 0.2.7, remote UAC/lock-screen/elevated-app control was not implemented. This was superseded by the optional service-mode preview introduced in 0.3.0; real-device verification remains required.

## 0.2.6 changes

- Receiver movement accepts up to a two-pixel coordinate difference, preventing false cursor failures from the small offsets observed in the 0.2.5 laptop log.
- Receiver entry waits up to 64ms for Windows to apply the initial cursor move; ordinary movement uses a bounded 16ms confirmation window.
- This addresses the 0.2.5 laptop diagnostic pattern where `SendInput` accepted an event but `GetCursorPos` reported a 2px difference (outside the previous 1px tolerance), while an initial receiver-entry move did not confirm within 8ms and a later cursor recovery was recorded about 55ms afterward. Mem Reduct must still be re-tested on both physical PCs.

## 0.2.5 changes

- Cursor confirmation originally polled for up to 8ms and accepted a one-pixel coordinate difference, avoiding a false failure from immediate sampling or pixel normalization.
- Cursor mismatch diagnostics record target/observed coordinates, screen and ClipCursor rectangles, foreground process name and SendInput result.
- A 100ms receiver watchdog now returns control after a persistent cursor-placement failure even when no more mouse packets arrive. It does not bypass Windows cursor clipping or privilege restrictions.

## 0.2.4 changes

- Native bitmap clipboard sharing using the independent authenticated bulk channel, size and format validation, and SHA-256 verification. No temporary image file.
- Adaptive file and image transfer pacing based on input RTT; 2–32 MiB/s, starting at 8 MiB/s. Actual throughput depends on network and disk; simultaneous input latency needs real-device testing.
- Background version availability check, manual refresh bypasses HTTP cache, clear update button state, peer version display. Local confirmation remains required; no remote installation or elevation.

## 0.2.3 changes

- Receiver motion uses standard absolute virtual-desktop SendInput events and checks actual cursor position before evaluating boundary return. Sustained cursor failures request a safe return instead of accumulating fictitious coordinates. Windows privilege restrictions remain in force.
- Smart mode no longer classifies every ClipCursor rectangle or framed maximized window as a game. Known and custom game processes and unrecognized borderless fullscreen windows remain protected; add unknown windowed games to the custom list.
- Native-size embedded window and notification-area icons; Explorer item refresh on update. Old pinned shortcuts may need to be unpinned and re-pinned if Explorer retains a stale icon.
- Screenshot overlay and elevated-window behavior still require Windows two-PC validation; image clipboard was not implemented in 0.2.3.

## Current limitations / 알려진 제한

- One physical input source; text and file clipboard sharing is bidirectional.
- Bitmap clipboard supports bounded uncompressed 24/32-bit DIB images (up to 32 MiB); rich text, unsupported image formats, drag-and-drop and transfer resume remain unimplemented. Both peers need 0.2.4+ for image transfer.
- File limit: 32 GiB each, 64 GiB per batch, 10,000 entries; adaptive send pacing 2–32 MiB/s (starts at 8 MiB/s).
- Unsigned preview; comparative performance and Windows runtime stability require real-device verification.
- This repository does not include personal pairing credentials or local runtime settings.

Report bugs with sanitized diagnostic logs. Never post pairing codes, secrets or personal clipboard content. For security reports, use a private channel if available.


### 0.3.4 — service path and cursor DPI corrections

- Integrate the exact physical-pixel cursor/DPI patch verified locally by the owner at 125% display scaling.
- Preserve and verify the quoted fixed service executable path during machine installation and subsequent updates using the new installer and updater.
- Existing 0.3.3 machine installations with the already-corrected quoted path can update both binaries using the existing in-app updater. The legacy updater does not replace scripts: to install the new updater/helper, or repair an unquoted service registration, use the 0.3.4 ZIP and explicitly approved one-time service-mode repair installation. Existing consent values are preserved; unexpected service registrations are rejected.
- The owner's local verification covered UAC pointer movement, not clicks, keyboard or mixed-DPI monitors. The integrated release still needs a physical upgrade check. Service mode remains an unsigned development preview; independent security review is outstanding.

### 0.3.5 — foreground permission routing

Indeterminate token queries use the existing consent-checked, read-only broker probe. Cache the result by foreground window/PID and connection; discard stale discrete input during confirmation. No new privileges, scope or UAC policy changes. Windows two-PC validation remains pending.

### 0.3.6 — foreground click and wheel repair

Observe foreground changes before the next input event to shorten permission-confirmation delays; log discarded mouse input. Accept standard vertical/horizontal mouse wheel flags in the existing authenticated, consent-checked input service. No changes to consent scopes. Both application and service must be updated together. Two-PC physical validation remains pending.

### 0.3.7 — deferred smart edge handoff

Retry a real outward edge movement after foreground classification, only within 500 ms and on the same window, link, desktop and side. Cancel on pointer departure, key/button/wheel activity or protection. Preserve corner, drag, game and transport safety gates. Record redacted transport error categories. Physical two-PC testing remains pending.

### 0.3.8 — receiver edge confirmation and foreground recovery

A deliberate return may use the existing two-pixel movement confirmation tolerance only when the requested target is the physical joining edge. Preserve the outward pressure threshold and game/held-input checks. Retry a blocked foreground permission classification every 250 ms without relaxing authorization. Physical two-PC validation remains pending.

### 0.3.8 — click/focus transition stability

Keep ordinary OS-checked cursor movement available on the Default desktop during an indeterminate foreground query; unconfirmed clicks/keys and privileged routes still require their existing authorization. Check late cursor confirmation before a safety return, retry only previously injected releases even when stationary, and bound locally coalesced movement to valid wire ranges. Log invalid packet categories and queue-close causes without input contents. Physical two-PC reproduction remains pending.


### 0.3.22 — service-mode startup and UAC readiness

- The protected Program Files service-mode app no longer requests administrator elevation on every launch. The SCM broker continues to enforce its original user SID, session, logon ID, authenticated link and per-scope consent checks. The standalone installation retains its existing elevation behavior.
- On the receiving PC, run the service-mode installation and enable the UAC scope locally before testing. Launch the app normally from Start, not with Run as administrator. A running service alone is not evidence of UAC readiness; Advanced Input and diagnostics report the startup mode and agent/broker state.
- A Default-desktop elevated-window probe cannot advertise the secure desktop as ready. UAC remains enabled in Windows; FlowLink does not change Windows settings or approve prompts automatically.
- Physical two-PC UAC verification remains pending. Update both PCs; service-mode updates replace both executables.
