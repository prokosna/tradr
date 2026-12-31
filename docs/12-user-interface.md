# 12. User interface

Modelled on Quick Share. Goal: **a person sends and receives on all four devices without knowing what a Static Peer or a Trust Tier is.**

Main path: **Send** (files → device), **Receive** (see what arrived), **Open another device's folder**. Everything else is under Settings.

## Flows

**First run**: a single card, "Sign in with Google to reach your devices". The device list sits greyed underneath. After sign-in the header says "Signed in".

**Send, files first**:
1. Select files, or drop them anywhere. They appear as chips with name, size and a total, plus Clear.
2. The device list is headed "Send to"; tap a device.
3. The tile shows a progress ring. Hashing shows as "Preparing… N%" (progress `status: preparing`, one event per MiB).
4. Sends queue one at a time.
5. Success: "Sent", then the tray clears. Failure: "Couldn't send", the files stay, and an mDNS recheck runs, so a vanished device goes offline within about 10 s and the next tap offers Send later. Tapping a reachable device again continues where the transfer stopped ([04](04-protocol.md#partial-files)).

The **Refresh** button in the device-list header rechecks every device (shows "Checking…" for 10 s).

**Forget a device**: an offline tile's **⋯** menu has **Forget device**, with an inline confirm ("Forget this device?"). It removes the Known Devices record only. Deliveries already handed to the Brokr are left alone, and the device reappears the next time it connects. Reachable tiles have no such menu.

**Switch account**: a sign-in naming a different Google account shows an inline confirm in Settings → Account and on the home sign-in card: "This is a different Google account. Switching removes what this device set up with the previous one:" followed by only the non-zero items ("N linked account(s)", "the offline delivery connection", "N known device(s)"). **Switch account** confirms; **Keep current account** cancels and the previous account stays signed in.

**Send, device first**: drop files on a tile (desktop). On Android, sharing to Tradr opens the app with the files already in the tray.

**Receive**:
- No action needed. Same-account and linked devices are auto-accepted.
- **Received** card: one row per file, showing name, source device ("from X" or "downloaded from X") and time (date if older than today).
- The list is kept until cleared (inline confirm "Clear this list? The files stay where they are.").
- It shows the newest 50, then Show all.
- Row actions, depending on platform:
  - desktop: Open and Show in folder. Open refuses a file that would start a program (`.exe`, `.sh`, `.desktop`, `.app` and the like); Show in folder still works;
  - Android: Open and Share.
- A missing file shows "This file is no longer where it was saved."
- The card names the receive folder.
- Files another device writes into this device's folder are listed too, as "from <device>".

**Open folder**: Open folder on the tile, or tap the tile when no files are waiting.
- Breadcrumb starting at the device name.
- Upload and New folder at the top; Download, Rename and Delete per row (delete has an inline confirm).
- `Refused` reasons are shown in plain words.

**Settings** (in order):
1. Account: "Signed in as `<email>`" (display only, from the verified token; "Signed in with your Google account." when it has none).
2. Linked accounts (invite, paste a code, list with the "Let this account's devices open and change my folder" toggle).
3. Add a device by address.
4. Deliver when a device is offline. Connect by pasting a Brokr link; typing the address and token is a fallback. Once connected: status, how many deliveries were dropped unverified, Check now, Disconnect, Show link with Copy.
5. Language: Match this device, English or 日本語.
6. About this device: "Version `<version>` (`<commit>`)". On Android also "Receiving in the background." or "Not receiving in the background. Files arrive only while Tradr is open." with Android's refusal underneath.
7. Advanced (collapsed): Device ID, key backing, Attestation tools.

## Words

| Internal | Shown |
|---|---|
| Peer | Device |
| Static Peer | "added by address" |
| mDNS source | "on this network" |
| Share | "folder" |
| Trust Tier | "your device" / "`<name>`'s device" |
| Attestation, Device ID, backing | Settings → Advanced only |

Errors are one plain sentence, with the raw error in a smaller details line underneath.

## Languages

English and Japanese (`apps/tradr/src/i18n`: `en.ts` is the source, `ja.ts` must answer every key or the build fails).

- The webview decides: the choice in Settings (kept in `localStorage`), else the first of the system's preferred languages that is English or Japanese, else English. Dates follow the same choice. On macOS the page sees only the languages `src-tauri/Info.plist` declares.
- It names the language in the `ui-language` event, which relabels the desktop tray menu.
- Android's notification comes from string resources and follows the system's language, not the choice in Settings.
- Rust and Kotlin answer in English. The sentences a person can act on are translated by exact match (`KNOWN_ANSWERS`; a test checks each still exists in the source). Anything else is shown as it is, as a detail.

## Layout

- **Wide (≥ 720 px)**: Devices column (about 320 px) | send card above Received. The folder view and Settings replace the right column.
- **Narrow**: a single column. Sub-views go full screen with Back.
- Plain CSS with design tokens in one stylesheet, **no UI library**, no inline styles. System font. Follows the system light/dark setting. Touch targets ≥ 44 px.
- On Android: `viewport-fit=cover` plus `env(safe-area-inset-*)`.

## Plugin commands the UI relies on

- Event `files-received`. `received_history` and `clear_received_history` back `received.json` in `tradr-app`, written atomically. Each row: id, relative path, sender DeviceId, name at the time, time, sent or downloaded. Failing to record a row never fails the transfer.
- `received_actions`, plus `open_received`, `reveal_received` and `share_received`, each taking a row id (never a path; [ADR-0026](adr/0026-one-operation-hands-the-os-a-received-files-location.md)). The desktop uses `tauri-plugin-opener`'s Rust API, with no webview permission.
- `receive_folder`, `refresh_peers`, `connect_brokr_link`, `brokr_link`, `forget_known_device`.

## Checking UI work

- **Preview harness**: run `pnpm --filter @tradr/tradr dev` and open `http://localhost:1420/preview.html?scenario=signed-in|signed-out|empty|share` (add `#/settings` or `#/folder/<key>` for those views). It uses the `@tauri-apps/api/mocks` IPC mock and is dev only. Screenshot it with headless Firefox (`--no-remote --profile <dir>`, served over http; the Firefox snap can only write under `~/snap/firefox/common/`) at wide and narrow widths in both themes.
- **Behaviour tests**: Vitest + jsdom + Testing Library in `apps/tradr`, driving real components through the same IPC mock. `pnpm test` runs them (also from `ci/frontend-gate.sh`).
- A device run is still the final judgement.
