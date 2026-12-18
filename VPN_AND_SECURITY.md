# Wireless mode over a VPN, and how the connection is secured

This fork changes wireless mode so that it works over a VPN (virtual private network) such as Tailscale, and so that everything sent between the Mac and the tablet is encrypted.

Both apps must run this version. The new Mac app refuses the old unencrypted handshake, and the old Mac app cannot talk to the new Android app.

## Using it over Tailscale (or another VPN)

1. Install Tailscale on the Mac and the tablet and sign both in to the same account.
2. On the Mac, open Side Screen, go to the Wireless section and start the server.
3. Leave **Address in QR** on **Automatic**. Since upstream 1.3.0 the QR carries the Mac's Wi-Fi address and, next to it, its VPN addresses (shown as **VPN:** under the QR).
4. On the tablet, scan the QR code. Code pairing also works: type the Mac's VPN address, the port and the 8-digit code.

When the tablet has a VPN running, it tries the Wi-Fi address first, briefly, and then the VPN address, one connection at a time. So at home it goes straight over Wi-Fi, and away from home it goes through Tailscale, without pairing again. Without a VPN on the tablet it only tries the Wi-Fi address.

To always go through the VPN, even at home, pick the address marked **VPN** (for Tailscale it starts with `100.`) under **Address in QR** and scan again. **Custom…** takes a typed address or a Tailscale MagicDNS name. Whatever address answers, the encrypted handshake below checks that it is your Mac before anything is sent.

### What was wrong

- **Android bound every wireless socket to the Wi-Fi network** (a workaround for LG / Android 12 routing). A socket bound to Wi-Fi ignores the VPN's routes, so a Mac at a `100.x.x.x` Tailscale address could never be reached (upstream issue #121). The app now binds to Wi-Fi only when the Mac's address is on the Wi-Fi network's own subnet. Otherwise it uses normal routing, which goes through the VPN. Upstream 1.3.0 shipped the same rule, and adds that a VPN on the tablet which refuses the Wi-Fi bind gets a second try on the normal route; the fork now uses upstream's version of this code.
- **The Mac always put its `en0` address in the QR code**, so QR pairing could not target a VPN address. There is now a picker listing every address on the Mac, with VPN interfaces (utun, WireGuard, ZeroTier, and the 100.64.0.0/10 range Tailscale uses) labelled. Upstream 1.3.0 also puts the VPN addresses in the QR as extra addresses; the fork keeps its picker on top of that.

## What is secured now

| Before | After |
|---|---|
| The 32-byte pairing token was sent in plain text on every connect, so anyone who saw one connect could reuse it later. | The token is never sent. Each side proves it holds the token with an HMAC (hash-based message authentication code) over fresh random nonces from both sides, so a captured handshake cannot be replayed. |
| Video, touch input and control messages were plain TCP (Transmission Control Protocol). | After the handshake, every byte travels in AES-256-GCM (Advanced Encryption Standard, Galois/Counter Mode) records, with a separate key for each direction derived by HKDF (HMAC-based key derivation function). Tampered, replayed, dropped or reordered records fail authentication and close the connection. |
| Code pairing returned the token in plain text. | Code pairing runs an ephemeral P-256 ECDH (elliptic-curve Diffie-Hellman) key exchange bound to the one-time code. The token comes back sealed, so someone just listening on the network never sees it. The 5-attempt limit is unchanged. |
| Any TCP connection to the port, even a port scan, dropped the tablet that was streaming (upstream issue #69). | A new connection takes over only after it is admitted: a USB client once it sends its first bytes, a wireless client once it passes the handshake. Connections that are not admitted within 10 seconds are closed. |
| The tablet's pairing token could end up in Android cloud backups and device transfers. | `paired_host.xml` is excluded from both. |

### Known limits

- **QR pairing is the strongest option.** The token travels only through the camera. Code pairing protects against anyone listening, but an attacker who can actively intercept traffic at the moment you pair could still guess the 8-digit code offline. Doing better would need a PAKE (password-authenticated key exchange). If you code-pair, do it on a network you trust, or over Tailscale, which already encrypts traffic with WireGuard.
- **USB mode still trusts loopback.** Any program on the Mac can connect to the local port, as before (upstream issue #89).
- **The Mac stores the token in UserDefaults**, not the Keychain, as before.
- **This fork's builds are not signed with the upstream release keys.** Get them from GitHub Actions (below) or build from source (see the README).

## Getting builds from GitHub

1. On the fork, open the **Actions** tab and enable workflows (forks start with them turned off).
2. Pick **Build macOS** or **Build Android** and click **Run workflow**. They also run on every push and pull request to `main`.
3. When a run finishes, download the file under **Artifacts** at the bottom of its page:
   - `SideScreen-mac`: a DMG (disk image). The app is ad-hoc signed, so after dragging it to Applications run `xattr -cr /Applications/SideScreen.app` once, or macOS will refuse to open it.
   - `SideScreen-android-debug`: an APK (Android package). Copy it to the tablet and install it (allow installs from unknown sources when asked). It installs as a separate "debug" app beside the Play Store version, so the store app can stay installed.

Each run also runs the unit tests for both apps, including the encryption test vectors.

## Updates and keeping up with upstream

- **The Mac app does not update itself.** Upstream's Sparkle feed offers upstream builds, and installing one would replace this fork's app, dropping VPN support and encryption, so the tablet could no longer connect wirelessly. `scripts/build_mac.sh` leaves the feed out, which greys out **Check for Updates…**. Builds made before this change still have the feed: if one offers an update, choose **Skip This Version** and get a new build from Actions instead.
- **Upstream is reviewed every week.** Helpful upstream changes are merged into a pull request to this fork. Changes that would remove or weaken the `SSWE`/`SSPE` handshakes, the AES-256-GCM records, the VPN address picker or the VPN-aware socket binding are left out. Nothing is posted to the upstream repository.

## Protocol reference

All integers are big-endian.

**Session (`SSWE`)**

1. Tablet → Mac: `"SSWE"` · client nonce (32) · name length (1) · name.
2. Mac → tablet: `"SSWS"` · status (1) · host nonce (32) · host proof (32).
3. Tablet → Mac: client proof (32).
4. Mac → tablet: `"SSWR"` · status (1). From here on, every message is a record.

Keys: `th = SHA-256(request ‖ host nonce)`, `okm = HKDF-SHA256(ikm = token, salt = client nonce ‖ host nonce, info = "SideScreen wireless v1" ‖ th, 96)`, split into confirm, tablet-to-Mac and Mac-to-tablet keys of 32 bytes each. Host proof = `HMAC(confirm, "host" ‖ th)`, client proof = `HMAC(confirm, "client" ‖ th)`.

Record: length (4) · AES-256-GCM ciphertext · tag (16). Nonce = 4 zero bytes · 8-byte record counter, starting at 0 in each direction.

**Code pairing (`SSPE`)**

1. Tablet → Mac: `"SSPE"` · P-256 public key, uncompressed (65) · name length (1) · name.
2. Mac → tablet: `"SSPS"` · status (1) · Mac public key (65).
3. Tablet → Mac: proof (32).
4. Mac → tablet: `"SSPR"` · status (1) · sealed length (2) · AES-GCM sealed (token (32) · name length (1) · Mac name).

Keys: `th = SHA-256(request ‖ Mac public key)`, `okm = HKDF-SHA256(ikm = ECDH secret ‖ 8 code digits, salt = th, info = "SideScreen pairing v1", 64)`, split into confirm and wrap keys. Proof = `HMAC(confirm, "client" ‖ th)`. The wrap key is used once, with an all-zero nonce.

Both apps check the same test vectors (`SecureChannelTests.swift` and `SecureChannelTest.kt`). They were generated with an independent Python implementation.
