# VoIP SRTP · P2P C Engine + Electron GUI

A peer-to-peer VoIP application written in **C** with **ALSA** (Linux) / **CoreAudio** (macOS) audio I/O, **Opus** voice codec, **RFC 3550 RTP**, **RFC 3711 SRTP** (`SRTP_AES128_CM_HMAC_SHA1_80`) with **X25519 ECDH + HKDF-SHA256** key exchange, a **C UDP Hole-Punching & Signaling Server**, and an **Electron** desktop GUI.

## Architecture

- **`common/protocol.h`**: Shared signaling protocol constants and RFC 7983-style UDP packet demultiplexing (`0x01` hole-punching control packets vs `0x80..0xBF` RTP/SRTP packets on the same UDP socket).
- **`server/voip_server.c`**: Single-process `poll()`-based C server handling:
  - **TCP Signaling** (`:10001` default): `REGISTER`, `PEERS` directory broadcasts, `INVITE`, `RINGING`, `ACCEPT`, `REJECT`, `BYE`, and endpoint relay.
  - **UDP Hole-Punching** (`:10000` default): Token-authenticated `UDP_MSG_PUNCH_REG` / `UDP_MSG_PUNCH_REG_ACK` NAT endpoint discovery (`PUB_ENDPOINT <ip> <port>`).
- **`engine/`**:
  - `rtp.c` / `rtp.h`: RFC 3550 RTP header serialization/deserialization, sequence/timestamp tracking, packet loss and interarrival jitter estimation.
  - `srtp.c` / `srtp.h`: RFC 3711 `SRTP_AES128_CM_HMAC_SHA1_80` (Section 4.3 KDF, AES-128-CM payload encryption, HMAC-SHA1-80 authentication, 64-bit sliding replay window, ROC rollover) + X25519 ECDH & HKDF-SHA256 directional key derivation and SAS verification code.
  - `codec_opus.c` / `codec_opus.h`: 48 kHz Opus voice encoder/decoder with in-band FEC and Packet Loss Concealment (PLC).
  - `audio_alsa.c`: Native Linux ALSA (`<alsa/asoundlib.h>`) capture & playback with `poll()` integration and XRUN recovery.
  - `audio_coreaudio.c`: macOS CoreAudio `AudioQueue` capture & playback backend.
  - `audio_tone.c`: Synthetic 440 Hz test-tone backend (`--tone` / `tone:440`) for headless testing.
  - `voip_engine.c`: Main C VoIP engine controlled by Electron over NDJSON `stdin`/`stdout` IPC.
- **`gui/`**: Electron desktop application (`main.js`, `preload.js`, `src/index.html`, `src/styles.css`, `src/renderer.js`) with built-in local server launcher, peer directory, incoming call alerts, audio/Opus controls, SRTP SAS & ROC verification panel, live audio meters, and RTP telemetry.

## Prerequisites

### Linux (Ubuntu / Debian)
```bash
sudo apt-get install -y build-essential libasound2-dev libopus-dev libssl-dev nodejs npm
```

### macOS (Homebrew)
```bash
brew install opus openssl@3
```

## Build & Test

```bash
make test
python3 tests/test_e2e.py
```

## Running

1. Install Electron dependencies (once):
   ```bash
   cd gui && npm install
   ```
2. Start the Electron GUI (which can also start/stop the local `voip_server` from the top bar):
   ```bash
   cd gui && npm start
   ```
   Or run the server standalone:
   ```bash
   ./build/voip_server -u 10000 -s 10001
   ```
   To launch two local Electron clients for testing on one machine:
   ```bash
   # Terminal 1
   cd gui && npm start
   # Terminal 2 (synthetic 440Hz tone mode so mic/speaker don't clash)
   cd gui && VOIP_TONE=1 npm start
   ```
