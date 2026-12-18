# NFC Card Inspector

An AI Agent Skill (`SKILL.md` standard) for **authorized NFC & RFID card identification, RF protocol decoding, and backlit card photo antenna coil inspection**.

Built to work with Antigravity, Claude Code, Codex, and Agent Skills-compatible CLI tools.

---

## Capabilities

### 1. Card-by-Card RF Protocol Decoding (`scripts/decode_nfc.py`)
- **UID Analysis:** 4/7/10-byte ISO 14443-A UIDs & 8-byte ISO 15693 (`E0...`) UIDs, Random UID (`08`) detection, ISO 7816-6 manufacturer lookup, 32-bit Big/Little-Endian decimal conversion, and Wiegand-26 Facility Code + Card Number candidates.
- **ATQA / SAK / ATS Classification:** Matches canonical and byte-reversed `ATQA + SAK` signatures across MIFARE Classic, Ultralight, NTAG21x, NTAG 424 DNA, DESFire EV1–EV3, MIFARE Plus, JCOP/SmartMX, EMV Contactless, and HCE.
- **`GET_VERSION` (`0x60`) Exact Decoder:** Decodes NXP 8-byte `GET_VERSION` responses to identify exact silicon models (`NTAG213`, `NTAG215`, `NTAG216`, `Ultralight EV1`, `DESFire`, etc.) and user memory capacities.
- **NDEF Record Parser:** Decodes raw NDEF hex payloads (URI prefix expansion, Text UTF-8/UTF-16 records, MIME, External types).
- **Log Auto-Extractor:** Directly parses text exports from **NXP TagInfo**, **NFC Tools**, **`nfc-list` (`libnfc`)**, and **Proxmark3**.

### 2. Card-by-Pics Visual & Backlight Inspection (`scripts/enhance_card_photo.py`)
- **Backlight & Coil Enhancement:** Uses LAB Lightness + Red-channel CLAHE and high-pass Sobel structural filtering (`coil_backlight_clahe.png` & `structure_edges.png`) to expose subsurface copper/aluminum coils when a flashlight is held behind a PVC card.
- **Frequency Classification Checklist:** Distinguishes **125 kHz LF** (thick circular multi-turn loops) vs **13.56 MHz HF NFC** (3–6 turn rectangular perimeter coils) vs **Dual-Frequency** vs **ISO 7816 Dual-Interface** vs **860–960 MHz UHF**.
- **Strict Evidence Separation:** Never fabricates exact silicon chips or UIDs from photos alone; tells you the exact RF tap check needed to confirm.

---

## Installation

### Via `skills` CLI
```bash
npx skills add 001rafsan/nfc-card-inspector
```

### Manual Installation
Clone or copy this repository into your agent's global skills folder:
```bash
git clone https://github.com/001rafsan/nfc-card-inspector.git ~/.gemini/config/skills/nfc-card-inspector
```
*(Or `~/.claude/skills/nfc-card-inspector` for Claude Code.)*

---

## CLI Usage Examples

### Decode RF Protocol Bytes
```bash
# Identify chip from UID + ATQA + SAK + NXP GET_VERSION
python scripts/decode_nfc.py \
  --uid 04A1B2C3D4E5F6 \
  --atqa 0044 \
  --sak 00 \
  --version 0004040201001103

# Auto-parse a TagInfo / NFC Tools / nfc-list log file
python scripts/decode_nfc.py --parse-log sample_taginfo.txt

# Decode raw NDEF payload hex
python scripts/decode_nfc.py --ndef D1010B55046769746875622E636F6D
```

### Enhance a Backlit Card Photo
*(Requires `opencv-python` and `numpy`: `pip install opencv-python numpy`)*
```bash
python scripts/enhance_card_photo.py \
  --input card_backlight.jpg \
  --output-dir ./enhanced_out
```

---

## Repository Structure

```text
nfc-card-inspector/
├── SKILL.md                          # Agent Skill definition & workflow
├── README.md                         # Documentation & usage guide
├── LICENSE                           # MIT License
├── references/
│   └── chip_lookup_matrix.md         # ATQA/SAK, GET_VERSION, UID Mfg & Coil matrix
└── scripts/
    ├── decode_nfc.py                 # Pure Python 3 stdlib RF/log/NDEF decoder
    └── enhance_card_photo.py         # OpenCV card backlight & coil enhancer
```

---

## Authorized Use Notice

This skill is intended strictly for **authorized diagnostics, hardware/software development, tag inventory, NDEF debugging, and educational protocol analysis**. Do not use it for unauthorized credential cloning or bypassing access control systems.
