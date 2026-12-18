---
name: nfc-card-inspector
description: High-level NFC/RFID card identification and diagnostic skill supporting both card-by-card RF protocol analysis (UID, ATQA, SAK, ATS, GET_VERSION, NDEF, ISO 14443-A/B, ISO 15693, FeliCa) and card-by-pics visual/backlight inspection (antenna coil geometry, 125 kHz LF vs 13.56 MHz HF vs dual-frequency detection, ISO 7816 contact pads, and printed serial/MRZ cues), plus authorized reader/app integration stacks.
---

# NFC Card Inspector

Comprehensive skill for **authorized NFC/RFID card identification, protocol diagnostics, visual/backlight antenna inspection, and reader/app integration**.

## 1. Scope & Evidence Discipline

- **Authorized Use Only:** Use for device diagnostics, smart-card inventory, educational analysis, NDEF inspection, and building legitimate reader/writer applications. Never assist with unauthorized card cloning, credential harvesting, or bypassing physical/logical access controls.
- **Strict Evidence Separation:** Always divide findings into three explicit buckets:
  1. **Directly Observed:** Raw bytes (`UID`, `ATQA`, `SAK`, `ATS`, `GET_VERSION`, `NDEF` hex) or directly visible image features (contact pads, printed numbers, visible backlit coil geometry).
  2. **Protocol / Visual Inferred:** Chip family, NFC Forum Tag Type, probable frequency (`125 kHz` LF vs `13.56 MHz` HF), or Wiegand/decimal mappings derived from standard specifications.
  3. **Unverifiable Without RF Tap / Probe:** Any exact silicon die or internal memory detail that cannot be verified from the supplied input.
- **Never Fabricate Precision:** From a photo alone, **never guess an exact `UID`, exact silicon model (`NTAG213` vs `NTAG215` vs `MIFARE Classic 1K`), or cryptographic key state**. Clearly state what RF tap or command (`GET_VERSION`, `ATQA/SAK`) is needed to confirm.

---

## 2. Mode A — Card-by-Card RF Protocol Decoding

Use this mode whenever the user supplies tap logs or hex bytes from **NXP TagInfo**, **NFC Tools**, **`nfcpy`**, **`nfc-pcsc`**, **`libnfc` (`nfc-list`)**, **Android `NfcAdapter`**, **iOS `CoreNFC`**, or **Proxmark3**.

### Step 1: Run the Protocol Decoder Script
Execute `scripts/decode_nfc.py` (from the skill directory) against the supplied hex values or log file:

```bash
# Decode direct protocol bytes
python scripts/decode_nfc.py \
  --uid 04A1B2C3D4E5F6 --atqa 0044 --sak 00 --version 0004040201001103

# Decode an exported TagInfo / NFC Tools / nfc-list / Proxmark3 log file
python scripts/decode_nfc.py \
  --parse-log "<path-to-log.txt>"

# Decode raw NDEF payload hex
python scripts/decode_nfc.py \
  --ndef D1010B55046769746875622E636F6D
```

### Step 2: Cross-Check Lookup Tables & Ambiguities
Read `references/chip_lookup_matrix.md` to resolve edge cases:
- **ATQA `00 44` + SAK `00`** covers Ultralight, Ultralight EV1/C, NTAG210–216, and NTAG I2C. Require **8-byte `GET_VERSION` (`0x60`)** (or page count) before naming a single NTAG/Ultralight chip.
- **ATQA `03 44` + SAK `20`** covers MIFARE DESFire (EV1/EV2/EV3/Light), NTAG 424 DNA, and MIFARE Plus in SL3; inspect `ATS` historical bytes and DESFire `GetVersion` (`0x60`/`0x90 60 00 00 00`).
- **UID prefix `08` (4-byte)**: Random UID generated per tap (common on Apple Pay, Google Wallet, Android HCE, JCOP, or EMV payment cards), not a static manufacturer ID.

### Step 3: Verify Compatibility & Next Probe
- Note whether standard smartphones (iOS CoreNFC / Android `NfcA`/`IsoDep`/Web NFC) can read the card or if a `125 kHz` LF reader / PC/SC (`ACR122U`) / `PN532` is required.

---

## 3. Mode B — Card-by-Pics Visual & Backlight Analysis

Use this mode whenever the user uploads photos of a physical card (front, back, or flashlight/torch backlight shot).

### Step 1: Run Image & Backlight Enhancement
Run `scripts/enhance_card_photo.py` to measure card metrics and reveal subsurface copper coils or faint printed serials:

```bash
python scripts/enhance_card_photo.py \
  --input "<path-to-card-photo>" \
  --output-dir "<scratch-output-dir>"
```

Then visually inspect the original image alongside the generated `coil_backlight_clahe.png` and `structure_edges.png` using `read_file`.

### Step 2: Systematic Visual Inspection Checklist
Evaluate every visible cue against `references/chip_lookup_matrix.md`:
1. **Form Factor & Geometry:** Check aspect ratio (standard ID-1 / CR80 is `85.60 × 53.98 mm`, ratio `1.586:1`), keyfob, epoxy disc, or sticker inlay.
2. **Surface Hardware & Symbols:**
   - **ISO 7816 Contact Pad (6-pin or 8-pin gold module):** Indicates a contact smart card or **Dual-Interface** card (EMV banking card, eID, JavaCard, or hybrid DESFire/contact).
   - **Contactless Wave Symbol (`)))`) / NFC N-Mark / EMV / FeliCa / Transit Logos:** Confirms contactless capability (almost always `13.56 MHz` HF).
   - **Machine-Readable Zone (MRZ) on Passports / eIDs:** Indicates ICAO 9303 eMRTD (`ISO 14443-A/B`, requires MRZ/CAN for BAC or PACE before reading DG1/DG2).
3. **Subsurface Antenna Coil (from Backlight + `coil_backlight_clahe.png`):**
   - **Thick Circular / Oval Multi-Turn Loop (15–30+ dense turns):** Classic **125 kHz Low-Frequency (LF) RFID** (EM4100/4102, TK4100, HID Prox, Indala, T5577). Standard phones **cannot** detect LF cards.
   - **Rectangular Perimeter Loop (3–6 spaced turns, or etched aluminum inlay around card border):** Classic **13.56 MHz High-Frequency (HF) NFC** (ISO 14443-A/B or ISO 15693). Readable by smartphones (`NTAG`, `MIFARE`, `DESFire`, `ICODE`, `FeliCa`).
   - **Small Wire Coil Coupled Around Gold Contact Pad:** Dual-interface booster antenna / inductive coupling module (common in modern EMV metal-core or PVC banking cards).
   - **Dual-Coil Layout (outer rectangular loop + inner circular loop):** **Dual-Frequency Combo Card** (e.g., `125 kHz` EM/HID + `13.56 MHz` MIFARE/DESFire).
   - **Dipole / Meandered T-Match Trace:** **860–960 MHz UHF Gen2** (`ISO 18000-6C`). Not readable by phone NFC.
4. **Printed Serial & OCR Hints:**
   - **10-digit decimal (e.g., `0009123456`):** Often 32-bit unsigned UID (`0x008B3640`).
   - **8-digit + comma format (e.g., `123,45678`):** Often Wiegand-26 `(Facility Code 0–255, Card Number 0–65535)`.
   - **Dual numbers (`10-digit + 8-digit`):** Commonly printed on dual-format LF/HF access cards.

### Step 3: Recommend Exact Confirmation Check
- If **HF (`13.56 MHz`)** is likely: instruct the user to tap with **NXP TagInfo** or **NFC Tools** and paste the `UID / ATQA / SAK / ATS / IC Info` text so Mode A can pinpoint the exact silicon chip.
- If **LF (`125 kHz`)** is suspected: explain clearly why phone NFC shows no response and recommend checking with a dedicated LF reader (`125 kHz` USB/Proxmark3).

---

## 4. Mode C — Reader & App Development Reference

Recommend the proven open-source tool matching the user's target platform:

| Target Platform | Recommended GitHub Project | Best Use Case |
| :--- | :--- | :--- |
| **iOS (Swift / CoreNFC)** | `Lakr233/CoreExtendedNFC` | Auto-identifies 25+ chip types (`ATQA/SAK/ATS/GetVersion`), NTAG, DESFire, FeliCa, eMRTD |
| **iOS ePassport / eID** | `AndyQ/NFCPassportReader` | Camera MRZ scan + ICAO 9303 BAC/PACE NFC chip verification |
| **Android (Kotlin/Java)** | `0u44/NFCman` / `metrodroid/metrodroid` | Full ISO 14443/MIFARE/DESFire/FeliCa card inspection & transit decoding |
| **Python (Desktop/Pi)** | `nfcpy/nfcpy` | ISO 14443-A/B, FeliCa & NDEF parsing with USB readers (PN532 / RC-S380) |
| **Node.js / Electron** | `pokusew/nfc-pcsc` | PC/SC smart card readers (ACR122U) for web/desktop dashboards |
| **Desktop GUI Workbench** | `BennyThink/NFCX` | Cross-platform PN532 (`libnfc`) UI for UID, ATQA, SAK & profile checks |
| **C / Embedded** | `nfc-tools/libnfc` | Low-level PN532/ACR122U polling & modulation control |
| **Pro RF Research** | `RfidResearchGroup/proxmark3` | LF (125 kHz) + HF (13.56 MHz) deep protocol analysis & diagnostics |
| **Photo ID / Card OCR** | `kby-ai/IDCard-Recognition-SDK` / `musimab/Tc_ID_Card_OCR` | Card edge cropping, OCR extraction, and document classification |

---

## 5. Standard Output Report Template

Always present results concisely using this structure:

1. **Card Identification Summary:** Primary classification + confidence (`Confirmed by RF` / `High Visual Inference` / `Needs Tap Verification`).
2. **Directly Observed Evidence:** Exact hex bytes or visible physical/coil/printed markers inspected.
3. **Protocol / Frequency Breakdown:** Protocol standard, frequency, estimated memory/security family, and UID format conversions (if UID supplied).
4. **Device & Reader Compatibility:** Smartphone NFC readability (Android / iOS / Web NFC) vs dedicated hardware (`PN532` / `ACR122U` / `125 kHz` LF / `UHF`).
5. **Next Verification Step:** Exact action or command needed to resolve any remaining ambiguity.
