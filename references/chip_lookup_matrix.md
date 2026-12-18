# NFC / RFID Chip & Visual Identification Lookup Matrix

Authoritative reference for `nfc-card-inspector`.

---

## 1. ISO/IEC 14443-3A `ATQA` + `SAK` Signature Matrix

> Note: Byte order in logs varies (`ATQA: 00 44` vs bit-reversed `44 00`). Always check both canonical (`00 04` = `0x0004`) and byte-swapped presentations (`04 00`). Below, ATQA is written in standard big-endian hex (`Byte1 Byte0`, matching NXP AN10833) with common reversed notation noted.

| ATQA (Hex) | SAK (Hex) | Likely Chip / Card Family | NFC Forum Type | Distinguishing Follow-up Check |
| :--- | :--- | :--- | :--- | :--- |
| `00 04` (rev `04 00`) | `08` | **MIFARE Classic 1K** (4-byte UID/NUID) / Plus SE 1K (SL1) | Proprietary (Non-Forum) | `ATS` absent; 16 sectors × 4 blocks; CRYPTO1 |
| `00 44` (rev `44 00`) | `08` | **MIFARE Classic 1K** (7-byte UID) | Proprietary | 7-byte UID (`04...`) + SAK `08` |
| `00 02` (rev `02 00`) | `18` | **MIFARE Classic 4K** (4-byte UID) / Plus S/X 4K (SL1) | Proprietary | 40 sectors (32×4 + 8×16 blocks) |
| `00 42` (rev `42 00`) | `18` | **MIFARE Classic 4K** (7-byte UID) | Proprietary | 7-byte UID + SAK `18` |
| `00 04` (rev `04 00`) | `09` | **MIFARE Mini** (0.3 KB, 5 sectors) | Proprietary | 5 sectors × 4 blocks |
| `00 04` | `10` | **MIFARE Plus 2K (SL2)** | Proprietary | AES + CRYPTO1 hybrid |
| `00 02` | `11` | **MIFARE Plus 4K (SL2)** | Proprietary | AES + CRYPTO1 hybrid |
| `00 44` (rev `44 00`) | `00` | **NTAG21x / NTAG I2C / MIFARE Ultralight / EV1 / C / AES** | **NFC Forum Type 2** | **Must send `GET_VERSION` (`0x60`)**; Ultralight C lacks `GET_VERSION` (returns NAK) |
| `03 44` (rev `44 03`) | `20` | **MIFARE DESFire / EV1 / EV2 / EV3 / Light**, **NTAG 424 DNA**, **MIFARE Plus EV1/EV2 (SL3)** | **NFC Forum Type 4** | Check `ATS` + APDU `GET_VERSION` (`0x90 60 00 00 00`) |
| `03 04` (rev `04 03`) | `20` | **MIFARE DESFire EV1/EV2/EV3** (4-byte / Random UID config) | **NFC Forum Type 4** | Check `ATS` (`T0`, `TA`, `TB`, `TC`, historical bytes) |
| `00 04` / `00 08` | `20` | **ISO 14443-4 Smart Card / JCOP / EMV Contactless / ePassport / Android HCE** | **NFC Forum Type 4** | Inspect `ATS` historical bytes & select PPSE (`2PAY.SYS.DDF01`) or NDEF AID (`D2760000850101`) |
| `00 04` / `00 44` | `28` | **JCOP / Dual-Interface Smart Card** (with MIFARE Classic 1K emulation) | **Type 4 + Classic** | Supports both ISO-DEP (`14443-4`) and Classic emulation |
| `00 02` / `00 42` | `38` | **JCOP / SmartMX** (with MIFARE Classic 4K emulation) | **Type 4 + Classic** | Supports both ISO-DEP and 4K Classic emulation |
| `00 48` (rev `48 00`) | `20` | **JCOP 31 / SmartMX / Infineon SLE** | **NFC Forum Type 4** | Check `ATS` |
| `00 04` | `88` | **Infineon MIFARE Classic 1K** | Proprietary | Infineon SLE66R35 |
| `00 04` | `24` | **MIFARE Plus X 2K (SL1 / Virtual Card)** | Proprietary | Check `RATS`/`ATS` |
| `00 00` | `00` | **Invalid / No Tag / Topaz-Jewel check needed** | **Type 1 (if Topaz)** | Topaz (BCM20203) uses ATQA `0C 00` (ISO 14443-A proprietary framing) |
| `0C 00` (rev `00 0C`) | N/A | **Innovision Topaz 512 / Jewel** | **NFC Forum Type 1** | Uses `RID` command (`0x78`), no SAK |

---

## 2. NXP `GET_VERSION` (`0x60`) 8-Byte Decode Table

Applies to **NTAG21x**, **MIFARE Ultralight EV1/Nano/AES**, **NTAG 424 DNA**, and **MIFARE DESFire** (`8` bytes for Ultralight/NTAG, `28` bytes across 3 frames for DESFire).

Byte indices (`0` to `7`):
- **Byte 0:** Fixed header (`0x00`)
- **Byte 1:** Vendor ID (`0x04` = NXP Semiconductors)
- **Byte 2:** Product Type:
  - `0x01` = MIFARE DESFire
  - `0x03` = MIFARE Ultralight
  - `0x04` = NTAG (or NTAG 424 DNA)
  - `0x08` = MIFARE DESFire Light
- **Byte 3:** Product Subtype:
  - For Ultralight (`0x03`): `0x01` = Ultralight EV1, `0x02` = Ultralight Nano, `0x0B` = Ultralight AES
  - For NTAG (`0x04`): `0x02` = NTAG21x, `0x05` = NTAG21x TT, `0x08` = NTAG 424 DNA (or `0x02` w/ Type 4)
  - For DESFire (`0x01`): `0x01` = Standard/EV1, `0x02` = EV2/EV3
- **Byte 4–5:** Major / Minor Product Version (e.g., `0x01 0x00` = `v1.0`, `0x11 0x00` = DESFire EV1, `0x12 0x00` = DESFire EV2, `0x33 0x00` = DESFire EV3)
- **Byte 6:** Storage Size Code (`S`):
  -Formula note: `floor(S / 2)` gives `log2(bytes)`; odd values indicate slightly larger than `2^n`:
  - `0x0B` → **48 bytes** (Ultralight EV1 MF0UL11 / NTAG210 = 48B user)
  - `0x0D` → **128 bytes** (Ultralight Nano / MIFARE DESFire Light 640B varies)
  - `0x0E` → **128 bytes** (Ultralight EV1 MF0UL21 = 128B user)
  - `0x0F` → **144 bytes** (NTAG213 / Ultralight)
  - `0x11` → **504 bytes** (NTAG215)
  - `0x13` → **888 bytes** (NTAG216)
  - `0x16` → **2 KB** (DESFire EV1/EV2/EV3 2K)
  - `0x18` → **4 KB** (DESFire EV1/EV2/EV3 4K, NTAG 424 DNA = 416B NDEF/DESFire file emulation)
  - `0x1A` → **8 KB** (DESFire EV1/EV2/EV3 8K)
  - `0x1C` → **16 KB** (DESFire EV2/EV3 16K)
  - `0x1E` → **32 KB** (DESFire EV2/EV3 32K)
- **Byte 7:** Protocol Type:
  - `0x03` = ISO/IEC 14443-3A (NTAG21x, Ultralight EV1)
  - `0x05` = ISO/IEC 14443-3A & 14443-4 (DESFire, NTAG 424 DNA)

---

## 3. ISO/IEC 7816-6 UID Manufacturer Prefixes (Byte 0 of 7-Byte UID)

| Byte 0 (Hex) | Manufacturer |
| :--- | :--- |
| `01` | Motorola (UK) |
| `02` | STMicroelectronics (Type 5 ST25TV, SRX, Type 4 ST25TA) |
| `03` | Hitachi, Ltd |
| `04` | **NXP Semiconductors** (NTAG, MIFARE, ICODE, DESFire) |
| `05` | Infineon Technologies |
| `06` | Cylink |
| `07` | Texas Instruments (Tag-it HF-I / ISO 15693) |
| `08` | **Random / Dynamic UID** (HCE, Apple/Google Pay, Virtual ID) — *Note: 4-byte UID starting with `08` is strictly defined as Random UID by ISO 14443-3!* |
| `09` | Fujitsu Limited |
| `0A` | Matsushita Electronics |
| `12` | Giesecke+Devrient |
| `16` | EM Microelectronic-Marin (EM4233 / EM4237 / EM4423) |
| `1D` | Inside Secure |
| `2A` | Sony Corporation (or FeliCa IDm prefix check) |
| `33` | AMS AG |
| `4A` | Shanghai Fudan Microelectronics (FM11RF08 MIFARE Classic compatible) |
| `51` | Samsung |
| `E0` | **ISO/IEC 15693 (NFC Forum Type 5) 8-byte UID Prefix** (`E0` + Manufacturer Byte 1 + 6-byte Serial; e.g., `E0 04 ...` = NXP ICODE, `E0 02 ...` = ST25TV, `E0 07 ...` = TI Tag-it) |

---

## 4. Other Contactless Tag Families (Non-14443-A)

- **NFC Forum Type 3 (FeliCa / JIS X 6319-4 / ISO 18092):**
  - Identified by **8-byte `IDm`** + **8-byte `PMm`** + **2-byte `System Code`** (`212 kbps` or `424 kbps`).
  - Common System Codes: `0x88B4` (FeliCa Lite / Lite-S), `0x12FC` (NFC Forum Type 3 NDEF), `0x0003` (Suica/PASMO), `0x8008` (Octopus).
- **NFC Forum Type 5 (ISO/IEC 15693 — Vicinity Cards):**
  - **8-byte UID always begins with `0xE0`** (Byte 1 = IC manufacturer: `0x02` STMicroelectronics, `0x04` NXP ICODE SLIX/SLIX2, `0x07` Texas Instruments Tag-it).
  - Read range longer (`up to ~10–15 cm` on phones, further on dedicated readers); used in libraries, ski passes, industrial asset tags.
- **ISO/IEC 14443-B (Type B):**
  - Uses **4-byte PUPI** (Pseudo-Unique PICC Identifier) + `Application Data` + `Protocol Info` (`ATQB`). Common in French/European transit (Calypso), national ID cards, and some biometric passports.

---

## 5. Visual & Backlight Antenna Identification Matrix (Card-by-Pics)

| Visual / Backlight Signature | Likely RF Frequency | Likely Standards / Chips | Phone Readable? |
| :--- | :--- | :--- | :--- |
| **Circular or oval thick coil**, tightly wound (15–35 turns) | **125 kHz LF (Low Frequency)** | EM4100/4102, TK4100, HID Prox, Indala, Hitag, T5577 | **No** (Phones have 13.56 MHz antennas only) |
| **Rectangular perimeter loop**, 3–6 spaced copper/aluminum turns | **13.56 MHz HF (High Frequency)** | ISO 14443-A/B (NTAG21x, MIFARE Classic/Ultralight/DESFire), ISO 15693, FeliCa | **Yes** (if standard NFC/14443/15693/FeliCa) |
| **Both a rectangular outer loop AND an inner circular loop** | **Dual-Frequency (LF + HF)** | 125 kHz EM/HID + 13.56 MHz MIFARE Classic/DESFire combo | **HF side only** |
| **Gold 6/8-pin ISO 7816 contact pad + perimeter or booster coil + `)))` symbol** | **Dual-Interface (`Contact + 13.56 MHz HF`)** | EMV Contactless Bank Card, JavaCard/JCOP, eID, DESFire Hybrid | **Yes** (ISO 14443-4 / EMV APDU) |
| **Small dipole / meandered strip + tiny central dot IC** | **860–960 MHz UHF (EPC Gen2)** | ISO 18000-6C (Impinj Monza, NXP UCODE) | **No** |
| **Gold ISO 7816 pad ONLY, no coil visible under strong backlight** | **Contact-Only Smart Card** | SLE4442/5542, SIM/Banking Contact-only, PKI Token | **No** (Needs USB contact reader) |
