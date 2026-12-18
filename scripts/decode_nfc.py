#!/usr/bin/env python3
"""
NFC/RFID Protocol & Log Decoder for nfc-card-inspector.
Pure Python 3 stdlib CLI supporting UID analysis, ISO 14443-3A ATQA/SAK/ATS matching,
NXP GET_VERSION decoding, NDEF message parsing, and raw log extraction.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


MANUFACTURERS = {
    0x01: "Motorola (UK)",
    0x02: "STMicroelectronics",
    0x03: "Hitachi, Ltd",
    0x04: "NXP Semiconductors",
    0x05: "Infineon Technologies",
    0x06: "Cylink",
    0x07: "Texas Instruments",
    0x08: "Random / Dynamic UID (HCE / Virtual / EMV)",
    0x09: "Fujitsu Limited",
    0x0A: "Matsushita Electronics",
    0x12: "Giesecke+Devrient",
    0x16: "EM Microelectronic-Marin",
    0x1D: "Inside Secure",
    0x2A: "Sony Corporation",
    0x33: "AMS AG",
    0x4A: "Shanghai Fudan Microelectronics (FM11RF08 / compatible)",
    0x51: "Samsung",
}

# Canonical ATQA (big-endian 2-byte hex without spaces) -> SAK -> entry
# Also supports byte-reversed ATQA automatically.
ATQA_SAK_DB: Dict[Tuple[str, str], Dict[str, Any]] = {
    ("0004", "08"): {
        "candidates": ["MIFARE Classic 1K (4-byte UID/NUID)", "MIFARE Plus SE 1K (SL1)"],
        "forum_type": "Proprietary (Non-NFC Forum)",
        "standard": "ISO/IEC 14443-3A + MIFARE Classic",
        "phone_support": "Android (NXP NFC controllers only); NOT readable as NDEF on standard iOS CoreNFC",
        "next_step": "Check sector count (16 sectors x 4 blocks) and manufacturer block 0.",
    },
    ("0044", "08"): {
        "candidates": ["MIFARE Classic 1K (7-byte UID)", "MIFARE Plus SE 1K (SL1, 7-byte UID)"],
        "forum_type": "Proprietary (Non-NFC Forum)",
        "standard": "ISO/IEC 14443-3A + MIFARE Classic",
        "phone_support": "Android (NXP NFC controllers only); NOT readable as standard Type 2/4 on iOS",
        "next_step": "Check sector 0 / ATS absence to confirm Classic 1K.",
    },
    ("0002", "18"): {
        "candidates": ["MIFARE Classic 4K (4-byte UID)", "MIFARE Plus S/X 4K (SL1)"],
        "forum_type": "Proprietary (Non-NFC Forum)",
        "standard": "ISO/IEC 14443-3A + MIFARE Classic",
        "phone_support": "Android (NXP NFC controllers only); NOT readable on standard iOS CoreNFC",
        "next_step": "Verify 40 sectors (32x4 + 8x16 blocks).",
    },
    ("0042", "18"): {
        "candidates": ["MIFARE Classic 4K (7-byte UID)"],
        "forum_type": "Proprietary (Non-NFC Forum)",
        "standard": "ISO/IEC 14443-3A + MIFARE Classic",
        "phone_support": "Android (NXP NFC controllers only)",
        "next_step": "Verify 40 sectors.",
    },
    ("0004", "09"): {
        "candidates": ["MIFARE Mini (0.3 KB, 5 sectors)"],
        "forum_type": "Proprietary",
        "standard": "ISO/IEC 14443-3A",
        "phone_support": "Android (limited)",
        "next_step": "Confirm 5 sectors x 4 blocks.",
    },
    ("0044", "00"): {
        "candidates": [
            "NTAG213 / NTAG215 / NTAG216 / NTAG210 / NTAG212",
            "MIFARE Ultralight / Ultralight EV1 / Ultralight C / Ultralight AES",
            "NTAG I2C",
        ],
        "forum_type": "NFC Forum Type 2",
        "standard": "ISO/IEC 14443-3A",
        "phone_support": "Universal (Android, iOS CoreNFC, Web NFC)",
        "next_step": "Send GET_VERSION (0x60) to pinpoint exact NTAG/Ultralight chip and memory size.",
    },
    ("0344", "20"): {
        "candidates": [
            "MIFARE DESFire EV1 / EV2 / EV3 / Light",
            "NTAG 424 DNA / NTAG 424 DNA TagTamper",
            "MIFARE Plus EV1 / EV2 (Security Level 3)",
        ],
        "forum_type": "NFC Forum Type 4",
        "standard": "ISO/IEC 14443-4 (ISO-DEP)",
        "phone_support": "Universal APDU (Android IsoDep, iOS CoreNFC ISO7816)",
        "next_step": "Send DESFire/Type4 GetVersion APDU (90 60 00 00 00) and inspect ATS.",
    },
    ("0304", "20"): {
        "candidates": ["MIFARE DESFire EV1 / EV2 / EV3 (4-byte or Random UID mode)"],
        "forum_type": "NFC Forum Type 4",
        "standard": "ISO/IEC 14443-4 (ISO-DEP)",
        "phone_support": "Universal APDU (Android IsoDep, iOS CoreNFC ISO7816)",
        "next_step": "Inspect ATS and run APDU 90 60 00 00 00.",
    },
    ("0004", "20"): {
        "candidates": [
            "ISO/IEC 14443-4 Smart Card (EMV Contactless / JCOP / JavaCard)",
            "Android HCE / Apple Wallet / eMRTD Passport",
            "MIFARE Plus S/X 2K (SL3) or DESFire (compat config)",
        ],
        "forum_type": "NFC Forum Type 4 / ISO-DEP",
        "standard": "ISO/IEC 14443-4",
        "phone_support": "Universal APDU (Android IsoDep, iOS CoreNFC ISO7816)",
        "next_step": "Inspect ATS historical bytes or probe AIDs (PPSE 2PAY.SYS.DDF01 / NDEF D2760000850101).",
    },
    ("0008", "20"): {
        "candidates": ["ISO/IEC 14443-4 Smart Card / JCOP / EMV / eID"],
        "forum_type": "NFC Forum Type 4 / ISO-DEP",
        "standard": "ISO/IEC 14443-4",
        "phone_support": "Universal APDU",
        "next_step": "Inspect ATS historical bytes and select standard AIDs.",
    },
    ("0048", "20"): {
        "candidates": ["JCOP 31 / SmartMX / Dual-Interface ISO 14443-4 Card"],
        "forum_type": "NFC Forum Type 4",
        "standard": "ISO/IEC 14443-4",
        "phone_support": "Universal APDU",
        "next_step": "Inspect ATS historical bytes.",
    },
    ("0004", "28"): {
        "candidates": ["JCOP / SmartMX Dual-Interface (ISO 14443-4 + MIFARE Classic 1K emulation)"],
        "forum_type": "NFC Forum Type 4 + Classic 1K",
        "standard": "ISO/IEC 14443-4",
        "phone_support": "APDU on Android & iOS; Classic layer on NXP Android",
        "next_step": "Check ATS for JCOP/SmartMX signature.",
    },
    ("0002", "38"): {
        "candidates": ["JCOP / SmartMX (ISO 14443-4 + MIFARE Classic 4K emulation)"],
        "forum_type": "NFC Forum Type 4 + Classic 4K",
        "standard": "ISO/IEC 14443-4",
        "phone_support": "APDU on Android & iOS",
        "next_step": "Check ATS.",
    },
    ("0004", "88"): {
        "candidates": ["Infineon MIFARE Classic 1K (SLE66R35)"],
        "forum_type": "Proprietary",
        "standard": "ISO/IEC 14443-3A",
        "phone_support": "Android (NXP controllers)",
        "next_step": "Verify Infineon manufacturer block.",
    },
}

STORAGE_CODES = {
    0x0B: "48 bytes user memory (Ultralight EV1 MF0UL11 / NTAG210)",
    0x0C: "64 bytes",
    0x0D: "128 bytes (Ultralight Nano / small)",
    0x0E: "128 bytes user memory (Ultralight EV1 MF0UL21)",
    0x0F: "144 bytes user memory (NTAG213 / Ultralight)",
    0x11: "504 bytes user memory (NTAG215)",
    0x13: "888 bytes user memory (NTAG216)",
    0x16: "2 KB (DESFire 2K)",
    0x18: "4 KB (DESFire 4K / NTAG 424 DNA)",
    0x1A: "8 KB (DESFire 8K)",
    0x1C: "16 KB (DESFire 16K)",
    0x1E: "32 KB (DESFire 32K)",
}

URI_PREFIXES = [
    "", "http://www.", "https://www.", "http://", "https://", "tel:", "mailto:",
    "ftp://anonymous:anonymous@", "ftp://ftp.", "ftps://", "sftp://", "smb://",
    "nfs://", "ftp://", "dav://", "news:", "telnet://", "imap:", "rtsp://",
    "urn:", "pop:", "sip:", "sips:", "tftp:", "btspp://", "btl2cap://",
    "btgoep://", "tcpobex://", "irdaobex://", "file://", "urn:epc:id:",
    "urn:epc:tag:", "urn:epc:pat:", "urn:epc:raw:", "urn:epc:", "urn:nfc:",
]


def clean_hex(val: Optional[str]) -> Optional[str]:
    if not val:
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", val).upper()
    if len(cleaned) % 2 != 0:
        raise ValueError(f"Odd hex length for input: {val!r}")
    return cleaned


def fmt_hex(h: str) -> str:
    return " ".join(h[i : i + 2] for i in range(0, len(h), 2))


def decode_uid(uid_hex: str) -> Dict[str, Any]:
    raw = bytes.fromhex(uid_hex)
    n = len(raw)
    res: Dict[str, Any] = {
        "hex": fmt_hex(uid_hex),
        "bytes": n,
        "uid_type": (
            "Single-size (4-byte UID/NUID)" if n == 4
            else "Double-size (7-byte UID)" if n == 7
            else "Triple-size (10-byte UID)" if n == 10
            else "ISO 15693 (8-byte UID)" if (n == 8 and raw[0] == 0xE0)
            else f"Non-standard ({n}-byte)"
        ),
    }

    if n == 8 and raw[0] == 0xE0:
        mfg = raw[1]
        res["standard_hint"] = "ISO/IEC 15693 (NFC Forum Type 5)"
        res["manufacturer"] = MANUFACTURERS.get(mfg, f"Unknown (0x{mfg:02X})")
    elif n == 4 and raw[0] == 0x08:
        res["manufacturer"] = "Random / Dynamic UID (0x08 prefix per ISO 14443-3)"
        res["is_random_uid"] = True
    elif n == 4 and raw[0] == 0x88:
        res["manufacturer"] = "Cascade Tag prefix (0x88) included in raw 4B slice"
    elif n >= 7:
        res["manufacturer"] = MANUFACTURERS.get(raw[0], f"Unknown / Unregistered (0x{raw[0]:02X})")
    else:
        res["manufacturer"] = "4-byte NUID (manufacturer byte not strictly enforced like 7-byte UID)"

    if n >= 4:
        b4 = raw[:4]
        be_val = int.from_bytes(b4, "big")
        le_val = int.from_bytes(b4, "little")
        # Common Wiegand-26 mapping on lower 3 bytes (24 bits)
        w26_le = int.from_bytes(b4[:3], "little")
        w26_be = int.from_bytes(b4[-3:], "big")
        res["printed_number_candidates"] = {
            "4B_big_endian_dec": f"{be_val:010d}",
            "4B_little_endian_dec": f"{le_val:010d}",
            "wiegand26_be_last3B": f"FC={(w26_be >> 16) & 0xFF}, Card={w26_be & 0xFFFF}",
            "wiegand26_le_first3B": f"FC={(w26_le >> 16) & 0xFF}, Card={w26_le & 0xFFFF}",
        }
    return res


def decode_atqa_sak(atqa_hex: Optional[str], sak_hex: Optional[str], ats_hex: Optional[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not atqa_hex and not sak_hex:
        return out

    a_clean = atqa_hex or ""
    s_clean = (sak_hex or "")[-2:] if sak_hex else ""

    matched = None
    orientation = "canonical"
    if len(a_clean) == 4 and len(s_clean) == 2:
        if (a_clean, s_clean) in ATQA_SAK_DB:
            matched = ATQA_SAK_DB[(a_clean, s_clean)]
        else:
            rev = a_clean[2:4] + a_clean[0:2]
            if (rev, s_clean) in ATQA_SAK_DB:
                matched = ATQA_SAK_DB[(rev, s_clean)]
                orientation = f"byte-reversed input (canonical {fmt_hex(rev)})"

    out["atqa"] = fmt_hex(a_clean) if a_clean else None
    out["sak"] = s_clean or None
    out["atqa_orientation"] = orientation
    if matched:
        out.update(matched)
    else:
        # Fallback SAK-only hints
        sak_val = int(s_clean, 16) if s_clean else None
        hints = []
        if sak_val is not None:
            if sak_val & 0x04:
                hints.append("UID incomplete (cascade bit set)")
            if sak_val & 0x20:
                hints.append("ISO/IEC 14443-4 (ISO-DEP / APDU) compliant")
            else:
                hints.append("Not ISO/IEC 14443-4 compliant (Type 2 or Proprietary)")
            if sak_val & 0x40:
                hints.append("ISO/IEC 18092 (NFC-DEP / P2P) capable")
        out["candidates"] = ["Unlisted ATQA/SAK combination — inspect SAK capability bits and ATS"]
        out["sak_bit_flags"] = hints

    if ats_hex:
        ats_bytes = bytes.fromhex(ats_hex)
        out["ats_hex"] = fmt_hex(ats_hex)
        out["ats_length_byte"] = ats_bytes[0] if ats_bytes else 0
        try:
            ascii_preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in ats_bytes)
            out["ats_ascii_preview"] = ascii_preview
        except Exception:
            pass
    return out


def decode_get_version(ver_hex: str) -> Dict[str, Any]:
    b = bytes.fromhex(ver_hex)
    if len(b) < 8:
        return {"error": f"GET_VERSION requires at least 8 bytes, got {len(b)}"}

    vendor = MANUFACTURERS.get(b[1], f"Unknown (0x{b[1]:02X})")
    ptype, psub, maj, minv, ssize, proto = b[2], b[3], b[4], b[5], b[6], b[7]

    chip = "Unknown Chip"
    if b[1] == 0x04:  # NXP
        if ptype == 0x04:
            if ssize == 0x0F and proto == 0x03:
                chip = "NXP NTAG213 (144 bytes user memory)"
            elif ssize == 0x11 and proto == 0x03:
                chip = "NXP NTAG215 (504 bytes user memory — Amiibo / Type 2)"
            elif ssize == 0x13 and proto == 0x03:
                chip = "NXP NTAG216 (888 bytes user memory)"
            elif ssize == 0x0B and proto == 0x03:
                chip = "NXP NTAG210 / NTAG210u (48 bytes user memory)"
            elif psub == 0x08 or proto == 0x05:
                chip = "NXP NTAG 424 DNA (or Type 4 NTAG)"
            else:
                chip = f"NXP NTAG family (subtype=0x{psub:02X})"
        elif ptype == 0x03:
            if psub == 0x01 and ssize == 0x0B:
                chip = "NXP MIFARE Ultralight EV1 (MF0UL11, 48B user)"
            elif psub == 0x01 and ssize == 0x0E:
                chip = "NXP MIFARE Ultralight EV1 (MF0UL21, 128B user)"
            elif psub == 0x02:
                chip = "NXP MIFARE Ultralight Nano"
            elif psub == 0x0B:
                chip = "NXP MIFARE Ultralight AES"
            else:
                chip = f"NXP MIFARE Ultralight family (subtype=0x{psub:02X})"
        elif ptype == 0x01:
            gen = "EV1" if maj == 0x11 else "EV2" if maj == 0x12 else "EV3" if maj == 0x33 else f"v{maj}.{minv}"
            chip = f"NXP MIFARE DESFire {gen}"
        elif ptype == 0x08:
            chip = "NXP MIFARE DESFire Light"

    return {
        "raw": fmt_hex(ver_hex),
        "vendor": vendor,
        "identified_chip": chip,
        "product_type": f"0x{ptype:02X}",
        "product_subtype": f"0x{psub:02X}",
        "version": f"{maj}.{minv}",
        "storage_decode": STORAGE_CODES.get(ssize, f"Unknown storage byte 0x{ssize:02X}"),
        "protocol": (
            "ISO/IEC 14443-3A (Type 2)" if proto == 0x03
            else "ISO/IEC 14443-3A & 14443-4 (Type 4)" if proto == 0x05
            else f"0x{proto:02X}"
        ),
    }


def decode_ndef(ndef_hex: str) -> List[Dict[str, Any]]:
    data = bytes.fromhex(ndef_hex)
    idx = 0
    records = []
    tnf_names = {
        0x00: "Empty",
        0x01: "NFC Forum Well-Known Type",
        0x02: "Media-Type (RFC 2046 MIME)",
        0x03: "Absolute URI",
        0x04: "NFC Forum External Type",
        0x05: "Unknown",
        0x06: "Unchanged (chunk)",
    }

    while idx < len(data):
        hdr = data[idx]
        idx += 1
        sr = bool(hdr & 0x10)
        il = bool(hdr & 0x08)
        tnf = hdr & 0x07

        type_len = data[idx]
        idx += 1
        if sr:
            payload_len = data[idx]
            idx += 1
        else:
            payload_len = int.from_bytes(data[idx : idx + 4], "big")
            idx += 4

        id_len = 0
        if il:
            id_len = data[idx]
            idx += 1

        rec_type = data[idx : idx + type_len]
        idx += type_len
        rec_id = data[idx : idx + id_len]
        idx += id_len
        payload = data[idx : idx + payload_len]
        idx += payload_len

        type_str = rec_type.decode("ascii", errors="replace")
        decoded_payload = payload.hex().upper()
        if tnf == 0x01 and type_str == "U" and payload:
            code = payload[0]
            prefix = URI_PREFIXES[code] if code < len(URI_PREFIXES) else ""
            decoded_payload = prefix + payload[1:].decode("utf-8", errors="replace")
        elif tnf == 0x01 and type_str == "T" and payload:
            lang_len = payload[0] & 0x3F
            enc = "utf-16" if (payload[0] & 0x80) else "utf-8"
            lang = payload[1 : 1 + lang_len].decode("ascii", errors="replace")
            text = payload[1 + lang_len :].decode(enc, errors="replace")
            decoded_payload = f"[{lang}] {text}"
        elif tnf in (0x02, 0x03, 0x04):
            decoded_payload = payload.decode("utf-8", errors="replace")

        records.append({
            "tnf": tnf_names.get(tnf, f"0x{tnf:02X}"),
            "type": type_str,
            "id": rec_id.hex().upper() if rec_id else None,
            "payload_bytes": payload_len,
            "decoded": decoded_payload,
        })
        if hdr & 0x40:  # ME flag
            break
    return records


def extract_from_log(text: str) -> Dict[str, Optional[str]]:
    patterns = {
        "uid": r"(?:UID|ID)\s*[:=]\s*([0-9A-Fa-f]{2}(?:[:\s-]?[0-9A-Fa-f]{2}){3,9})",
        "atqa": r"(?:ATQA|SENS_RES)\s*[:=]\s*(?:0x)?([0-9A-Fa-f]{2}[\s:-]?[0-9A-Fa-f]{2})",
        "sak": r"(?:SAK|SEL_RES)\s*[:=]\s*(?:0x)?([0-9A-Fa-f]{2})",
        "ats": r"ATS\s*[:=]\s*([0-9A-Fa-f]{2}(?:[\s:-]?[0-9A-Fa-f]{2}){1,30})",
        "version": r"(?:GET_VERSION|Version)\s*[:=]\s*([0-9A-Fa-f]{2}(?:[\s:-]?[0-9A-Fa-f]{2}){7})",
    }
    found: Dict[str, Optional[str]] = {}
    for k, pat in patterns.items():
        m = re.search(pat, text, re.IGNORECASE)
        found[k] = clean_hex(m.group(1)) if m else None
    return found


def render_markdown(report: Dict[str, Any]) -> str:
    lines = ["# NFC RF Protocol Identification Report", ""]
    if "uid" in report:
        u = report["uid"]
        lines += [
            "## 1. UID Analysis",
            f"- **UID:** `{u['hex']}` ({u['bytes']} bytes — {u['uid_type']})",
            f"- **Manufacturer:** {u['manufacturer']}",
        ]
        if "printed_number_candidates" in u:
            pn = u["printed_number_candidates"]
            lines += [
                f"- **4B Big-Endian Dec:** `{pn['4B_big_endian_dec']}` | **Little-Endian Dec:** `{pn['4B_little_endian_dec']}`",
                f"- **Wiegand-26 Candidates:** `{pn['wiegand26_be_last3B']}` (BE) / `{pn['wiegand26_le_first3B']}` (LE)",
            ]
        lines.append("")

    if "protocol" in report and report["protocol"]:
        p = report["protocol"]
        lines += [
            "## 2. ATQA / SAK / ATS Classification",
            f"- **ATQA / SAK:** `{p.get('atqa')}` / `{p.get('sak')}` ({p.get('atqa_orientation', 'canonical')})",
            f"- **Candidate Chips:** {', '.join(p.get('candidates', []))}",
        ]
        if "forum_type" in p:
            lines.append(f"- **NFC Forum / Standard:** {p['forum_type']} ({p.get('standard', '')})")
        if "phone_support" in p:
            lines.append(f"- **Phone Compatibility:** {p['phone_support']}")
        if "ats_hex" in p:
            lines.append(f"- **ATS:** `{p['ats_hex']}` (`{p.get('ats_ascii_preview', '')}`)")
        if "next_step" in p:
            lines.append(f"- **Verification Next Step:** {p['next_step']}")
        lines.append("")

    if "get_version" in report:
        gv = report["get_version"]
        lines.append("## 3. GET_VERSION Exact Chip Match")
        if "error" in gv:
            lines.append(f"- Error: {gv['error']}")
        else:
            lines += [
                f"- **Identified Chip:** **{gv['identified_chip']}**",
                f"- **Vendor:** {gv['vendor']} | **Protocol:** {gv['protocol']}",
                f"- **Storage:** {gv['storage_decode']} | **Version:** {gv['version']}",
            ]
        lines.append("")

    if "ndef" in report:
        lines.append("## 4. NDEF Records")
        for i, r in enumerate(report["ndef"], 1):
            lines.append(f"{i}. **{r['tnf']}** (`{r['type']}`, {r['payload_bytes']}B): `{r['decoded']}`")
        lines.append("")

    return "\n".join(lines).strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Decode NFC/RFID protocol bytes and logs.")
    parser.add_argument("--uid", help="UID hex bytes")
    parser.add_argument("--atqa", help="ATQA 2-byte hex")
    parser.add_argument("--sak", help="SAK 1-byte hex")
    parser.add_argument("--ats", help="ATS hex bytes")
    parser.add_argument("--version", help="8-byte NXP GET_VERSION hex")
    parser.add_argument("--ndef", help="Raw NDEF message hex")
    parser.add_argument("--parse-log", help="Path to text log exported from TagInfo/NFC Tools/nfc-list")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of Markdown")
    args = parser.parse_args()

    uid_h = clean_hex(args.uid)
    atqa_h = clean_hex(args.atqa)
    sak_h = clean_hex(args.sak)
    ats_h = clean_hex(args.ats)
    ver_h = clean_hex(args.version)
    ndef_h = clean_hex(args.ndef)

    if args.parse_log:
        log_text = Path(args.parse_log).read_text(encoding="utf-8", errors="replace")
        extracted = extract_from_log(log_text)
        uid_h = uid_h or extracted["uid"]
        atqa_h = atqa_h or extracted["atqa"]
        sak_h = sak_h or extracted["sak"]
        ats_h = ats_h or extracted["ats"]
        ver_h = ver_h or extracted["version"]

    if not any([uid_h, atqa_h, sak_h, ats_h, ver_h, ndef_h]):
        parser.error("Provide at least one of --uid, --atqa/--sak, --version, --ndef, or --parse-log.")

    report: Dict[str, Any] = {}
    if uid_h:
        report["uid"] = decode_uid(uid_h)
    if atqa_h or sak_h or ats_h:
        report["protocol"] = decode_atqa_sak(atqa_h, sak_h, ats_h)
    if ver_h:
        report["get_version"] = decode_get_version(ver_h)
    if ndef_h:
        report["ndef"] = decode_ndef(ndef_h)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
