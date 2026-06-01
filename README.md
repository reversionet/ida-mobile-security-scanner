# 🔍 ida-mobile-security-scanner

> IDA Pro script for identifying SSL pinning, jailbreak/root detection, anti-debugging, emulator detection, and code integrity controls in iOS and Android binaries.

---

## Overview

`ida_mobile_security_scanner.py` is a research-grade IDA Pro script that automates the discovery of common mobile security controls during binary analysis and penetration testing engagements.

Instead of manually grepping through thousands of symbols and strings, the scanner applies a curated signature database across three scan strategies — symbol names, imports, and string literals — then auto-comments every finding directly in the IDA database and exports JSON + CSV reports.

---

## Features

| Category | What it finds |
|---|---|
| **SSL / Certificate Pinning** | TrustKit, AFNetworking, Alamofire, OkHttp, NSURLSession delegates, raw SecTrust, React Native |
| **Jailbreak & Root Detection** | Cydia/Substrate artefacts, jailbreak filesystem paths, `su` / Magisk (Android), sandbox checks, canOpenURL schemes |
| **Anti-Debug / Anti-Tamper** | `ptrace` / `PT_DENY_ATTACH`, `sysctl` process-trace checks, dyld integrity, `Debug.isDebuggerConnected`, Frida/Gadget detection |
| **Emulator / Simulator Detection** | iOS Simulator build flags, Android AVD/goldfish/ranchu fingerprints |
| **Code Integrity Checks** | iOS `SecStaticCode`, Android `PackageManager` signature checks, CRC/hash self-checks |

Additional capabilities:
- **Cross-reference resolution** — lists every address that calls into a flagged symbol
- **Confidence levels** (HIGH / MEDIUM / LOW) per finding
- **IDA auto-commenting** — annotates each flagged address in the disassembly view
- **JSON + CSV export** for integration with reporting pipelines
- **Headless support** — runs via `idat -A` in CI/CD or batch workflows
- **Offline / test mode** — importable outside IDA for unit testing

---

## Requirements

- IDA Pro 7.x or later (IDA Free works for basic use)
- Python 3.8+ (bundled with IDA)
- No external dependencies — only the IDA SDK and Python standard library

---

## Installation

```bash
git clone https://github.com/your-handle/ida-mobile-security-scanner.git
```

Copy or symlink the script into your IDA scripts directory, or run it directly from any path.

---

## Usage

### Interactive (IDA GUI)

1. Open your iOS / Android binary in IDA and let auto-analysis complete.
2. `File` → `Script file…` → select `ida_mobile_security_scanner.py`
3. Results appear in the **Output** window; reports are saved alongside the input binary.

### Headless / Batch

```bash
# iOS ARM64 binary
idat64 -A -Sida_mobile_security_scanner.py MyApp.ipa

# Android native library
idat -A -Sida_mobile_security_scanner.py libapp.so

# With a custom output directory (set IDA_OUTPUT_DIR env var if desired)
idat64 -A -Sida_mobile_security_scanner.py target.macho
```

### Output

Two files are written next to the input binary:

```
target_security_scan.json   ← structured findings (address, symbol, detail, XREFs …)
target_security_scan.csv    ← same data, spreadsheet-friendly
```

Console summary example:

```
========================================================================
  Mobile Security Scanner – Results
========================================================================

  [SSL Pinning]  (3 finding(s))
  --------------------------------------------------------------------
    HIGH   0x100012abc  -[TSKPinningValidator evaluateServerTrust:forHostname:]
           TrustKit
           Symbol name matched /TSKPinningValidator/
           XREFs: 0x100004f20, 0x100005a14

  [Jailbreak Detection]  (2 finding(s))
  ...

  Total: 7 finding(s) across 3 category(ies)
========================================================================
```

---

## Extending the Signature Database

All signatures live in the `SIGNATURES` list at the top of the script — no external files needed.

```python
SIGNATURES = [
    # (category, sub_category, confidence, [regex patterns])
    ("SSL Pinning", "My Custom Library", "HIGH", [
        r"MyLibSSLPinner",
        r"pinCertificate:",
    ]),
    ...
]
```

Patterns are matched as **case-insensitive regular expressions** against symbol names, import names, and string literals. Add, remove, or adjust entries freely.

---

## JSON Report Schema

```json
[
  {
    "category":     "SSL Pinning",
    "sub_category": "TrustKit",
    "address":      "0x100012abc",
    "symbol":       "-[TSKPinningValidator evaluateServerTrust:forHostname:]",
    "detail":       "Symbol name matched /TSKPinningValidator/",
    "confidence":   "HIGH",
    "refs":         ["0x100004f20", "0x100005a14"]
  }
]
```

---

## Typical Workflow

```
Load binary in IDA
       │
       ▼
Run ida_mobile_security_scanner.py
       │
       ├─► Review auto-comments in disassembly
       ├─► Open JSON/CSV in your reporting tool
       └─► Navigate to HIGH-confidence findings first
               │
               ├─► SSL Pinning → identify bypass hook targets
               ├─► Jailbreak Detection → map all detection branches
               └─► Anti-Debug → locate ptrace / sysctl call sites
```

---

## Disclaimer

This tool is intended for **authorised security assessments, penetration testing, and academic research only**.  
Do not use it against applications or systems you do not have explicit written permission to test.  
The authors accept no liability for misuse.

---

## License

MIT 
