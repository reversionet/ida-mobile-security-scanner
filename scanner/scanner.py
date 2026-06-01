"""
ida_mobile_security_scanner.py
================================
IDA Pro plugin / standalone script for identifying common mobile security
controls in iOS and Android binaries:

  - SSL / Certificate pinning
  - Jailbreak & root detection
  - Anti-debugging / anti-tamper checks
  - Emulator / simulator detection
  - Code integrity / signature checks

Compatible with IDA Pro 7.x+ and idat (headless).
Run interactively:  File → Script file → ida_mobile_security_scanner.py
Run headless:       idat -A -Sida_mobile_security_scanner.py <binary>

Author : security-researcher
License: MIT
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from typing import List, Optional

# ---------------------------------------------------------------------------
# IDA SDK import with graceful fallback for unit-testing outside IDA
# ---------------------------------------------------------------------------
try:
    import idaapi
    import idautils
    import idc
    import ida_bytes
    import ida_funcs
    import ida_name
    import ida_search
    import ida_segment
    HAS_IDA = True
except ImportError:
    HAS_IDA = False
    print("[WARN] IDA SDK not found – running in offline / test mode.")


# ===========================================================================
# Data model
# ===========================================================================

@dataclass
class Finding:
    category: str          # e.g. "SSL Pinning"
    sub_category: str      # e.g. "TrustKit"
    address: str           # hex string, e.g. "0x100012abc"
    symbol: str            # nearest symbol / function name
    detail: str            # human-readable description
    confidence: str        # HIGH | MEDIUM | LOW
    refs: List[str] = field(default_factory=list)   # cross-refs (hex strings)


# ===========================================================================
# Signature database
# ===========================================================================

# Each entry: (category, sub_category, confidence, [string / symbol patterns])
# Patterns are compiled as case-insensitive regex against:
#   • imported / exported symbol names
#   • string literals in the binary

SIGNATURES: list[tuple[str, str, str, list[str]]] = [

    # ── SSL / Certificate Pinning ──────────────────────────────────────────
    ("SSL Pinning", "NSURLSession / NSURLConnection delegate",
     "HIGH", [
         r"URLSession:didReceiveChallenge:completionHandler:",
         r"connection:willSendRequestForAuthenticationChallenge:",
         r"evaluateServerTrust",
     ]),
    ("SSL Pinning", "TrustKit",
     "HIGH", [
         r"TrustKit",
         r"TSKPinningValidator",
         r"TSKSPKIHashCache",
         r"kTSKPublicKeyHashes",
     ]),
    ("SSL Pinning", "OkHttp / Conscrypt (Android)",
     "HIGH", [
         r"okhttp3\.CertificatePinner",
         r"CertificatePinner\$Builder",
         r"okhttp3\.OkHttpClient\$Builder\.certificatePinner",
         r"javax\.net\.ssl\.X509TrustManager",
     ]),
    ("SSL Pinning", "Alamofire / ServerTrustPolicy (iOS)",
     "HIGH", [
         r"ServerTrustPolicy",
         r"pinnedCertificates",
         r"pinnedPublicKeys",
         r"AlamofireServerTrustManager",
     ]),
    ("SSL Pinning", "AFNetworking (iOS)",
     "HIGH", [
         r"AFSSLPinningMode",
         r"AFServerTrustIsValid",
         r"pinnedCertificates",
     ]),
    ("SSL Pinning", "Low-level SecTrust / X.509",
     "MEDIUM", [
         r"SecTrustEvaluate",
         r"SecCertificateCopyData",
         r"SecTrustCopyPublicKey",
         r"X509_get_pubkey",
         r"SSL_CTX_set_verify",
         r"SSL_CTX_set_cert_verify_callback",
     ]),
    ("SSL Pinning", "React Native / Expo",
     "MEDIUM", [
         r"RCTHTTPRequestHandler",
         r"expo-network",
         r"ssl_pinning",
     ]),

    # ── Jailbreak / Root Detection ─────────────────────────────────────────
    ("Jailbreak Detection", "Cydia / Substrate artefacts",
     "HIGH", [
         r"/Applications/Cydia\.app",
         r"/Library/MobileSubstrate/",
         r"MobileSubstrate",
         r"CydiaSubstrate",
         r"substrate\.h",
         r"com\.saurik\.substrate",
     ]),
    ("Jailbreak Detection", "Jailbreak file-system paths",
     "HIGH", [
         r"/bin/bash",
         r"/usr/sbin/sshd",
         r"/etc/apt",
         r"/private/var/lib/apt",
         r"/var/lib/cydia",
         r"/tmp/cydia\.log",
         r"/.installed_unc0ver",
         r"/.bootstrapped_electra",
         r"/usr/bin/cycript",
     ]),
    ("Jailbreak Detection", "Root / su (Android)",
     "HIGH", [
         r"/system/xbin/su",
         r"/system/bin/su",
         r"com\.noshufou\.android\.su",
         r"com\.koushikdutta\.superuser",
         r"eu\.chainfire\.supersu",
         r"com\.topjohnwu\.magisk",
         r"MagiskManager",
     ]),
    ("Jailbreak Detection", "fork / sandbox escape check",
     "MEDIUM", [
         r"\bfork\b",
         r"sandbox_check",
         r"sandbox_init",
     ]),
    ("Jailbreak Detection", "DTSandbox / Liberty Lite artefacts",
     "MEDIUM", [
         r"DTSandbox",
         r"LibertyLite",
         r"Shadow",
     ]),
    ("Jailbreak Detection", "canOpenURL jailbreak schemes",
     "MEDIUM", [
         r"cydia://",
         r"sileo://",
         r"zbra://",
     ]),

    # ── Anti-debugging / Anti-tamper ───────────────────────────────────────
    ("Anti-Debug", "ptrace attach prevention",
     "HIGH", [
         r"\bptrace\b",
         r"PT_DENY_ATTACH",
         r"PTRACE_TRACEME",
     ]),
    ("Anti-Debug", "sysctl process-info check",
     "HIGH", [
         r"\bsysctl\b",
         r"P_TRACED",
         r"CTL_KERN.*PROC",
     ]),
    ("Anti-Debug", "dyld image / library integrity",
     "MEDIUM", [
         r"_dyld_get_image_name",
         r"_dyld_image_count",
         r"dyld_shared_cache",
         r"MobileHooker",
         r"libcycript",
     ]),
    ("Anti-Debug", "Android Debug.isDebuggerConnected",
     "HIGH", [
         r"isDebuggerConnected",
         r"android\.os\.Debug",
         r"waitForDebugger",
     ]),
    ("Anti-Debug", "Frida / Gadget detection",
     "HIGH", [
         r"frida",
         r"FridaGadget",
         r"gum-js-loop",
         r"gmain",
         r"frida-agent",
     ]),

    # ── Emulator / Simulator Detection ─────────────────────────────────────
    ("Emulator Detection", "iOS Simulator artefacts",
     "HIGH", [
         r"TARGET_IPHONE_SIMULATOR",
         r"__IPHONE_OS_VERSION",
         r"SIMULATOR_DEVICE_NAME",
         r"/Applications/Xcode\.app",
     ]),
    ("Emulator Detection", "Android emulator / AVD checks",
     "HIGH", [
         r"generic.*x86",
         r"android\.os\.Build.*FINGERPRINT.*generic",
         r"goldfish",
         r"ranchu",
         r"isEmulator",
         r"Build\.HARDWARE.*vbox",
         r"Build\.MODEL.*Emulator",
     ]),

    # ── Code Integrity / Signature Checks ──────────────────────────────────
    ("Integrity Check", "iOS code-signing / entitlements",
     "MEDIUM", [
         r"SecStaticCodeCheckValidity",
         r"SecCodeCopySigningInformation",
         r"kSecCSDefaultFlags",
     ]),
    ("Integrity Check", "Android PackageManager signature",
     "HIGH", [
         r"getPackageInfo.*GET_SIGNATURES",
         r"PackageInfo\.signatures",
         r"Signature\.toByteArray",
         r"CertificateFactory.*X\.509",
     ]),
    ("Integrity Check", "File-hash / CRC self-check",
     "LOW", [
         r"CRC32",
         r"MD5.*self",
         r"SHA256.*bundle",
     ]),
]


# ===========================================================================
# Scanner core
# ===========================================================================

class MobileSecurityScanner:
    """Scans the currently loaded IDA database for mobile security patterns."""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.findings: List[Finding] = []
        self._compiled = [
            (cat, sub, conf, [re.compile(p, re.IGNORECASE) for p in pats])
            for cat, sub, conf, pats in SIGNATURES
        ]

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg)

    @staticmethod
    def _addr_str(ea: int) -> str:
        return f"0x{ea:x}"

    @staticmethod
    def _nearest_name(ea: int) -> str:
        if not HAS_IDA:
            return "<unknown>"
        func = ida_funcs.get_func(ea)
        if func:
            name = ida_name.get_name(func.start_ea)
            if name:
                return name
        name = ida_name.get_name(ea)
        return name if name else "<unknown>"

    @staticmethod
    def _xrefs_to(ea: int) -> List[str]:
        if not HAS_IDA:
            return []
        return [MobileSecurityScanner._addr_str(x.frm)
                for x in idautils.XrefsTo(ea, 0)]

    # ------------------------------------------------------------------
    # Scanning strategies
    # ------------------------------------------------------------------

    def _scan_strings(self) -> None:
        """Match signatures against string literals in the binary."""
        if not HAS_IDA:
            print("[SKIP] String scan requires IDA.")
            return
        print("[*] Scanning string literals …")
        for s in idautils.Strings():
            value = str(s)
            ea = s.ea
            for cat, sub, conf, patterns in self._compiled:
                for pat in patterns:
                    if pat.search(value):
                        self.findings.append(Finding(
                            category=cat,
                            sub_category=sub,
                            address=self._addr_str(ea),
                            symbol=self._nearest_name(ea),
                            detail=f"String literal matched /{pat.pattern}/: {value!r}",
                            confidence=conf,
                            refs=self._xrefs_to(ea),
                        ))
                        self._log(f"  [{conf}] {cat} / {sub} @ {self._addr_str(ea)}: {value!r}")

    def _scan_names(self) -> None:
        """Match signatures against all named symbols (imports, exports, stubs)."""
        if not HAS_IDA:
            print("[SKIP] Name scan requires IDA.")
            return
        print("[*] Scanning symbol names …")
        for ea, name in idautils.Names():
            for cat, sub, conf, patterns in self._compiled:
                for pat in patterns:
                    if pat.search(name):
                        self.findings.append(Finding(
                            category=cat,
                            sub_category=sub,
                            address=self._addr_str(ea),
                            symbol=name,
                            detail=f"Symbol name matched /{pat.pattern}/",
                            confidence=conf,
                            refs=self._xrefs_to(ea),
                        ))
                        self._log(f"  [{conf}] {cat} / {sub} @ {self._addr_str(ea)}: {name}")

    def _scan_imports(self) -> None:
        """Iterate all import modules and their entries."""
        if not HAS_IDA:
            print("[SKIP] Import scan requires IDA.")
            return
        print("[*] Scanning imports …")
        num_modules = idaapi.get_import_module_qty()
        for i in range(num_modules):
            module_name = idaapi.get_import_module_name(i)

            def imp_cb(ea, name, ordinal):
                if not name:
                    return True
                full = f"{module_name}!{name}" if module_name else name
                for cat, sub, conf, patterns in self._compiled:
                    for pat in patterns:
                        if pat.search(full):
                            self.findings.append(Finding(
                                category=cat,
                                sub_category=sub,
                                address=self._addr_str(ea),
                                symbol=full,
                                detail=f"Import matched /{pat.pattern}/",
                                confidence=conf,
                                refs=self._xrefs_to(ea),
                            ))
                            self._log(f"  [{conf}] {cat} / {sub} @ {self._addr_str(ea)}: {full}")
                return True

            idaapi.enum_import_names(i, imp_cb)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(self) -> List[Finding]:
        """Execute all scan strategies and return de-duplicated findings."""
        self._scan_names()
        self._scan_imports()
        self._scan_strings()
        self._deduplicate()
        return self.findings

    def _deduplicate(self) -> None:
        seen: set[tuple] = set()
        unique: List[Finding] = []
        for f in self.findings:
            key = (f.category, f.sub_category, f.address, f.detail)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.findings = unique

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def print_summary(self) -> None:
        print("\n" + "=" * 72)
        print("  Mobile Security Scanner – Results")
        print("=" * 72)
        if not self.findings:
            print("  No findings.")
            return

        by_cat: dict[str, list[Finding]] = {}
        for f in self.findings:
            by_cat.setdefault(f.category, []).append(f)

        for cat, items in sorted(by_cat.items()):
            print(f"\n  [{cat}]  ({len(items)} finding(s))")
            print("  " + "-" * 68)
            for f in items:
                print(f"    {f.confidence:<6} {f.address}  {f.symbol}")
                print(f"           {f.sub_category}")
                print(f"           {f.detail}")
                if f.refs:
                    refs_str = ", ".join(f.refs[:5])
                    if len(f.refs) > 5:
                        refs_str += f" … (+{len(f.refs)-5} more)"
                    print(f"           XREFs: {refs_str}")

        print(f"\n  Total: {len(self.findings)} finding(s) across {len(by_cat)} category(ies)")
        print("=" * 72 + "\n")

    def save_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump([asdict(f) for f in self.findings], fh, indent=2)
        print(f"[+] JSON report saved → {path}")

    def save_csv(self, path: str) -> None:
        if not self.findings:
            return
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(asdict(self.findings[0]).keys()))
            writer.writeheader()
            for f in self.findings:
                row = asdict(f)
                row["refs"] = "; ".join(row["refs"])
                writer.writerow(row)
        print(f"[+] CSV report saved  → {path}")


# ===========================================================================
# IDA entry point
# ===========================================================================

def main() -> None:
    scanner = MobileSecurityScanner(verbose=True)

    if HAS_IDA:
        input_path = idc.get_input_file_path()
        base_name  = os.path.splitext(os.path.basename(input_path))[0]
        out_dir    = os.path.dirname(input_path)
    else:
        base_name = "offline_test"
        out_dir   = "."

    findings = scanner.run()
    scanner.print_summary()

    json_out = os.path.join(out_dir, f"{base_name}_security_scan.json")
    csv_out  = os.path.join(out_dir, f"{base_name}_security_scan.csv")
    scanner.save_json(json_out)
    scanner.save_csv(csv_out)

    if HAS_IDA:
        # Auto-comment each finding address in the IDA database
        for f in findings:
            ea = int(f.address, 16)
            existing = idc.get_cmt(ea, 0) or ""
            tag = f"[MSS] {f.category} – {f.sub_category} ({f.confidence})"
            if tag not in existing:
                idc.set_cmt(ea, (existing + " | " + tag).strip(" |"), 0)
        print("[+] IDA comments applied to all finding addresses.")


if __name__ == "__main__":
    main()
