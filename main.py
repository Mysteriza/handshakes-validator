#!/usr/bin/env python3
"""
Handshake Validator — CLI tool to validate WPA/WPA2 handshake pcap files.

Checks pcap files for valid EAPOL handshakes (M1+M2 required, M3+M4 optional)
before using them in cracking tools.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Optional

from colorama import Fore, Style, init as colorama_init

from scapy.all import rdpcap
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt
from scapy.layers.eap import EAPOL, EAPOL_KEY

colorama_init(autoreset=True)

# Force UTF-8 output so Unicode characters render everywhere
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]

HANDSHAKES_DIR = Path(__file__).resolve().parent / "handshakes"


# ─── Model ───────────────────────────────────────────────────────────────────

@dataclass
class EAPOLMessage:
    msg_type: str          # M1 / M2 / M3 / M4
    source_mac: str
    dest_mac: str
    bssid: str
    key_ack: bool
    has_key_mic: bool
    install: bool
    secure: bool
    key_type: str          # Pairwise / Group
    descriptor_version: int
    key_length: int
    replay_counter: int
    nonce: bytes
    mic: bytes
    key_data_len: int
    timestamp: float       # seconds since pcap start


@dataclass
class HandshakeResult:
    filename: str = ""
    filepath: str = ""
    ssid: str = ""         # empty if not found
    bssid: str = ""        # from M1 addr2
    sta_mac: str = ""      # from M2 addr2
    messages: list[EAPOLMessage] = field(default_factory=list)
    has_m1: bool = False
    has_m2: bool = False
    has_m3: bool = False
    has_m4: bool = False
    error: Optional[str] = None

    @property
    def is_valid(self) -> bool:
        return self.has_m1 and self.has_m2

    def m1(self) -> Optional[EAPOLMessage]:
        return next((m for m in self.messages if m.msg_type == "M1"), None)

    def m2(self) -> Optional[EAPOLMessage]:
        return next((m for m in self.messages if m.msg_type == "M2"), None)


# ─── Analyzer ────────────────────────────────────────────────────────────────

class HandshakeAnalyzer:
    KEY_TYPE_MAP = {0: "Group/SMK", 1: "Pairwise"}
    VERSION_MAP = {
        1: "HMAC-MD5+RC4",
        2: "HMAC-SHA1-128+AES-128",
        3: "AES-128-CMAC",
    }

    @staticmethod
    def _classify(ek: EAPOL_KEY) -> str:
        """Classify EAPOL_KEY as M1/M2/M3/M4 based on flag bits."""
        ack = bool(ek.key_ack)
        mic = bool(ek.has_key_mic)
        ins = bool(ek.install)
        sec = bool(ek.secure)

        if ack and not mic and not ins and not sec:
            return "M1"
        if not ack and mic and not ins and not sec:
            return "M2"
        if ack and mic and ins and sec:
            return "M3"
        if not ack and mic and not ins and sec:
            return "M4"
        return "Unknown"

    @staticmethod
    def _extract_ssid(packets) -> str:
        for pkt in packets:
            if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
                elt = pkt.getlayer(Dot11Elt)
                while elt:
                    if elt.ID == 0:
                        try:
                            return elt.info.decode("utf-8", errors="replace").strip()
                        except Exception:
                            pass
                    elt = elt.payload
        return ""

    @staticmethod
    def _format_mac(mac_bytes) -> str:
        if isinstance(mac_bytes, str):
            return mac_bytes
        return ":".join(f"{b:02x}" for b in mac_bytes).upper()

    def analyze(self, filepath: str) -> HandshakeResult:
        path = Path(filepath)
        result = HandshakeResult(
            filename=path.name,
            filepath=str(path.resolve()),
        )

        try:
            packets = rdpcap(str(path))
        except Exception as e:
            result.error = f"Failed to read pcap: {e}"
            return result

        if len(packets) == 0:
            result.error = "Empty pcap file"
            return result

        result.ssid = self._extract_ssid(packets)
        if not result.ssid:
            # Fallback: try to extract SSID from the filename pattern
            stem = path.stem
            for prefix in ("HS_", "handshake_", "wpa_"):
                if stem.lower().startswith(prefix):
                    stem = stem[len(prefix):]
                    break
            result.ssid = stem.replace("_", " ").replace("-", " ").strip()

        first_ts = float(packets[0].time) if hasattr(packets[0], "time") else 0.0

        for pkt in packets:
            if not pkt.haslayer(EAPOL_KEY):
                continue

            ek = pkt[EAPOL_KEY]
            dot11 = pkt[Dot11]

            msg_type = self._classify(ek)
            if msg_type == "Unknown":
                continue

            ts = float(pkt.time - first_ts) if hasattr(pkt, "time") else 0.0

            # Determine MACs from 802.11 header
            # For data frames: addr1=RA/DA, addr2=TA/SA, addr3=BSSID/DA
            if pkt.FCfield & 0x02:  # from DS
                src = dot11.addr2
                dst = dot11.addr1
                bssid = dot11.addr2 if not (pkt.FCfield & 0x01) else dot11.addr3
            elif pkt.FCfield & 0x01:  # to DS
                src = dot11.addr2
                dst = dot11.addr3
                bssid = dot11.addr1
            else:
                src = dot11.addr2
                dst = dot11.addr1
                bssid = dot11.addr3

            msg = EAPOLMessage(
                msg_type=msg_type,
                source_mac=self._format_mac(src),
                dest_mac=self._format_mac(dst),
                bssid=self._format_mac(bssid),
                key_ack=bool(ek.key_ack),
                has_key_mic=bool(ek.has_key_mic),
                install=bool(ek.install),
                secure=bool(ek.secure),
                key_type=self.KEY_TYPE_MAP.get(
                    int(ek.key_type) if hasattr(ek.key_type, "__int__") else ek.key_type,
                    str(ek.key_type),
                ),
                descriptor_version=int(ek.key_descriptor_type_version),
                key_length=int(ek.key_length) if ek.key_length else 0,
                replay_counter=int(ek.key_replay_counter),
                nonce=bytes(ek.key_nonce),
                mic=bytes(ek.key_mic),
                key_data_len=int(ek.key_data_length) if ek.key_data_length else 0,
                timestamp=ts,
            )
            result.messages.append(msg)

            if msg_type == "M1":
                result.has_m1 = True
                if not result.bssid:
                    result.bssid = msg.bssid
            elif msg_type == "M2":
                result.has_m2 = True
                if not result.sta_mac:
                    result.sta_mac = msg.source_mac
            elif msg_type == "M3":
                result.has_m3 = True
            elif msg_type == "M4":
                result.has_m4 = True

        return result


# ─── Display ─────────────────────────────────────────────────────────────────

class Display:
    SYM_CHECK = f"{Fore.GREEN}\u2713{Style.RESET_ALL}"
    SYM_CROSS = f"{Fore.RED}\u2717{Style.RESET_ALL}"
    SYM_BULLET = f"{Fore.CYAN}\u25B8{Style.RESET_ALL}"

    @staticmethod
    def _check(condition: bool) -> str:
        return Display.SYM_CHECK if condition else Display.SYM_CROSS

    @staticmethod
    def _line(char: str = "\u2500", count: int = 54) -> str:
        return f"{Fore.CYAN}{char * count}{Style.RESET_ALL}"

    @staticmethod
    def _format_nonce(nonce: bytes) -> str:
        if not nonce or all(b == 0 for b in nonce):
            return f"{Fore.YELLOW}(empty){Style.RESET_ALL}"
        h = nonce.hex()
        return f"{h[:16]}...{h[-16:]}"

    @staticmethod
    def _format_mic(mic: bytes) -> str:
        if not mic or all(b == 0 for b in mic):
            return f"{Fore.YELLOW}(not set){Style.RESET_ALL}"
        return mic.hex()

    @staticmethod
    def _format_duration(seconds: float) -> str:
        td = timedelta(seconds=seconds)
        total = td.total_seconds()
        if total < 1:
            return f"{total * 1000:.1f} ms"
        return str(td).split(".")[0]

    @classmethod
    def file_header(cls, index: int, total: int, filename: str) -> None:
        print()
        cls._section(f"File {index}/{total}")
        print(f"  {Fore.CYAN}{filename}{Style.RESET_ALL}")
        print()

    @classmethod
    def _section(cls, title: str) -> None:
        print(f"  {Fore.WHITE}{Style.BRIGHT}{title}{Style.RESET_ALL}")
        print(f"  {cls._line()}")

    @classmethod
    def checklist(cls, result: HandshakeResult) -> None:
        cls._section("Handshake Checklist")
        print(f"    {cls._check(result.has_m1)}  M1 (AP Nonce - first message from the router)")
        print(f"    {cls._check(result.has_m2)}  M2 (STA Nonce + MIC - response from the client, proves password knowledge)")
        print(f"    {cls._check(result.has_m3)}  M3 (Install Key - router confirms the handshake is complete)")
        print(f"    {cls._check(result.has_m4)}  M4 (Acknowledge - client confirms key installation)")
        verdict = (
            f"{Fore.GREEN}{Style.BRIGHT}\u2713 VALID{Style.RESET_ALL}  Ready for cracking (M1 + M2 present)"
            if result.is_valid
            else f"{Fore.RED}{Style.BRIGHT}\u2717 INVALID{Style.RESET_ALL}  Cannot be used for cracking (missing M1 or M2)"
        )
        print(f"    {cls._line(char='\u2500', count=24)}")
        print(f"    {verdict}")
        print()

    @classmethod
    def network_info(cls, result: HandshakeResult) -> None:
        cls._section("Network Info")
        ssid_display = result.ssid if result.ssid else f"{Fore.YELLOW}(not found in pcap){Style.RESET_ALL}"
        print(f"    {cls.SYM_BULLET} SSID (WiFi name)          : {ssid_display}")
        bssid_disp = result.bssid if result.bssid else f"{Fore.YELLOW}(unknown){Style.RESET_ALL}"
        print(f"    {cls.SYM_BULLET} BSSID (router MAC)        : {bssid_disp}")
        sta_disp = result.sta_mac if result.sta_mac else f"{Fore.YELLOW}(unknown){Style.RESET_ALL}"
        print(f"    {cls.SYM_BULLET} STA (client/phone MAC)    : {sta_disp}")
        print(f"    {cls.SYM_BULLET} File size                 : {Path(result.filepath).stat().st_size / 1024:.1f} KB")
        print()

    @classmethod
    def message_detail(cls, msg: EAPOLMessage, idx: int) -> None:
        color = Fore.GREEN if msg.msg_type in ("M1", "M2") else Fore.CYAN
        label = {"M1": "M1 (router \u2192 client, contains ANonce)",
                 "M2": "M2 (client \u2192 router, contains SNonce + MIC)",
                 "M3": "M3 (router \u2192 client, installs the key)",
                 "M4": "M4 (client \u2192 router, acknowledges key)"}.get(msg.msg_type, msg.msg_type)
        print(f"    {color}{Style.BRIGHT}{label}{Style.RESET_ALL}  "
              f"{Fore.CYAN}[+{Display._format_duration(msg.timestamp)}]{Style.RESET_ALL}")
        print(f"       {cls.SYM_BULLET} From           : {msg.source_mac}")
        print(f"       {cls.SYM_BULLET} To             : {msg.dest_mac}")
        print(f"       {cls.SYM_BULLET} Key type       : {msg.key_type}")
        print(f"       {cls.SYM_BULLET} Cipher version : {msg.descriptor_version} "
              f"({HandshakeAnalyzer.VERSION_MAP.get(msg.descriptor_version, 'Unknown')})")
        print(f"       {cls.SYM_BULLET} Flags          : ACK={int(msg.key_ack)} "
              f"MIC={int(msg.has_key_mic)} INST={int(msg.install)} SEC={int(msg.secure)}")
        print(f"       {cls.SYM_BULLET} Replay counter : {msg.replay_counter}")
        if msg.msg_type in ("M1", "M3"):
            print(f"       {cls.SYM_BULLET} ANonce         : {Display._format_nonce(msg.nonce)} "
                  f"{Fore.CYAN}(random number from router){Style.RESET_ALL}")
        else:
            print(f"       {cls.SYM_BULLET} SNonce         : {Display._format_nonce(msg.nonce)} "
                  f"{Fore.CYAN}(random number from client){Style.RESET_ALL}")
        if msg.mic and any(b != 0 for b in msg.mic):
            print(f"       {cls.SYM_BULLET} MIC            : {Display._format_mic(msg.mic)} "
                  f"{Fore.CYAN}(proof of password knowledge){Style.RESET_ALL}")
        print(f"       {cls.SYM_BULLET} Key length     : {msg.key_length}")
        print(f"       {cls.SYM_BULLET} Key data       : {msg.key_data_len} bytes")
        print()

    @classmethod
    def messages(cls, messages: list[EAPOLMessage]) -> None:
        if not messages:
            print(f"    {Fore.YELLOW}No WPA/WPA2 handshake messages found in this file.{Style.RESET_ALL}\n")
            return
        cls._section("EAPOL Messages")
        for idx, msg in enumerate(messages, 1):
            cls.message_detail(msg, idx)

    @classmethod
    def summary(cls, results: list[HandshakeResult]) -> None:
        total = len(results)
        valid = sum(1 for r in results if r.is_valid)
        invalid = total - valid
        print()
        cls._section("Summary")
        print(f"  Total files scanned : {Fore.CYAN}{total}{Style.RESET_ALL}")
        print(f"  Valid handshakes    : {Fore.GREEN}{valid}{Style.RESET_ALL}")
        print(f"  Invalid handshakes  : {Fore.RED}{invalid}{Style.RESET_ALL}")
        print()
        if invalid:
            print(f"  {Fore.YELLOW}Invalid files:{Style.RESET_ALL}")
            for r in results:
                if not r.is_valid:
                    missing = []
                    if not r.has_m1:
                        missing.append("M1")
                    if not r.has_m2:
                        missing.append("M2")
                    reason = f"missing {', '.join(missing)}"
                    if r.error:
                        reason = r.error
                    print(f"    {Fore.RED}\u2717{Style.RESET_ALL} {r.filename} \u2014 {reason}")
        print()


# ─── Main ────────────────────────────────────────────────────────────────────

def ensure_handshakes_dir() -> Path:
    HANDSHAKES_DIR.mkdir(parents=True, exist_ok=True)
    return HANDSHAKES_DIR


def get_pcap_files(directory: Path) -> list[Path]:
    exts = {".pcap", ".pcapng", ".cap"}
    return sorted(
        f for f in directory.iterdir()
        if f.is_file() and f.suffix.lower() in exts
    )


def scan_all() -> list[HandshakeResult]:
    ensure_handshakes_dir()
    files = get_pcap_files(HANDSHAKES_DIR)
    if not files:
        print(f"\n  {Fore.YELLOW}+-+ WARNING +-+{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|  No capture files found!{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|  The 'handshakes/' folder is empty.{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|  Place your .pcap / .pcapng / .cap files in:{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|    {HANDSHAKES_DIR.resolve()}{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|  Then run this tool again.{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}|{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}+-+{Style.RESET_ALL}\n")
        sys.exit(1)

    analyzer = HandshakeAnalyzer()
    results: list[HandshakeResult] = []

    print()
    print(f"  {Fore.WHITE}{Style.BRIGHT}Handshake Validator{Style.RESET_ALL}")
    print(f"  {Fore.CYAN}Scanning {len(files)} file(s) in {HANDSHAKES_DIR}{Style.RESET_ALL}")
    print(f"  {Display._line()}")

    for idx, fpath in enumerate(files, 1):
        Display.file_header(idx, len(files), fpath.name)
        result = analyzer.analyze(str(fpath))
        results.append(result)

        Display.checklist(result)
        Display.network_info(result)
        Display.messages(result.messages)

        if result.error:
            print(f"  {Fore.RED}Error: {result.error}{Style.RESET_ALL}\n")

    Display.summary(results)
    return results


def main() -> None:
    try:
        scan_all()
    except KeyboardInterrupt:
        print(f"\n  {Fore.YELLOW}Interrupted.{Style.RESET_ALL}")
        sys.exit(130)


if __name__ == "__main__":
    main()
