#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║                                                                          ║
# ║    ██████╗ ████████╗██████╗  █████╗  ██████╗███████╗██╗  ██╗            ║
# ║   ██╔═══██╗╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝╚██╗██╔╝           ║
# ║   ██║   ██║   ██║   ██████╔╝███████║██║     █████╗   ╚███╔╝            ║
# ║   ██║   ██║   ██║   ██╔══██╗██╔══██║██║     ██╔══╝   ██╔██╗            ║
# ║   ╚██████╔╝   ██║   ██║  ██║██║  ██║╚██████╗███████╗██╔╝ ██╗           ║
# ║    ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝╚═╝  ╚═╝          ║
# ║                                                                          ║
# ║   Tool        : OTraceX — Advanced TCP Path Tracer                       ║
# ║   Category    : ORecon / Network Intelligence                            ║
# ║   Purpose     : TCP session-based traceroute through firewalls           ║
# ║   Developer   : khaled.s.haddad                                          ║
# ║   Website     : owlsec.org                                               ║
# ║   Version     : 2.0.0                                                     ║
# ║   Year        : 2026                                                     ║
# ║   Platform    : Debian Linux / OwlOS                                     ║
# ║                                                                          ║
# ║   Requirements: pip install scapy  |  Must run as root                   ║
# ╚══════════════════════════════════════════════════════════════════════════╝

import os
import sys
import json
import csv
import time
import signal
import socket
import random
import hashlib
import threading
import subprocess
import ipaddress
import re
import io
import html
import atexit
import argparse
import warnings
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Tuple, Any
from pathlib import Path

# ── Scapy ──────────────────────────────────────────────────────────────────
SCAPY_OK = False
warnings.filterwarnings("ignore", message=".*TripleDES.*")
try:
    from scapy.all import (
        IP, IPerror, TCP, ICMP, UDP, Raw,
        AsyncSniffer, L3RawSocket, conf as scapy_conf
    )
    from scapy.sendrecv import sndrcv
    scapy_conf.verb = 0
    SCAPY_OK = True
except ImportError:
    pass

# ─── VERSION ───────────────────────────────────────────────────────────────
VERSION   = "2.0.0"
TOOL_NAME = "OTraceX"
DEVELOPER = "khaled.s.haddad"
WEBSITE   = "owlsec.org"
PLATFORM  = "OwlOS / Debian Linux"

# ─── COLORS ────────────────────────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    BLUE    = "\033[94m"
    INVERT  = "\033[7m"
    UNDER   = "\033[4m"
    BG_DARK = "\033[48;5;235m"

# No colours in pipes and files, nor when the user does not want them
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

def c(text: Any, *clrs: str) -> str:
    return "".join(clrs) + str(text) + C.RESET if USE_COLOR else str(text)

def printable(text: str) -> str:
    """Names from the network without control characters."""
    return "".join(ch if ch.isprintable() else "?" for ch in text)

def strip_ansi(text: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', text)

def visible_len(text: str) -> int:
    return len(strip_ansi(text))

# ─── TERMINAL SIZE ─────────────────────────────────────────────────────────
def term_width() -> int:
    try:
        return os.get_terminal_size().columns
    except Exception:
        return 80

# ─── BANNER ────────────────────────────────────────────────────────────────
BANNER_ART = r"""
  ██████╗ ████████╗██████╗  █████╗  ██████╗███████╗██╗  ██╗
 ██╔═══██╗╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝╚██╗██╔╝
 ██║   ██║   ██║   ██████╔╝███████║██║     █████╗   ╚███╔╝ 
 ██║   ██║   ██║   ██╔══██╗██╔══██║██║     ██╔══╝   ██╔██╗ 
 ╚██████╔╝   ██║   ██║  ██║██║  ██║╚██████╗███████╗██╔╝ ██╗
  ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝╚═╝  ╚═╝"""

def banner():
    w = max(term_width(), 64)
    print(c(BANNER_ART, C.CYAN))
    print()
    print(c(f"  {'Advanced TCP Session Traceroute  ' + VERSION:^{w-4}}", C.MAGENTA, C.BOLD))
    print(c(f"  {'Firewall Bypass · RTT/Jitter/Loss · Hop Analysis · Export':^{w-4}}", C.WHITE))
    print()
    print(
        "  " + c("Developer : ", C.DIM, C.WHITE) + c(DEVELOPER, C.CYAN) +
        c("   │   ", C.DIM) +
        c("Website : ", C.DIM, C.WHITE) + c(WEBSITE, C.CYAN) +
        c("   │   ", C.DIM) +
        c("Platform : ", C.DIM, C.WHITE) + c(PLATFORM, C.DIM, C.WHITE)
    )
    print()
    warnings = []
    if not SCAPY_OK:
        warnings.append(c("  [!] Scapy not found — run:  pip install scapy", C.YELLOW))
    if os.geteuid() != 0:
        warnings.append(c("  [!] Root privileges required for raw sockets", C.ORANGE))
    for w_line in warnings:
        print(w_line)
    if warnings:
        print()
    print(c("─" * max(term_width(), 64), C.CYAN))
    print()

# ─── HELP ──────────────────────────────────────────────────────────────────
def show_help():
    W = 70
    sep_top   = "╔" + "═" * W + "╗"
    sep_mid   = "╠" + "═" * W + "╣"
    sep_sub   = "╟" + "─" * W + "╢"
    sep_bot   = "╚" + "═" * W + "╝"

    def hline(text: str, color1=C.WHITE, bold=False):
        raw   = "  " + text
        pad   = W - visible_len(raw)
        inner = (C.BOLD if bold else "") + color1 + raw + " " * max(pad, 0) + C.RESET
        print(c("║", C.CYAN) + inner + c("║", C.CYAN))

    def blank():
        print(c("║", C.CYAN) + " " * W + c("║", C.CYAN))

    def section_hdr(title: str):
        print(c(sep_sub, C.CYAN))
        raw   = "  ▸ " + title
        pad   = W - visible_len(raw)
        inner = C.YELLOW + C.BOLD + raw + " " * max(pad, 0) + C.RESET
        print(c("║", C.CYAN) + inner + c("║", C.CYAN))
        blank()

    def item(key: str, val: str, kc=C.CYAN, vc=C.WHITE):
        raw   = "    " + key
        kpad  = 22 - visible_len(raw)
        vraw  = " " * max(kpad, 1) + val
        full  = raw + vraw
        pad   = W - visible_len(full)
        inner = kc + raw + C.RESET + vc + vraw + " " * max(pad, 0) + C.RESET
        print(c("║", C.CYAN) + inner + c("║", C.CYAN))

    def note(text: str):
        raw = "    ⚑ " + text
        pad = W - visible_len(raw)
        inner = C.DIM + raw + " " * max(pad, 0) + C.RESET
        print(c("║", C.CYAN) + inner + c("║", C.CYAN))

    print()
    print(c(sep_top, C.CYAN))
    # Title bar
    title_raw = f"  {TOOL_NAME} {VERSION}  ─  Help & Reference"
    tpad = W - visible_len(title_raw)
    print(c("║", C.CYAN) +
          c(title_raw, C.BOLD, C.WHITE) + " " * max(tpad, 0) +
          c("║", C.CYAN))
    sub_raw = f"  {WEBSITE}"
    spad = W - visible_len(sub_raw)
    print(c("║", C.CYAN) +
          c(sub_raw, C.DIM) + " " * max(spad, 0) +
          c("║", C.CYAN))
    blank()

    # ── HOW IT WORKS ──
    section_hdr("HOW IT WORKS")
    steps = [
        ("Step 1", "OTraceX opens a TCP session, or waits for one of yours"),
        ("",       "  Example:  nc example.com 80    OR    curl -v example.com"),
        ("Step 2", "It reads the numbers of the established session"),
        ("Step 3", "It sends old bytes of the session again, TTL = 1, 2, 3 …"),
        ("Step 4", "ICMP time-exceeded replies identify each hop"),
        ("Step 5", "The target acknowledges them and ignores the bytes: the end"),
    ]
    for k, v in steps:
        if k:
            item(k, v, kc=C.CYAN)
        else:
            hline(v, C.DIM)
    blank()

    # ── MENU OPTIONS ──
    section_hdr("MENU OPTIONS")
    menu = [
        ("[1]", "Start Trace",     "TCP session-based — bypasses firewalls / NAT"),
        ("[2]", "Quick Trace",     "ICMP-based fallback — no active session needed"),
        ("[3]", "UDP Trace",       "UDP probe mode — port 33434+ by default"),
        ("[4]", "Interface List",  "Enumerate local network interfaces + state"),
        ("[5]", "View Last Hops",  "Full hop table from the last completed trace"),
        ("[6]", "Export Results",  "Save to JSON / CSV / TXT / HTML / XML"),
        ("[7]", "Ping Sweep",      "Quick ICMP reachability sweep of a range"),
        ("[8]", "AS Lookup",       "ASN / Org info for all hops in last trace"),
        ("[9]", "Compare Traces",  "Other hops, other length of two saved traces"),
        ("[H]", "Help",            "This reference page"),
        ("[0]", "Exit",            "Quit OTraceX"),
    ]
    for num, name, desc in menu:
        item(f"{num} {name}", desc)
    blank()

    # ── METRICS ──
    section_hdr("METRICS EXPLAINED")
    metrics = [
        ("RTT min/avg/max", "Round-trip time in milliseconds per hop"),
        ("Jitter",          "Avg RTT variation between consecutive probes"),
        ("Loss %",          "Percentage of probes lost at each hop"),
        ("PTR / Hostname",  "Reverse-DNS lookup of hop IP"),
        ("ASN / Org",       "Autonomous System Number and organisation name"),
        ("Country",         "Where the network is registered (AS lookup)"),
    ]
    for k, v in metrics:
        item(k, v)
    blank()

    # ── EXPORT FORMATS ──
    section_hdr("EXPORT FORMATS")
    fmts = [
        ("JSON",  "Full structured data — machine-readable"),
        ("CSV",   "Spreadsheet-compatible — per-hop rows"),
        ("TXT",   "Human-readable plain-text report"),
        ("HTML",  "One self-contained page"),
        ("XML",   "Enterprise / SIEM-compatible format"),
    ]
    for k, v in fmts:
        item(k, v)
    blank()

    # ── RTT COLOUR KEY ──
    section_hdr("RTT COLOUR CODING")
    rtt_keys = [
        (c("● GREEN",  C.GREEN),  "< 10 ms   — excellent"),
        (c("● YELLOW", C.YELLOW), "10–49 ms  — good"),
        (c("● ORANGE", C.ORANGE), "50–149 ms — moderate"),
        (c("● RED",    C.RED),    "≥ 150 ms  — high latency"),
    ]
    for col, desc in rtt_keys:
        hline(col + c(f"  {desc}", C.DIM))
    blank()

    # ── TIPS ──
    section_hdr("TIPS & BEST PRACTICES")
    tips = [
        "Use port 80 / 443 / 22 to bypass stateless packet filters.",
        "Increase retries to 3–5 for lossy or congested links.",
        "Compare with an earlier trace to see where a path changed.",
        "UDP Trace is useful when ICMP is filtered end-to-end.",
        "Export to HTML for a shareable visual report.",
        "Everything also works from the terminal: OTraceX --help",
    ]
    for t in tips:
        note(t)
    blank()

    # ── REQUIREMENTS ──
    section_hdr("REQUIREMENTS")
    reqs = [
        ("Python",  "3.8 or later"),
        ("Scapy",   "pip install scapy          (required)"),
        ("Root",    "sudo / root — raw socket / packet injection"),
        ("OS",      "Linux (OwlOS / Debian recommended)"),
    ]
    for k, v in reqs:
        item(k, v)
    blank()

    print(c(sep_bot, C.CYAN))
    print()

# ─── UI HELPERS ────────────────────────────────────────────────────────────
def clear():
    os.system("clear")

def pause():
    try:
        input(c("\n  [↩] Press Enter to continue...", C.YELLOW))
    except EOFError:
        pass

def print_header(title: str, subtitle: str = ""):
    w = max(term_width(), 64)
    print()
    print(c("╔" + "═" * (w - 2) + "╗", C.CYAN))
    t = f"  {TOOL_NAME} {VERSION}  ─  {title}"
    tpad = (w - 2) - visible_len(t) - 1
    print(c("║", C.CYAN) + c(t, C.BOLD, C.CYAN) +
          " " * max(tpad, 0) + c("║", C.CYAN))
    if subtitle:
        s = f"  {subtitle}"
        spad = (w - 2) - visible_len(s) - 1
        print(c("║", C.CYAN) + c(s, C.DIM) +
              " " * max(spad, 0) + c("║", C.CYAN))
    print(c("╚" + "═" * (w - 2) + "╝", C.CYAN))

def section(title: str):
    print()
    print(c(f"  ┌─ {title}", C.YELLOW, C.BOLD))

def row(key: str, val: Any, width: int = 22, val_color: str = None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + c("│", C.YELLOW) + "  " +
          c(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          c(str(val), vc))

def ok(msg: str):
    print("  " + c("[✔]", C.GREEN)  + "  " + c(msg, C.WHITE))

def err(msg: str):
    print("  " + c("[✘]", C.RED)    + "  " + c(msg, C.RED))

def warn(msg: str):
    print("  " + c("[!]", C.ORANGE) + "  " + c(msg, C.YELLOW))

def nfo(msg: str):
    print("  " + c("[*]", C.CYAN)   + "  " + c(msg, C.DIM, C.WHITE))


def ask(prompt: str, default: str = "") -> str:
    dflt = f" [{default}]" if default else ""
    val  = input(c("  [»] ", C.YELLOW) + c(f"{prompt}{dflt}: ", C.WHITE)).strip()
    return val or default

def ask_int(prompt: str, default: int, lo: int = 1, hi: int = 65535) -> int:
    while True:
        raw = ask(prompt, str(default))
        if raw.isdigit() and lo <= int(raw) <= hi:
            return int(raw)
        warn(f"Enter a number between {lo} and {hi}")

def ask_float(prompt: str, default: float) -> float:
    raw = ask(prompt, str(default))
    try:
        if 0.05 <= float(raw) <= 60:
            return float(raw)
    except ValueError:
        pass
    warn(f"Not usable, using {default:g}")
    return default

def ask_choice(prompt: str, choices: List[str], default: str = "") -> str:
    """Prompt until the user enters one of the valid choices."""
    choices_lower = [x.lower() for x in choices]
    while True:
        val = ask(prompt, default).lower()
        if val in choices_lower:
            return val
        warn(f"Valid options: {' / '.join(choices)}")

def _spinner(msg: str, stop_ev: threading.Event):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    i = 0
    while not stop_ev.is_set():
        print(c(f"  [{frames[i % len(frames)]}] ", C.CYAN) +
              c(msg, C.DIM, C.WHITE), end="\r", flush=True)
        time.sleep(0.1)
        i += 1
    print(" " * (len(msg) + 14), end="\r")

def rtt_color(rtt: float) -> str:
    if rtt <= 0:   return C.DIM
    if rtt < 10:   return C.GREEN
    if rtt < 50:   return C.YELLOW
    if rtt < 150:  return C.ORANGE
    return C.RED

def loss_color(loss: float) -> str:
    if loss == 0:  return C.GREEN
    if loss < 5:   return C.YELLOW
    if loss < 20:  return C.ORANGE
    return C.RED

def progress_bar(value: float, total: float, width: int = 20,
                 clr: str = C.GREEN) -> str:
    if total <= 0:
        return c("[" + "─" * width + "]", C.DIM)
    pct   = min(value / total, 1.0)
    filled = int(pct * width)
    bar = "█" * filled + "░" * (width - filled)
    return c("[", C.DIM) + c(bar, clr) + c("]", C.DIM)

# ═══════════════════════════════════════════════════════════════════════════
#   DATA MODELS
# ═══════════════════════════════════════════════════════════════════════════

class HopStatus(Enum):
    UNKNOWN    = "unknown"
    RESPONDING = "responding"
    TIMEOUT    = "timeout"
    TARGET     = "target"
    FILTERED   = "filtered"

class TraceMode(Enum):
    TCP  = "tcp"
    ICMP = "icmp"
    UDP  = "udp"


@dataclass
class HopInfo:
    ttl:         int
    ip:          str
    hostname:    Optional[str]  = None
    asn:         Optional[str]  = None
    org:         Optional[str]  = None
    country:     Optional[str]  = None
    city:        Optional[str]  = None
    rtt_min:     float          = float("inf")
    rtt_max:     float          = 0.0
    rtt_avg:     float          = 0.0
    rtt_samples: List[float]    = field(default_factory=list)
    pkts_sent:   int            = 0
    pkts_recv:   int            = 0
    status:      HopStatus      = HopStatus.UNKNOWN
    other_ips:   List[str]      = field(default_factory=list)   # several routers answer

    def add_answer(self, ip: str, rtt: float, status: HopStatus):
        if self.ip == "*":
            self.ip = ip
        elif ip != self.ip and ip not in self.other_ips:
            self.other_ips.append(ip)
        if self.status != HopStatus.TARGET:
            self.status = status
        self.add_rtt(rtt)

    def add_rtt(self, rtt: float):
        self.rtt_samples.append(rtt)
        self.rtt_min = min(self.rtt_min, rtt)
        self.rtt_max = max(self.rtt_max, rtt)
        self.rtt_avg = sum(self.rtt_samples) / len(self.rtt_samples)
        self.pkts_recv += 1

    @property
    def loss(self) -> float:
        if not self.pkts_sent:
            return 0.0
        return (self.pkts_sent - self.pkts_recv) / self.pkts_sent * 100

    @property
    def jitter(self) -> float:
        s = self.rtt_samples
        if len(s) < 2:
            return 0.0
        return sum(abs(s[i] - s[i-1]) for i in range(1, len(s))) / (len(s) - 1)

    def to_dict(self) -> dict:
        return {
            "ttl":        self.ttl,
            "ip":         self.ip,
            "hostname":   self.hostname,
            "asn":        self.asn,
            "org":        self.org,
            "country":    self.country,
            "city":       self.city,
            "rtt_min_ms": round(self.rtt_min, 3) if self.rtt_min != float("inf") else None,
            "rtt_avg_ms": round(self.rtt_avg, 3),
            "rtt_max_ms": round(self.rtt_max, 3),
            "jitter_ms":  round(self.jitter, 3),
            "loss_pct":   round(self.loss, 2),
            "pkts_sent":  self.pkts_sent,
            "pkts_recv":  self.pkts_recv,
            "status":     self.status.value,
            "other_ips":  self.other_ips,
        }


@dataclass
class TCPSession:
    session_id: str
    src_ip:     str
    src_port:   int
    dst_ip:     str
    dst_port:   int
    seq:        int = 0
    ack:        int = 0
    window:     int = 8192
    state:      int = 0   # 0=none 1=SYN 2=SYN-ACK 3=established 4=closed

    def __post_init__(self):
        if not self.session_id:
            self.session_id = hashlib.md5(
                f"{self.src_ip}:{self.src_port}-"
                f"{self.dst_ip}:{self.dst_port}-"
                f"{time.time()}".encode()
            ).hexdigest()[:10]


@dataclass
class TraceResult:
    target:      str
    target_ip:   str
    port:        int
    iface:       str
    mode:        TraceMode
    start_time:  float
    end_time:    float = 0.0
    hops:        Dict[int, HopInfo] = field(default_factory=dict)
    probes_sent: int = 0
    probes_recv: int = 0
    retries:     int = 2
    max_ttl:     int = 30
    notes:       str = ""

    @property
    def total_hops(self) -> int:
        return len(self.hops)

    @property
    def reached(self) -> bool:
        return any(h.status == HopStatus.TARGET for h in self.hops.values())

    @property
    def duration(self) -> float:
        return (self.end_time or time.time()) - self.start_time

    @property
    def success_rate(self) -> float:
        if not self.probes_sent:
            return 0.0
        return self.probes_recv / self.probes_sent * 100

    @property
    def avg_rtt(self) -> float:
        rtts = [h.rtt_avg for h in self.hops.values()
                if h.status in (HopStatus.RESPONDING, HopStatus.TARGET)]
        return sum(rtts) / len(rtts) if rtts else 0.0

    def to_dict(self) -> dict:
        return {
            "tool":        TOOL_NAME,
            "version":     VERSION,
            "developer":   DEVELOPER,
            "website":     WEBSITE,
            "generated":   datetime.now().isoformat(timespec="seconds"),
            "target":      self.target,
            "target_ip":   self.target_ip,
            "port":        self.port,
            "mode":        self.mode.value,
            "interface":   self.iface,
            "duration_s":  round(self.duration, 2),
            "reached":     self.reached,
            "total_hops":  self.total_hops,
            "probes_sent": self.probes_sent,
            "probes_recv": self.probes_recv,
            "success_pct": round(self.success_rate, 1),
            "avg_rtt_ms":  round(self.avg_rtt, 2),
            "notes":       self.notes,
            "hops":        [h.to_dict() for _, h in sorted(self.hops.items())],
        }


# ═══════════════════════════════════════════════════════════════════════════
#   SESSION SNIFFER
# ═══════════════════════════════════════════════════════════════════════════

class SessionSniffer:
    """Passively sniff TCP 3-way handshake and maintain live session state."""

    def __init__(self, target_ip: str, port: int,
                 iface: str, verbose: bool = False):
        self.target_ip = target_ip
        self.port      = port
        self.iface     = iface
        self.verbose   = verbose
        self.session:  Optional[TCPSession] = None
        self._lock     = threading.Lock()
        self._sniffer  = None

    def _handle(self, pkt):
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return
        ip_l  = pkt[IP]
        tcp_l = pkt[TCP]
        to_t   = (ip_l.dst == self.target_ip and tcp_l.dport == self.port)
        from_t = (ip_l.src == self.target_ip and tcp_l.sport == self.port)
        if not (to_t or from_t):
            return
        flags = int(tcp_l.flags)
        SYN, ACK, PSH, RST, FIN = 0x02, 0x10, 0x08, 0x04, 0x01
        with self._lock:
            if self.session is None:
                if to_t and (flags & SYN) and not (flags & ACK):
                    self.session = TCPSession(
                        session_id="",
                        src_ip=ip_l.src, src_port=tcp_l.sport,
                        dst_ip=ip_l.dst, dst_port=tcp_l.dport,
                        seq=(tcp_l.seq + 1) % 2**32, window=tcp_l.window, state=1)
                    if self.verbose:
                        nfo(f"SYN  {ip_l.src}:{tcp_l.sport} → {self.target_ip}:{self.port}")
                return
            s = self.session
            if from_t and (flags & SYN) and (flags & ACK) and s.state == 1:
                s.ack   = (tcp_l.seq + 1) % 2**32
                s.state = 2
                if self.verbose:
                    nfo("SYN-ACK received — handshake in progress")
            elif to_t and (flags & ACK) and not (flags & PSH) and s.state == 2:
                s.seq   = tcp_l.seq
                s.state = 3
                if self.verbose:
                    ok(f"Session established — ID {s.session_id}")
            elif s.state == 3:
                if (to_t and tcp_l.sport != s.src_port) or (from_t and tcp_l.dport != s.src_port):
                    return
                # real length: short frames carry padding
                pl = ip_l.len - ip_l.ihl * 4 - tcp_l.dataofs * 4
                end = (tcp_l.seq + pl) % 2**32
                if to_t and 0 < (end - s.seq) % 2**32 < 2**31:
                    s.seq = end
                elif from_t and 0 < (end - s.ack) % 2**32 < 2**31:
                    s.ack = end
                # Detect graceful close / reset
                if (flags & FIN) or (flags & RST):
                    s.state = 4

    def start(self):
        """Returns when the sniffer really listens; raises OSError."""
        ready = threading.Event()
        self._sniffer = AsyncSniffer(
            iface=self.iface, filter=f"tcp and host {self.target_ip} and port {self.port}",
            prn=self._handle, store=False, started_callback=ready.set)
        self._sniffer.start()
        if not ready.wait(10):
            raise OSError(f"cannot listen on {self.iface}")

    def stop(self):
        try:
            self._sniffer.stop()
        except Exception:           # it has ended by itself
            pass

    def wait_established(self, timeout: float = 60.0) -> Optional[TCPSession]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._lock:
                if self.session and self.session.state == 3:
                    return self.session
            time.sleep(0.2)
        return None


# ═══════════════════════════════════════════════════════════════════════════
#   TRACE ENGINE
# ═══════════════════════════════════════════════════════════════════════════
def _open_socket(iface: str):
    """Socket for whole IP packets. The kernel finds the next hop, so that an
    address nobody has does not hold up the others."""
    sock = L3RawSocket(iface=iface)
    sock.outs.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\0")
    return sock


_ctrl_c = threading.Event()         # the packet library keeps Ctrl+C to itself


def _ask_all(sock, probes: List[Any], timeout: float, inter: float) -> List[Tuple[Any, Any, float]]:
    """(probe, answer, milliseconds) of the probes that are answered."""
    _ctrl_c.clear()
    answered, _ = sndrcv(sock, probes, timeout=timeout, inter=inter, verbose=0)
    if _ctrl_c.is_set():
        raise KeyboardInterrupt
    return [(sent, got, max(0.0, (float(got.time) - float(sent.sent_time)) * 1000)) for sent, got in answered]


_names: Dict[str, Optional[str]] = {}
_name_pool = ThreadPoolExecutor(max_workers=16)


def _ptr(ip: str) -> None:
    try:
        _names[ip] = printable(socket.gethostbyaddr(ip)[0])
    except OSError:
        _names[ip] = None


def _add_names(hops: List[HopInfo], patience: float = 1.5) -> None:
    """Reverse DNS; a silent name server delays a hop only once and shortly."""
    jobs = [_name_pool.submit(_ptr, h.ip) for h in hops if h.ip != "*" and h.ip not in _names]
    if jobs:
        wait(jobs, timeout=patience)
    for h in hops:
        h.hostname = _names.get(h.ip)


def _finish_hop(result: TraceResult, hop: HopInfo, rdns: bool) -> bool:
    """Count and print a hop; True when the trace ends here."""
    result.probes_sent += hop.pkts_sent
    result.probes_recv += hop.pkts_recv
    if hop.status == HopStatus.TIMEOUT:
        _print_hop_timeout(hop.ttl)
        return False
    if rdns:
        _add_names([hop])
    _print_hop_live(hop)
    return hop.status in (HopStatus.TARGET, HopStatus.FILTERED)


def _status_of(answer, target_ip: str) -> HopStatus:
    """What an answer to a probe means."""
    if answer.haslayer(ICMP):
        kind, code = answer[ICMP].type, answer[ICMP].code
        if kind == 11:
            return HopStatus.RESPONDING
        if kind == 3 and not (code in (2, 3) and answer[IP].src == target_ip):
            return HopStatus.FILTERED       # a router says that it goes no further
    return HopStatus.TARGET


class _Identities:
    """IP identification numbers. Routers return the first 28 bytes of a probe
    for sure, and this number is in them."""

    def __init__(self):
        self.last = random.randrange(1, 40000)

    def next(self) -> int:
        self.last = self.last % 65535 + 1
        return self.last


def _simple_trace(result: TraceResult, make_probe, timeout: float, rdns: bool) -> TraceResult:
    """ICMP and UDP: all probes of a hop at once, then the next hop."""
    ids  = _Identities()
    sock = _open_socket(result.iface)
    try:
        for ttl in range(1, result.max_ttl + 1):
            hop = result.hops[ttl] = HopInfo(ttl=ttl, ip="*", status=HopStatus.TIMEOUT)
            probes = [IP(dst=result.target_ip, ttl=ttl, id=ids.next()) / make_probe() for _ in range(result.retries + 1)]
            hop.pkts_sent = len(probes)
            for _, received, rtt in _ask_all(sock, probes, timeout, 0.02):
                hop.add_answer(received[IP].src, rtt, _status_of(received, result.target_ip))
            if _finish_hop(result, hop, rdns):
                break
    except KeyboardInterrupt:
        _interrupted(result)
    finally:
        sock.close()
    result.end_time = time.time()
    return result


def _interrupted(result: TraceResult) -> None:
    print()
    warn("Stopped — the hops found so far are kept")
    result.notes = "interrupted"
    last = max(result.hops, default=0)
    if last and result.hops[last].status == HopStatus.TIMEOUT:
        del result.hops[last]           # it had not been given its time


def icmp_trace(target_ip: str, iface: str, max_ttl: int = 30,
               timeout: float = 2.0, retries: int = 2,
               rdns: bool = True) -> TraceResult:
    result = TraceResult(target=target_ip, target_ip=target_ip, port=0, iface=iface, mode=TraceMode.ICMP,
                         start_time=time.time(), retries=retries, max_ttl=max_ttl)
    section("Live Hop Table  (ICMP mode)")
    _print_hop_header()
    number, sequence = random.randrange(1, 65536), iter(range(1, 65536))
    return _simple_trace(result, lambda: ICMP(id=number, seq=next(sequence)), timeout, rdns)


def udp_trace(target_ip: str, iface: str, start_port: int = 33434,
              max_ttl: int = 30, timeout: float = 2.0,
              retries: int = 2, rdns: bool = True) -> TraceResult:
    result = TraceResult(target=target_ip, target_ip=target_ip, port=start_port, iface=iface, mode=TraceMode.UDP,
                         start_time=time.time(), retries=retries, max_ttl=max_ttl)
    section("Live Hop Table  (UDP mode)")
    _print_hop_header()
    source, port = random.randrange(40000, 60000), iter(range(start_port, 65536))
    return _simple_trace(result, lambda: UDP(sport=source, dport=next(port)), timeout, rdns)


class ProbeEngine:
    """Probes inside an established TCP session.

    Each probe repeats the byte before the next one that the session will send.
    A firewall sees traffic of the session; the target acknowledges the old
    byte and throws it away, so the session itself is not disturbed."""

    def __init__(self, sniffer: SessionSniffer, result: TraceResult, timeout: float = 3.0, rdns: bool = True):
        self.sniffer  = sniffer
        self.sess     = sniffer.session
        self.result   = result
        self.timeout  = timeout
        self.rdns     = rdns
        self._sent:   Dict[int, Tuple[HopInfo, float]] = {}
        self._hop:    Optional[HopInfo] = None
        self._lock    = threading.Lock()
        self._answer  = threading.Event()
        self._socket  = _open_socket(result.iface)

    def _send(self, hop: HopInfo, number: int) -> None:
        s = self.sess
        packet = (IP(src=s.src_ip, dst=s.dst_ip, ttl=hop.ttl, id=number) /
                  TCP(sport=s.src_port, dport=s.dst_port, seq=(s.seq - 1) % 2**32, ack=s.ack,
                      flags="PA", window=s.window) / Raw(b"\0"))
        hop.pkts_sent += 1
        with self._lock:            # the answer waits until the probe is noted
            self._socket.send(packet)
            self._sent[number] = (hop, float(packet.sent_time))

    def _receive(self, pkt) -> None:
        if not pkt.haslayer(IP):
            return
        now, ip = float(pkt.time), pkt[IP]
        with self._lock:
            if pkt.haslayer(ICMP) and pkt.haslayer(IPerror):
                inner = pkt[IPerror]
                if inner.dst != self.sess.dst_ip or inner.id not in self._sent:
                    return
                hop, sent = self._sent.pop(inner.id)
                hop.add_answer(ip.src, max(0.0, (now - sent) * 1000), _status_of(pkt, self.sess.dst_ip))
            elif pkt.haslayer(TCP) and self._hop:
                tcp = pkt[TCP]
                length = ip.len - ip.ihl * 4 - tcp.dataofs * 4
                if (ip.src, tcp.sport, tcp.dport) != (self.sess.dst_ip, self.sess.dst_port, self.sess.src_port) \
                        or length or int(tcp.flags) & 0x17 != 0x10:
                    return
                # an acknowledgement answers the oldest probe of this hop
                mine = [n for n, (hop, _) in self._sent.items() if hop is self._hop]
                if not mine:
                    return
                hop, sent = self._sent.pop(mine[0])
                hop.add_answer(ip.src, max(0.0, (now - sent) * 1000), HopStatus.TARGET)
            else:
                return
        self._answer.set()

    def run(self) -> TraceResult:
        section("Live Hop Table  (TCP mode)")
        _print_hop_header()
        result, ids, ready = self.result, _Identities(), threading.Event()
        listener = AsyncSniffer(iface=result.iface, prn=self._receive, store=False, started_callback=ready.set,
                                filter=f"icmp or (tcp and src host {self.sess.dst_ip} and port {self.sess.dst_port})")
        listener.start()
        ready.wait(10)
        try:
            for ttl in range(1, result.max_ttl + 1):
                if self.sess.state != 3:
                    result.notes = "the session was closed during the trace"
                    warn("The TCP session was closed — trace ends here")
                    break
                hop = result.hops[ttl] = HopInfo(ttl=ttl, ip="*", status=HopStatus.TIMEOUT)
                self._hop = hop
                for _ in range(result.retries + 1):
                    self._send(hop, ids.next())
                    time.sleep(random.uniform(0.05, 0.15))
                deadline = time.time() + self.timeout
                while hop.pkts_recv < hop.pkts_sent and time.time() < deadline:
                    self._answer.wait(0.05)
                    self._answer.clear()
                self._hop = None
                if _finish_hop(result, hop, self.rdns):
                    break
        except KeyboardInterrupt:
            _interrupted(result)
        finally:
            self._socket.close()
            try:
                listener.stop()
            except Exception:       # it has ended by itself
                pass
        result.end_time = time.time()
        return result


def tcp_trace(target_ip: str, port: int, iface: str, max_ttl: int = 30, timeout: float = 3.0, retries: int = 2,
              rdns: bool = True, wait_for_user: float = 0) -> TraceResult:
    """Trace inside a TCP session: one of the user if wait_for_user is a number
    of seconds, else one that is opened here. Raises OSError."""
    sniffer = SessionSniffer(target_ip, port, iface)
    sniffer.start()
    own = None
    try:
        if wait_for_user:
            stop_ev = threading.Event()
            sp = threading.Thread(target=_spinner, args=("Waiting for a TCP handshake…", stop_ev), daemon=True)
            sp.start()
            try:
                sess = sniffer.wait_established(wait_for_user)
            finally:
                stop_ev.set()
                sp.join()
        else:
            own  = socket.create_connection((target_ip, port), timeout=10)
            sess = sniffer.wait_established(5)
        if not sess:
            raise OSError(f"no TCP session to port {port} seen on {iface}")
        ok(f"Session {sess.src_ip}:{sess.src_port} → {sess.dst_ip}:{sess.dst_port}")
        result = TraceResult(target=target_ip, target_ip=target_ip, port=port, iface=iface, mode=TraceMode.TCP,
                             start_time=time.time(), retries=retries, max_ttl=max_ttl)
        return ProbeEngine(sniffer, result, timeout, rdns).run()
    finally:
        sniffer.stop()
        if own:
            own.close()


# ═══════════════════════════════════════════════════════════════════════════
#   LIVE HOP PRINTING HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _print_hop_header():
    print("  " + c("│", C.YELLOW) + "  " +
          c("St  TTL  IP Address         RTT avg    Jitter     Loss   Hostname", C.DIM))
    print("  " + c("│", C.YELLOW) + c("  " + "─" * 67, C.DIM))

def _print_hop_live(hop: HopInfo):
    rclr = rtt_color(hop.rtt_avg)
    lclr = loss_color(hop.loss)
    icon = {HopStatus.TARGET: "★", HopStatus.FILTERED: "✘"}.get(hop.status, "●")
    iclr = {HopStatus.TARGET: C.GREEN + C.BOLD, HopStatus.FILTERED: C.RED}.get(hop.status, C.CYAN)
    jit  = f"{hop.jitter:7.2f} ms" if len(hop.rtt_samples) > 1 else "    --- ms"
    hn   = c(f" {hop.hostname[:28]}", C.DIM) if hop.hostname else ""
    print("  " + c(icon, iclr) + "  " +
          c(f"{hop.ttl:<4}", C.WHITE) + " " +
          c(f"{hop.ip:<18}", C.CYAN) +
          c(f"{hop.rtt_avg:7.2f} ms", rclr) + "  " +
          c(jit, C.YELLOW) + "  " +
          c(f"{hop.loss:5.1f}%", lclr) + hn)

def _print_hop_timeout(ttl: int):
    print("  " + c("○", C.DIM) + "  " +
          c(f"{ttl:<4}", C.DIM) + " " +
          c("*                  ---        ---        ---   timeout", C.DIM))


# ═══════════════════════════════════════════════════════════════════════════
#   DISPLAY & SUMMARY
# ═══════════════════════════════════════════════════════════════════════════

def display_hops(result: TraceResult):
    if not result.hops:
        warn("No hops recorded"); return
    section("Full Hop Detail Table")
    _print_hop_header()
    for ttl, hop in sorted(result.hops.items()):
        if hop.status == HopStatus.TIMEOUT:
            _print_hop_timeout(ttl)
        else:
            _print_hop_live(hop)
            if hop.other_ips:
                print("  " + c("│", C.YELLOW) + "         " + c(f"  ↳ also {', '.join(hop.other_ips)}", C.DIM))
            if hop.hostname:
                hn_line = "         " + c(f"  ↳ {hop.hostname}", C.DIM)
                print("  " + c("│", C.YELLOW) + hn_line)
            if hop.org:
                org_line = "         " + c(f"  ↳ {hop.asn}  {hop.org}", C.DIM)
                print("  " + c("│", C.YELLOW) + org_line)
            if hop.country:
                geo_line = "         " + c(f"  ↳ registered in {hop.country}", C.DIM)
                print("  " + c("│", C.YELLOW) + geo_line)


def display_summary(result: TraceResult):
    section("Trace Summary")
    row("Destination",  f"{result.target} ({result.target_ip})")
    row("Mode",         result.mode.value.upper(), val_color=C.CYAN)
    row("Port",         str(result.port) if result.port else "—")
    row("Interface",    result.iface)
    row("Started",      datetime.fromtimestamp(result.start_time)
                             .strftime("%Y-%m-%d %H:%M:%S"))
    row("Duration",     f"{result.duration:.2f} s")
    row("Total hops",   str(result.total_hops), val_color=C.CYAN)
    row("Target",       "reached" if result.reached else "not reached", val_color=C.GREEN if result.reached else C.ORANGE)
    row("Avg RTT",
        f"{result.avg_rtt:.2f} ms" if result.avg_rtt else "—",
        val_color=rtt_color(result.avg_rtt))
    row("Probes sent",  str(result.probes_sent))
    row("Probes recv",  str(result.probes_recv),
        val_color=C.GREEN if result.probes_recv else C.DIM)
    sr = result.success_rate
    row("Success rate",
        f"{sr:.1f}%  {progress_bar(sr, 100, 16, C.GREEN if sr > 60 else C.YELLOW)}",
        val_color=C.GREEN if sr > 60 else C.YELLOW)
    if result.notes:
        row("Notes", result.notes, val_color=C.DIM)
    # Worst hops
    worst = [h for h in result.hops.values()
             if h.status == HopStatus.RESPONDING and h.rtt_avg > 0]
    if worst:
        worst_hop = max(worst, key=lambda h: h.rtt_avg)
        row("Worst hop",
            f"TTL {worst_hop.ttl}  {worst_hop.ip}  {worst_hop.rtt_avg:.2f} ms",
            val_color=rtt_color(worst_hop.rtt_avg))
    lossy = [h for h in result.hops.values() if h.loss > 0]
    if lossy:
        max_loss = max(lossy, key=lambda h: h.loss)
        row("Highest loss",
            f"TTL {max_loss.ttl}  {max_loss.ip}  {max_loss.loss:.1f}%",
            val_color=loss_color(max_loss.loss))


# ═══════════════════════════════════════════════════════════════════════════
#   HTML REPORT PARTS
# ═══════════════════════════════════════════════════════════════════════════
SEVERITY_HEX = {"critical": "#a01c1c", "high": "#d03b3b", "medium": "#d9822b",
                "low": "#c9a227", "info": "#8a8984", "good": "#2e9e4f"}

HTML_STYLE = """
:root{--bg:#f4f4f2;--surface:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--muted:#6f6e69;--line:#e2e1dc;--brand:#0e7c86;--chip:#efeeea}
@media (prefers-color-scheme:dark){:root{--bg:#111110;--surface:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--muted:#98978f;--line:#2e2e2b;--brand:#3fc1cc;--chip:#262624}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 48px}h1{margin:0;font-size:22px}h1 span{color:var(--brand)}
h2{font-size:16px;margin:26px 0 10px}.meta{color:var(--ink2);font-size:13px;margin:6px 0 20px}.meta b{color:var(--ink)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile,.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.tile .k{color:var(--ink2);font-size:12px}.tile .v{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}.tile .s{color:var(--muted);font-size:12px}
.bar{display:grid;grid-template-columns:110px 1fr 48px;align-items:center;gap:10px;margin:6px 0;font-size:13px}
.bar i{display:block;height:12px;border-radius:0 4px 4px 0;background:var(--brand);min-width:2px}.bar b{text-align:right;font-weight:400;font-variant-numeric:tabular-nums}
.tools{display:flex;gap:8px;margin-bottom:10px}.tools input{flex:1;background:var(--surface);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
.wrap{overflow-x:auto;background:var(--surface);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--ink2);font-weight:600;white-space:nowrap}table.sort th{cursor:pointer;user-select:none}tr:last-child td{border-bottom:0}
td.n{white-space:nowrap;font-variant-numeric:tabular-nums}td.b{font-family:ui-monospace,Consolas,monospace;font-size:12px;overflow-wrap:anywhere;min-width:220px}
.chip{display:inline-flex;align-items:center;gap:6px;background:var(--chip);border-radius:12px;padding:2px 9px;font-size:12px;margin:0 4px 4px 0}
.chip::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--c);flex:none}
.path{margin:8px 0;line-height:2}.path b{background:var(--chip);border-radius:8px;padding:3px 8px;font-weight:500}.path i{font-style:normal;color:var(--muted);font-size:12px;margin:0 4px}
details{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:10px 16px;margin:8px 0}summary{cursor:pointer;font-weight:600}details p{margin:8px 0}
footer{color:var(--muted);font-size:12px;margin-top:26px}
@media print{.tools{display:none}body{background:#fff}}
"""

HTML_SCRIPT = """
document.querySelectorAll('table.sort').forEach(function(t){var b=t.tBodies[0];
t.querySelectorAll('th').forEach(function(h,i){var up=false;h.addEventListener('click',function(){up=!up;
Array.from(b.rows).sort(function(x,y){var c=x.cells[i].textContent.localeCompare(y.cells[i].textContent,undefined,{numeric:true});return up?c:-c})
.forEach(function(r){b.appendChild(r)})})})});
var q=document.getElementById('q');if(q)q.addEventListener('input',function(){var s=q.value.toLowerCase();
document.querySelectorAll('table.find tbody tr, details.find').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(s)<0?'none':''})});
"""


def html_page(tool, version, credit, title, meta, body, note=""):
    """Complete page. meta: (label, value) pairs; body: ready HTML."""
    e = html.escape
    info = "<br>".join(f"{e(str(k))}: <b>{e(str(v))}</b>" for k, v in meta)
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{e(tool)} — {e(title)}</title><style>{HTML_STYLE}</style></head><body><main>\n"
            f'<h1><span>{e(tool)}</span> — {e(title)}</h1><div class="meta">{info}</div>\n{body}\n'
            f"<footer>{e(tool)} {e(version)} · {e(credit)}{' — ' + e(note) if note else ''}</footer>\n"
            f"</main><script>{HTML_SCRIPT}</script></body></html>\n")


def html_tiles(tiles):
    """tiles: (label, value, note)."""
    return '<section class="tiles">' + "".join(
        f'<div class="tile"><div class="k">{html.escape(str(k))}</div><div class="v">{html.escape(str(v))}</div>'
        f'<div class="s">{html.escape(str(s))}</div></div>' for k, v, s in tiles) + "</section>\n"


def html_bars(title, pairs, top=None):
    """Bar per (label, number); top is the full-width value."""
    top = top or max([n for _, n in pairs] or [1]) or 1
    return f'<h2>{html.escape(title)}</h2><div class="card">' + "".join(
        f'<div class="bar"><span>{html.escape(str(k))}</span><span>'
        + (f'<i style="width:{n * 100 / top:.1f}%"></i>' if n else "") + f"</span><b>{n:g}</b></div>"
        for k, n in pairs) + "</div>\n"


def html_chip(text, severity="info"):
    return (f'<span class="chip" style="--c:{SEVERITY_HEX.get(severity, SEVERITY_HEX["info"])}">'
            f"{html.escape(str(text))}</span>")


def html_table(headers, rows, find=False):
    """rows: cells as text, or (html, css class) for ready HTML."""
    def cell(c):
        return f'<td class="{c[1]}">{c[0]}</td>' if isinstance(c, tuple) else f"<td>{html.escape(str(c))}</td>"
    return (f'<div class="wrap"><table class="sort{" find" if find else ""}"><thead><tr>'
            + "".join(f"<th>{html.escape(h)}</th>" for h in headers) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(cell(c) for c in r) + "</tr>\n" for r in rows)
            + "</tbody></table></div>\n")


def html_search(placeholder):
    return (f'<div class="tools"><input id="q" type="search" placeholder="{html.escape(placeholder)}" '
            f'aria-label="Filter"></div>\n')


# ═══════════════════════════════════════════════════════════════════════════
#   EXPORT
# ═══════════════════════════════════════════════════════════════════════════

def atomic_write(path: str, text: str):
    """Write a report; the folder is created when it is missing."""
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def export_json(result: TraceResult, path: str):
    atomic_write(path, json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n")


def csv_text(header: List[str], rows: List[List[Any]]) -> str:
    buf = io.StringIO()
    w   = csv.writer(buf)
    w.writerow(header)
    # a spreadsheet must not run a host name as a formula
    w.writerows(["'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v for v in r] for r in rows)
    return buf.getvalue()


def export_csv(result: TraceResult, path: str):
    atomic_write(path, csv_text(
        ["TTL","IP","Hostname","ASN","Org","Country",
         "RTTmin_ms","RTTavg_ms","RTTmax_ms","Jitter_ms",
         "Loss_pct","PktsSent","PktsRecv","Status","OtherIPs"],
        [[h["ttl"], h["ip"], h["hostname"] or "", h["asn"] or "", h["org"] or "", h["country"] or "",
          "" if h["rtt_min_ms"] is None else h["rtt_min_ms"], h["rtt_avg_ms"], h["rtt_max_ms"], h["jitter_ms"],
          h["loss_pct"], h["pkts_sent"], h["pkts_recv"], h["status"], " ".join(h["other_ips"])]
         for h in result.to_dict()["hops"]]))


def export_txt(result: TraceResult, path: str):
    d = result.to_dict()
    lines = [
        f"{'=' * 60}",
        f"  {TOOL_NAME} {VERSION}  —  Trace Report",
        f"{'=' * 60}",
        f"Target     : {d['target']} ({d['target_ip']})",
        f"Mode       : {d['mode'].upper()}",
        f"Port       : {d['port'] or '-'}",
        f"Interface  : {d['interface']}",
        f"Generated  : {d['generated']}",
        f"Duration   : {d['duration_s']} s",
        f"Hops       : {d['total_hops']}, target {'reached' if d['reached'] else 'not reached'}",
        f"Probes     : {d['probes_sent']} sent / {d['probes_recv']} recv",
        f"Success    : {d['success_pct']}%",
        "",
        f"{'TTL':<4} {'IP':<18} {'RTTavg':>9} {'Jitter':>9} {'Loss':>7} {'Status':<12} Hostname",
        "─" * 80,
    ]
    for h in d["hops"]:
        rtt  = f"{h['rtt_avg_ms']:.2f} ms" if h['rtt_avg_ms'] else "   ---"
        jit  = f"{h['jitter_ms']:.2f} ms"  if h['jitter_ms']  else "   ---"
        loss = f"{h['loss_pct']:.1f}%"
        hn   = h["hostname"] or ""
        asn  = f"[{h['asn']} {h['org']}]" if h.get("asn") else ""
        lines.append(
            f"{h['ttl']:<4} {h['ip']:<18} {rtt:>9} {jit:>9} {loss:>7}"
            f" {h['status']:<12} {hn} {asn}"
        )
    lines += ["", "─" * 80,
              f"  Generated by {TOOL_NAME} {VERSION} — {WEBSITE}"]
    atomic_write(path, "\n".join(lines) + "\n")


def export_html(result: TraceResult, path: str):
    d = result.to_dict()
    body = html_tiles([("Hops", d["total_hops"], "target reached" if d["reached"] else "target not reached"),
                       ("Average RTT", f"{d['avg_rtt_ms']:g} ms", ""),
                       ("Answers", f"{d['success_pct']:g}%", f"{d['probes_recv']} of {d['probes_sent']} probes"),
                       ("Mode", d["mode"].upper(), f"port {d['port']}" if d["port"] else d["interface"])])
    bars = [(f"{h['ttl']}  {h['ip']}", h["rtt_avg_ms"]) for h in d["hops"] if h["pkts_recv"]]
    if bars:
        body += html_bars("Round-trip time per hop (ms)", bars).replace(
            'class="bar"', 'class="bar" style="grid-template-columns:170px 1fr 70px"')
    kinds = {"target": "good", "responding": "low", "filtered": "high"}
    body += "<h2>Hops</h2>" + html_table(
        ["TTL", "Address", "Host name", "Network", "Country", "RTT avg", "Jitter", "Loss", "Status"],
        [[(str(h["ttl"]), "n"), (html.escape(", ".join([h["ip"], *h["other_ips"]])), "n"), h["hostname"] or "",
          f"{h['asn'] or ''} {h['org'] or ''}".strip(), h["country"] or "",
          f"{h['rtt_avg_ms']:.2f} ms" if h["pkts_recv"] else "", f"{h['jitter_ms']:.2f} ms" if h["pkts_recv"] > 1 else "",
          f"{h['loss_pct']:g}%", (html_chip(h["status"], kinds.get(h["status"], "info")), "n")] for h in d["hops"]])
    atomic_write(path, html_page(TOOL_NAME, VERSION, f"{DEVELOPER} · {WEBSITE}", f"path to {d['target']}", [
        ("Address", d["target_ip"]), ("Generated", d["generated"].replace("T", " "))], body, d["notes"]))


def export_xml(result: TraceResult, path: str):
    d   = result.to_dict()
    esc = lambda v: html.escape(" ".join(v) if isinstance(v, list) else str(v))
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<trace tool="{esc(TOOL_NAME)}" version="{esc(VERSION)}" '
        f'website="{esc(WEBSITE)}">',
        f'  <meta>',
        f'    <target>{esc(d["target"])}</target>',
        f'    <target_ip>{esc(d["target_ip"])}</target_ip>',
        f'    <mode>{esc(d["mode"])}</mode>',
        f'    <port>{esc(d["port"])}</port>',
        f'    <interface>{esc(d["interface"])}</interface>',
        f'    <generated>{esc(d["generated"])}</generated>',
        f'    <duration_s>{esc(d["duration_s"])}</duration_s>',
        f'    <total_hops>{esc(d["total_hops"])}</total_hops>',
        f'    <probes_sent>{esc(d["probes_sent"])}</probes_sent>',
        f'    <probes_recv>{esc(d["probes_recv"])}</probes_recv>',
        f'    <success_pct>{esc(d["success_pct"])}</success_pct>',
        f'  </meta>',
        f'  <hops>',
    ]
    for h in d["hops"]:
        lines.append(f'    <hop ttl="{h["ttl"]}" status="{esc(h["status"])}">')
        for field_name, field_val in h.items():
            if field_name in ("ttl", "status"):
                continue
            v = "" if field_val is None else esc(field_val)
            lines.append(f'      <{field_name}>{v}</{field_name}>')
        lines.append('    </hop>')
    lines += ['  </hops>', '</trace>']
    atomic_write(path, "\n".join(lines))


def export_result(result: TraceResult, path: str):
    path = str(path)
    if   path.endswith(".json"): export_json(result, path)
    elif path.endswith(".csv"):  export_csv(result, path)
    elif path.endswith(".html"): export_html(result, path)
    elif path.endswith(".xml"):  export_xml(result, path)
    else:                        export_txt(result, path)


# ═══════════════════════════════════════════════════════════════════════════
#   AS / ORG LOOKUP  (via whois)
# ═══════════════════════════════════════════════════════════════════════════

def _asn_lookup(ip: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """(AS number, organisation, country of registration) from Team Cymru."""
    if not ipaddress.ip_address(ip).is_global:
        return None, None, None
    try:
        with socket.create_connection(("whois.cymru.com", 43), timeout=4) as sock:
            sock.sendall(f" -v -f {ip}\n".encode())
            data = b""
            while True:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                data += chunk
        # AS | IP | prefix | country | registry | allocated | name
        parts = [p.strip() for p in printable(data.decode(errors="replace").strip()).split("|")]
    except OSError:
        return None, None, None
    if len(parts) < 7 or parts[0] in ("", "NA"):
        return None, None, None
    return f"AS{parts[0]}", parts[6] or None, parts[3] or None


def add_networks(result: TraceResult) -> None:
    hops = [h for h in result.hops.values() if h.ip != "*"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        for hop, found in zip(hops, pool.map(_asn_lookup, [h.ip for h in hops])):
            hop.asn, hop.org, hop.country = found


def module_as_lookup():
    print_header("AS / Organisation Lookup", "Resolve ASN info for each hop")
    result = _state.get("result")
    if not result:
        warn("No trace results — run a trace first"); return
    section("Querying Team Cymru Whois")
    add_networks(result)
    for ttl, hop in sorted(result.hops.items()):
        if hop.ip == "*":
            continue
        tag = f"{hop.asn}  {hop.org or ''}" if hop.asn else "—"
        print("  " + c(f"TTL {ttl:<3}", C.WHITE) + "  " +
              c(f"{hop.ip:<18}", C.CYAN) + c(tag, C.YELLOW))
    ok("AS lookup complete — data stored in last trace result")


# ═══════════════════════════════════════════════════════════════════════════
#   COMPARISON OF TWO TRACES
# ═══════════════════════════════════════════════════════════════════════════
def load_trace(path: str) -> Dict[str, Any]:
    """A trace saved as JSON; raises ValueError with the reason."""
    try:
        doc = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except OSError as e:
        raise ValueError(f"cannot read {path}: {e.strerror or e}") from e
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON") from e
    if not isinstance(doc, dict) or doc.get("tool") != TOOL_NAME or not isinstance(doc.get("hops"), list):
        raise ValueError(f"{path}: not a trace saved by {TOOL_NAME}")
    return doc


def _end_of(d: Dict[str, Any]) -> Optional[int]:
    """TTL of the target, None when it was not reached."""
    return next((h["ttl"] for h in d["hops"] if h["status"] == "target"), None)


def compare_traces(old: Dict[str, Any], new: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One row per TTL. A hop is changed when none of its routers answered in
    the other trace; a silent hop proves nothing."""
    a, b = ({h["ttl"]: h for h in d["hops"]} for d in (old, new))
    rows = []
    for ttl in sorted(a.keys() | b.keys()):
        x, y = a.get(ttl), b.get(ttl)
        ips = [set() if h is None else {h["ip"], *h.get("other_ips", [])} - {"*"} for h in (x, y)]
        ends = [_end_of(d) for d in (old, new)]
        if ips[0] and ips[1]:
            change = "" if ips[0] & ips[1] else "changed"
        elif ips[1] and ends[0] and ttl > ends[0]:
            change = "added"
        elif ips[0] and ends[1] and ttl > ends[1]:
            change = "removed"
        else:
            change = "silent" if ips[0] or ips[1] else ""
        rows.append({
            "ttl": ttl, "change": change,
            "old": ", ".join(sorted(ips[0])) or "*", "new": ", ".join(sorted(ips[1])) or "*",
            "old_rtt_ms": x["rtt_avg_ms"] if x and ips[0] else None, "new_rtt_ms": y["rtt_avg_ms"] if y and ips[1] else None})
    return rows


def comparison_changes(old: Dict[str, Any], new: Dict[str, Any], rows: List[Dict[str, Any]]) -> List[str]:
    """What is really different, in words."""
    out = [f"hop {r['ttl']}: {r['old']} → {r['new']}" for r in rows if r["change"] == "changed"]
    ends = [_end_of(d) for d in (old, new)]
    if None in ends:
        if ends[0] != ends[1]:
            out.append("target is reached now" if ends[1] else "target is not reached any more")
    elif ends[0] != ends[1]:
        out.append(f"target is {ends[1]} hops away, before {ends[0]}")
    return out


def show_comparison(old: Dict[str, Any], new: Dict[str, Any], output: str = "") -> int:
    """Print and save; returns the exit status (3 = the path changed)."""
    rows    = compare_traces(old, new)
    changes = comparison_changes(old, new, rows)
    ms      = lambda v: "" if v is None else f"{v:.1f} ms"
    section(f"Path to {new['target']}  —  {old['generated'][:16]}  →  {new['generated'][:16]}")
    print("  " + c(f"{'TTL':<5}{'Old':<34}{'New':<34}{'RTT':<22}", C.DIM))
    colors = {"changed": C.ORANGE, "added": C.GREEN, "removed": C.RED, "silent": C.DIM}
    for r in rows:
        print("  " + c(f"{r['ttl']:<5}{r['old']:<34}{r['new']:<34}{ms(r['old_rtt_ms']) + ' → ' + ms(r['new_rtt_ms']):<22}{r['change']}",
                       colors.get(r["change"], C.WHITE)))
    print()
    for text in changes:
        warn(text)
    if not changes:
        ok("Same path")
    if (old["mode"], old["port"]) != (new["mode"], new["port"]):
        nfo("The traces used different modes or ports; routers may treat them differently.")
    if output:
        kind = Path(output).suffix.lower()
        doc = {"tool": TOOL_NAME, "version": VERSION, "target": new["target"], "old": old["generated"],
               "new": new["generated"], "changes": changes, "hops": rows}
        if kind == ".json":
            text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        elif kind == ".csv":
            text = csv_text(["TTL", "Old", "New", "Old_ms", "New_ms", "Change"],
                            [[r["ttl"], r["old"], r["new"], r["old_rtt_ms"], r["new_rtt_ms"], r["change"]] for r in rows])
        elif kind == ".html":
            sev  = {"changed": "medium", "added": "good", "removed": "high"}
            body = "<h2>Result</h2>" + "".join(f"<p>{html.escape(t)}</p>" for t in changes or ["Same path"])
            body += "<h2>Hops</h2>" + html_table(["TTL", "Old", "New", "Old RTT", "New RTT", "Change"], [
                [(str(r["ttl"]), "n"), r["old"], r["new"], ms(r["old_rtt_ms"]), ms(r["new_rtt_ms"]),
                 (html_chip(r["change"], sev.get(r["change"], "info")) if r["change"] else "", "n")] for r in rows])
            text = html_page(TOOL_NAME, VERSION, f"{DEVELOPER} · {WEBSITE}", f"comparison — {new['target']}",
                             [("Older", old["generated"]), ("Newer", new["generated"])], body)
        else:
            text = "\n".join([f"{TOOL_NAME} {VERSION} — comparison of two traces to {new['target']}", ""] + (changes or ["Same path"])
                             + [""] + [f"{r['ttl']:<5}{r['old']:<34}{r['new']:<34}{r['change']}" for r in rows]) + "\n"
        atomic_write(output, text)
        ok(f"Saved → {output}")
    return 3 if changes else 0


def module_compare():
    print_header("Compare Two Traces", "Where the path has changed")
    nfo("Both files are JSON files saved by OTraceX")
    try:
        old, new = (load_trace(ask(f"{name} trace").strip("'\"")) for name in ("Older", "Newer"))
        output = ask("Save as (.html .json .csv .txt, blank for none)")
        show_comparison(old, new, output)
    except (ValueError, OSError) as e:
        err(str(e))


# ═══════════════════════════════════════════════════════════════════════════
#   PING SWEEP
# ═══════════════════════════════════════════════════════════════════════════
def ping_sweep(net, timeout: float = 1.0, iface: str = "") -> List[Tuple[str, float]]:
    """(address, milliseconds) of the hosts that answer; 256 are asked at once."""
    alive, hosts = [], [str(h) for h in net.hosts()] or [str(net.network_address)]
    number = random.randrange(1, 65536)
    sock   = _open_socket(iface or route_iface(hosts[0]))
    try:
        for start in range(0, len(hosts), 256):
            probes = [IP(dst=ip) / ICMP(id=number, seq=i) for i, ip in enumerate(hosts[start:start + 256])]
            alive += [(got[IP].src, rtt) for _, got, rtt in _ask_all(sock, probes, timeout, 0.002)
                      if got.haslayer(ICMP) and got[ICMP].type == 0]
    finally:
        sock.close()
    return sorted(alive, key=lambda x: ipaddress.ip_address(x[0]))


def parse_range(text: str):
    """Network for a sweep; raises ValueError."""
    net = ipaddress.ip_network(text, strict=False)
    if net.version != 4 or net.num_addresses > 65536:
        raise ValueError("an IPv4 range of at most 65536 addresses (/16)")
    return net


def show_sweep(net, timeout: float, iface: str = "") -> None:
    section(f"Sweeping {net}")
    alive = ping_sweep(net, timeout, iface)
    for ip_s, rtt in alive:
        print("  " + c("●", C.GREEN) + "  " + c(ip_s.ljust(18), C.CYAN) + c(f"{rtt:.2f} ms", rtt_color(rtt)))
    ok(f"Up: {len(alive)}   Total: {sum(1 for _ in net.hosts())}")


def module_ping_sweep():
    print_header("Ping Sweep", "ICMP reachability of a network range")
    if not _can_probe():
        return
    try:
        net = parse_range(ask("CIDR range (e.g. 192.168.1.0/24)"))
    except ValueError as exc:
        err(f"Invalid range: {exc}"); return
    show_sweep(net, ask_float("Time to wait for answers (s)", 1.0))


# ═══════════════════════════════════════════════════════════════════════════
#   INTERFACE HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _list_interfaces() -> List[str]:
    net = "/sys/class/net"
    return sorted(os.listdir(net)) if os.path.isdir(net) else []

def _iface_info(iface: str) -> Tuple[str, str, str]:
    state = mac = ip4 = ""
    try:
        with open(f"/sys/class/net/{iface}/operstate") as f:
            state = f.read().strip()
    except Exception:
        pass
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            mac = f.read().strip().upper()
    except Exception:
        pass
    try:
        out = subprocess.check_output(
            ["ip", "-4", "addr", "show", iface],
            stderr=subprocess.DEVNULL, timeout=2
        ).decode()
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", out)
        if m:
            ip4 = m.group(1)
    except Exception:
        pass
    return state, mac, ip4

def route_iface(target_ip: str) -> str:
    """Interface the system uses for this address."""
    return str(scapy_conf.route.route(target_ip)[0])


def _ask_iface(target_ip: str) -> str:
    best   = route_iface(target_ip)
    ifaces = _list_interfaces()
    section("Select Network Interface")
    for i, iface in enumerate(ifaces):
        state, mac, ip4 = _iface_info(iface)
        sclr = C.GREEN if state == "up" else C.DIM
        print("  " + c("│", C.YELLOW) + "  " +
              c(f"[{i}]", C.CYAN) + "  " +
              c(iface.ljust(12), C.WHITE) +
              c(state.ljust(8), sclr) +
              c(ip4.ljust(20), C.CYAN) +
              c(mac, C.DIM))
    ch = ask("Interface # or name", best)
    if ch.isdigit() and int(ch) < len(ifaces):
        return ifaces[int(ch)]
    return ch if ch in ifaces else best


def _can_probe() -> bool:
    if not SCAPY_OK:
        err("Scapy required — pip install scapy")
    elif os.geteuid() != 0:
        err("Root required for raw sockets — sudo OTraceX")
    else:
        return True
    return False


def _resolve(target: str) -> Optional[str]:
    try:
        return socket.gethostbyname(target)
    except (OSError, UnicodeError):
        return None

def _ask_save_path(result: TraceResult) -> Tuple[str, str]:
    """
    Ask the user WHERE and in WHAT FORMAT to save.
    Returns (path, ext).
    """
    section("Output Destination")
    print()
    print("  " + c("Format options:", C.CYAN, C.BOLD))
    fmts = [
        ("1", "json", "Full structured data"),
        ("2", "csv",  "Spreadsheet-compatible"),
        ("3", "txt",  "Plain-text report"),
        ("4", "html", "Styled web report"),
        ("5", "xml",  "Enterprise / SIEM format"),
    ]
    for num, ext, desc in fmts:
        print("  " + c(f"[{num}]", C.CYAN) + "  " +
              c(f".{ext:<6}", C.WHITE) + c(f"─ {desc}", C.DIM))
    print()
    choice = ask_choice("Format", ["1","2","3","4","5","json","csv","txt","html","xml"], "1")
    ext_map = {"1":"json","2":"csv","3":"txt","4":"html","5":"xml"}
    ext = ext_map.get(choice, choice if choice in ("json","csv","txt","html","xml") else "json")

    section("Save Location")
    print()
    print("  " + c("Location options:", C.CYAN, C.BOLD))
    ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
    tgt = re.sub(r"[^\w\-.]", "_", result.target)
    default_name = f"otracex_{tgt}_{ts}.{ext}"

    locs = [
        ("1", "current directory",    os.path.join(os.getcwd(), default_name)),
        ("2", "home directory",       os.path.join(Path.home(), default_name)),
        ("3", "/tmp",                 os.path.join("/tmp", default_name)),
        ("4", "custom path",          ""),
    ]
    for num, label, preview in locs:
        pv = c(f"  → {preview}", C.DIM) if preview else ""
        print("  " + c(f"[{num}]", C.CYAN) + "  " +
              c(label.ljust(22), C.WHITE) + pv)
    print()
    loc_ch = ask_choice("Location", ["1","2","3","4"], "1")
    if loc_ch == "1":
        path = os.path.join(os.getcwd(), default_name)
    elif loc_ch == "2":
        path = os.path.join(str(Path.home()), default_name)
    elif loc_ch == "3":
        path = os.path.join("/tmp", default_name)
    else:
        path = os.path.expanduser(ask("Full file path", default_name))
        # Auto-append extension if missing
        if not path.endswith(f".{ext}"):
            path = path.rstrip("/") + ("" if path.endswith(".") else ".") + ext

    return path, ext


# ═══════════════════════════════════════════════════════════════════════════
#   MODULES
# ═══════════════════════════════════════════════════════════════════════════

def _common_trace_config(mode_label: str) -> Optional[Tuple[str, str, str, int, float, int, bool]]:
    """Shared configuration prompts. Returns (target, target_ip, iface, max_ttl, timeout, retries, rdns)."""
    section("Configuration")
    target = ask("Target hostname or IP", "").strip()
    if not target:
        err("No target specified"); return None
    target_ip = _resolve(target)
    if not target_ip:
        err(f"Cannot resolve: {target}"); return None
    nfo(f"Resolved → {target_ip}")
    iface   = _ask_iface(target_ip)
    max_ttl = ask_int("Max hops", 30, 1, 64)
    timeout = ask_float("Probe timeout (s)", 3.0 if mode_label == "TCP" else 2.0)
    retries = ask_int("Retries per hop", 2, 0, 10)
    rdns_s  = ask_choice("Reverse DNS lookup", ["y","n"], "y")
    rdns    = (rdns_s == "y")
    return target, target_ip, iface, max_ttl, timeout, retries, rdns


def _keep(result: TraceResult, target: str) -> TraceResult:
    result.target = target
    display_hops(result)
    display_summary(result)
    _state["result"] = result
    return result


def module_start_trace():
    print_header("TCP Session Trace", "Path of an established TCP session")
    if not _can_probe():
        return
    cfg = _common_trace_config("TCP")
    if cfg is None: return
    target, target_ip, iface, max_ttl, timeout, retries, rdns = cfg
    port = ask_int("Target port", 80, 1, 65535)
    own  = ask("Open the connection here? n = use one of yours [Y/n]", "y").lower() != "n"
    if not own:
        warn(f"Open a connection now:  nc {target} {port}")
        nfo("Session detection timeout: 60 s")
    try:
        _keep(tcp_trace(target_ip, port, iface, max_ttl, timeout, retries, rdns, 0 if own else 60.0), target)
    except OSError as e:
        err(f"No trace: {e}")


def module_quick_trace():
    print_header("Quick Trace — ICMP Mode", "No active session required")
    if not _can_probe():
        return
    cfg = _common_trace_config("ICMP")
    if cfg is None: return
    target, target_ip, iface, max_ttl, timeout, retries, rdns = cfg
    try:
        _keep(icmp_trace(target_ip, iface, max_ttl, timeout, retries, rdns), target)
    except OSError as e:
        err(f"No trace: {e}")


def module_udp_trace():
    print_header("UDP Trace Mode", "Probe via UDP datagrams — useful when ICMP is filtered")
    if not _can_probe():
        return
    cfg = _common_trace_config("UDP")
    if cfg is None: return
    target, target_ip, iface, max_ttl, timeout, retries, rdns = cfg
    start_port = ask_int("Starting UDP destination port", 33434, 1024, 64000)
    try:
        _keep(udp_trace(target_ip, iface, start_port, max_ttl, timeout, retries, rdns), target)
    except OSError as e:
        err(f"No trace: {e}")


def module_iface_list():
    print_header("Network Interfaces", "Local interface enumeration")
    ifaces = _list_interfaces()
    if not ifaces:
        warn("Cannot read /sys/class/net"); return
    section("Available Interfaces")
    print("  " + c("│", C.YELLOW) + "  " +
          c("Interface   State   IPv4                 MAC", C.DIM))
    print("  " + c("│", C.YELLOW) + c("  " + "─" * 55, C.DIM))
    for iface in ifaces:
        state, mac, ip4 = _iface_info(iface)
        sclr = C.GREEN if state == "up" else C.DIM
        print("  " + c("│", C.YELLOW) + "  " +
              c(iface.ljust(12), C.WHITE) +
              c(state.ljust(8), sclr) +
              c(ip4.ljust(22), C.CYAN) +
              c(mac, C.DIM))


def module_view_last():
    print_header("Last Trace Results", "Full hop table and summary")
    result = _state.get("result")
    if not result:
        warn("No trace results — run a trace first"); return
    display_hops(result)
    display_summary(result)


def module_export():
    print_header("Export Results", "Save trace to file")
    result = _state.get("result")
    if not result:
        warn("No trace results — run a trace first"); return

    try:
        path, ext = _ask_save_path(result)
    except (KeyboardInterrupt, EOFError):
        warn("Export cancelled"); return

    try:
        export_result(result, path)
        ok(f"Saved → {path}  ({os.path.getsize(path):,} bytes)")
    except Exception as exc:
        err(f"Export failed: {exc}")


# ═══════════════════════════════════════════════════════════════════════════
#   SESSION STATE
# ═══════════════════════════════════════════════════════════════════════════

_state: Dict[str, Any] = {"result": None}


# ═══════════════════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════════════════

def main_menu():
    while True:
        clear()
        banner()

        # Status bar
        r = _state.get("result")
        if r:
            sr_clr = C.GREEN if r.success_rate > 60 else C.YELLOW
            print("  " + c("Last trace : ", C.DIM, C.WHITE) +
                  c(r.target, C.CYAN) +
                  c("  │  Mode : ", C.DIM) +
                  c(r.mode.value.upper(), C.YELLOW) +
                  c("  │  Hops : ", C.DIM) +
                  c(str(r.total_hops), C.GREEN) +
                  c("  │  Answers : ", C.DIM) +
                  c(f"{r.success_rate:.0f}%", sr_clr))
        else:
            print("  " + c("No trace session active", C.DIM))
        print()

        items = [
            ("1", "Start Trace    ",
             "TCP session-based — passes stateful firewalls",    C.GREEN),
            ("2", "Quick Trace    ",
             "ICMP fallback    — no session needed",        C.GREEN),
            ("3", "UDP Trace      ",
             "UDP probe mode   — bypasses ICMP filters",    C.GREEN),
            ("4", "Interface List ",
             "Show local interfaces + IPv4 / state",        C.CYAN),
            ("5", "View Last Hops ",
             "Full hop table from last trace",              C.CYAN),
            ("6", "Export Results ",
             "Save to JSON / CSV / TXT / HTML / XML",       C.YELLOW),
            ("7", "Ping Sweep     ",
             "ICMP reachability sweep of a CIDR range",     C.YELLOW),
            ("8", "AS Lookup      ",
             "Resolve ASN / Org for all hops",              C.MAGENTA),
            ("9", "Compare Traces ",
             "Where the path of two traces differs",        C.MAGENTA),
        ]
        for num, name, desc, clr in items:
            print("  " + c(f"[{num}]", clr) + "  " +
                  c(name, C.WHITE) + " " +
                  c("─ " + desc, C.DIM))
        print()
        print(c("  [H]", C.YELLOW) + c("  Help           ", C.WHITE) +
              c("─ Reference manual, metrics, tips", C.DIM))
        print(c("  [0]", C.RED)    + c("  Exit", C.WHITE))
        print()
        print(c("─" * max(term_width(), 64), C.CYAN))

        try:
            choice = input(c("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "0"

        dispatch = {
            "0": None,
            "H": lambda: (clear(), banner(), show_help(), pause()),
            "1": lambda: (module_start_trace(),  pause()),
            "2": lambda: (module_quick_trace(),  pause()),
            "3": lambda: (module_udp_trace(),    pause()),
            "4": lambda: (module_iface_list(),   pause()),
            "5": lambda: (module_view_last(),    pause()),
            "6": lambda: (module_export(),       pause()),
            "7": lambda: (module_ping_sweep(),   pause()),
            "8": lambda: (module_as_lookup(),    pause()),
            "9": lambda: (module_compare(),      pause()),
        }

        if choice == "0":
            print(c(f"\n  [✔] Goodbye!  —  {WEBSITE}  🦉\n", C.GREEN))
            sys.exit(0)

        action = dispatch.get(choice)
        if action:
            try:
                action()
            except KeyboardInterrupt:
                print()
                warn("Cancelled.")
                pause()
            except EOFError:
                print()
        else:
            err("Invalid option — press H for help")
            time.sleep(1.2)


# ─── ENTRY POINT ───────────────────────────────────────────────────────────

def run_self_test() -> int:
    """Offline path-trace data-model self-test. No raw sockets / no probes."""
    import tempfile, shutil as _sh
    sandbox = Path(tempfile.mkdtemp(prefix="otracex_selftest_", dir="/tmp"))
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        mark = c("[ OK ]", C.GREEN) if cond else c("[FAIL]", C.RED)
        print(f"  {mark} {name}")
        if cond: passed += 1
        else:    failed += 1
    print(c("  OTraceX Self-Test  (offline / sandboxed)", C.CYAN + C.BOLD))
    try:
        h = HopInfo(ttl=1, ip="10.0.0.1", status=HopStatus.RESPONDING)
        h.pkts_sent = 3
        h.add_rtt(12.5); h.add_rtt(13.0); h.add_rtt(11.8)
        check("HopInfo RTT avg set", abs(h.rtt_avg - (12.5+13.0+11.8)/3) < 0.01)
        check("HopInfo jitter computed", h.jitter >= 0)
        check("HopInfo loss 0% when all recv", h.loss == 0.0)
        d = h.to_dict()
        check("HopInfo.to_dict serializable", d["ip"] == "10.0.0.1" and d["status"] == "responding")

        result = TraceResult(target="example.test", target_ip="93.184.216.34",
                             port=443, mode=TraceMode.TCP, iface="lo",
                             start_time=time.time() - 1.5)
        result.end_time = time.time()
        result.hops[1] = h
        result.hops[2] = HopInfo(ttl=2, ip="93.184.216.34", status=HopStatus.TARGET)
        result.hops[2].pkts_sent = 1; result.hops[2].add_rtt(40.0)
        result.probes_sent = 4; result.probes_recv = 4
        out = sandbox / "trace.json"
        payload = result.to_dict() if hasattr(result, "to_dict") else {
            "target": result.target, "hops": [hh.to_dict() for _, hh in sorted(result.hops.items())]
        }
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        check("trace JSON written under /tmp", out.is_file() and out.stat().st_size > 20)
        check("two hops in export", len(payload.get("hops", [])) == 2)
        check("TraceMode enum TCP", TraceMode.TCP.value == "tcp")
        check("same trace, same path", comparison_changes(payload, payload, compare_traces(payload, payload)) == [])
        other = json.loads(json.dumps(payload)); other["hops"][0]["ip"] = "10.0.0.9"
        check("other router found", comparison_changes(payload, other, compare_traces(payload, other))
              == ["hop 1: 10.0.0.1 → 10.0.0.9"])
    except Exception as e:
        print(c(f"  [FAIL] crashed: {e}", C.RED))
        failed += 1
    finally:
        try: _sh.rmtree(sandbox, ignore_errors=True)
        except Exception: pass
    if failed == 0:
        print(c(f"  [✔] ALL {passed} CHECKS PASSED — trace model healthy.", C.GREEN))
        return 0
    print(c(f"  [✘] {failed} FAILED, {passed} passed.", C.RED))
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=TOOL_NAME, description=f"{TOOL_NAME} {VERSION} — network path tracer (TCP session, ICMP, UDP)",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog="""examples:
  sudo OTraceX example.com -o monday.json
  sudo OTraceX example.com --mode tcp --port 443 --asn
  sudo OTraceX example.com --mode udp --max-hops 20 --probes 5
  sudo OTraceX example.com --baseline monday.json -o changes.html
  OTraceX --compare monday.json friday.json
  sudo OTraceX --sweep 192.168.1.0/24

Without arguments the menu opens; --manual shows its reference page.
Exit status: 0 = target reached, 1 = error or not reached, 2 = wrong use,
             3 = the path has changed (--baseline, --compare).""")
    p.add_argument("target", nargs="?", help="host name or IPv4 address")
    p.add_argument("--mode", choices=["icmp", "udp", "tcp"], default="icmp", help="kind of probes (icmp)")
    p.add_argument("--port", type=int, help="TCP port (80) or first UDP port (33434)")
    p.add_argument("--wait-session", action="store_true", help="with tcp: use a connection that you open yourself")
    p.add_argument("--iface", help="network interface (default: the one of the route)")
    p.add_argument("--max-hops", type=int, default=30, metavar="N", help="longest path to try (30)")
    p.add_argument("--probes", type=int, default=3, metavar="N", help="probes per hop (3)")
    p.add_argument("--timeout", type=float, default=2.0, metavar="SEC", help="wait for the answers of a hop (2)")
    p.add_argument("--no-rdns", action="store_true", help="no host names")
    p.add_argument("--asn", action="store_true", help="look up network and country of every hop")
    p.add_argument("--baseline", metavar="OLD.json", help="trace, then compare with a saved trace")
    p.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved traces")
    p.add_argument("--sweep", metavar="CIDR", help="ping every address of a range")
    p.add_argument("--interfaces", action="store_true", help="list the network interfaces")
    p.add_argument("-o", "--output", metavar="FILE", help="save as .json .csv .txt .html or .xml")
    p.add_argument("--manual", action="store_true", help="show the reference page of the menu")
    p.add_argument("--self-test", "-T", action="store_true", help="check the tool offline")
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {VERSION}")
    return p


def run_cli(argv: List[str]) -> int:
    parser = build_parser()
    a = parser.parse_args(argv)
    comparing = bool(a.compare or a.baseline)
    kinds = (".json", ".csv", ".txt", ".html") + (() if comparing else (".xml",))
    if a.output and Path(a.output).suffix.lower() not in kinds:
        parser.error(f"--output needs a name ending in {' '.join(kinds)}")
    if not (1 <= a.max_hops <= 64 and 1 <= a.probes <= 20 and 0.05 <= a.timeout <= 60):
        parser.error("--max-hops 1-64, --probes 1-20, --timeout 0.05-60")
    port = a.port if a.port is not None else {"tcp": 80, "udp": 33434}.get(a.mode, 0)
    if a.port is not None and not 1 <= port <= (64000 if a.mode == "udp" else 65535):
        parser.error("--port is out of range")
    if a.self_test:
        banner()
        return run_self_test()
    if a.manual:
        show_help()
        return 0
    if a.interfaces:
        module_iface_list()
        return 0
    try:
        if a.compare:
            return show_comparison(load_trace(a.compare[0]), load_trace(a.compare[1]), a.output or "")
        if not a.target and not a.sweep:
            parser.error("give a target, --sweep or --compare")
        baseline = load_trace(a.baseline) if a.baseline else None
        net = parse_range(a.sweep) if a.sweep else None
        if a.iface and a.iface not in _list_interfaces():
            raise ValueError(f"no such interface: {a.iface}")
        if not _can_probe():
            return 1
        if net:
            show_sweep(net, a.timeout, a.iface or "")
            return 0
        target_ip = _resolve(a.target)
        if not target_ip:
            raise ValueError(f"cannot resolve: {a.target}")
        iface  = a.iface or route_iface(target_ip)
        common = dict(max_ttl=a.max_hops, timeout=a.timeout, retries=a.probes - 1, rdns=not a.no_rdns)
        if a.mode == "tcp":
            if a.wait_session:
                warn(f"Open a connection now:  nc {a.target} {port}   (waiting 60 s)")
            result = tcp_trace(target_ip, port, iface, wait_for_user=60.0 if a.wait_session else 0, **common)
        elif a.mode == "udp":
            result = udp_trace(target_ip, iface, start_port=port, **common)
        else:
            result = icmp_trace(target_ip, iface, **common)
        result.target = a.target
        if a.asn:
            add_networks(result)
            display_hops(result)
        display_summary(result)
        if baseline:
            return show_comparison(baseline, result.to_dict(), a.output or "")
        if a.output:
            export_result(result, a.output)
            ok(f"Saved → {a.output}")
        if result.notes == "interrupted":
            return 130
        return 0 if result.reached else 1
    except (ValueError, OSError) as e:
        err(str(e))
        return 1


def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        _ctrl_c.set()
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def main():
    single_interrupt()
    status = 0
    try:
        if len(sys.argv) > 1:
            status = run_cli(sys.argv[1:])
        else:
            main_menu()
    except KeyboardInterrupt:
        print(c(f"\n\n  [✔] Interrupted — {WEBSITE} 🦉\n", C.YELLOW))
        status = 130
    except SystemExit as e:
        status = e.code or 0
    sys.stdout.flush()
    sys.stderr.flush()
    # name lookups that are still on their way must not hold the program
    os._exit(status)


if __name__ == "__main__":
    main()
