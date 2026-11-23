from __future__ import annotations
import argparse
import csv
import json
import random
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone
from email.utils import formatdate
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IP, Raw, TCP, UDP, conf
from scapy.utils import PcapWriter

conf.verb = 0
R = random.Random(42)                      

MSS = 1460
LAN = "192.168.10."
GW_IP = LAN + "1"
BCAST = LAN + "255"
BASE_T = datetime(2026, 11, 12, 9, 30, tzinfo=timezone.utc).timestamp()  # утро четверга

PROFILES = {
    #            TTL  SYN-окно  WScale  TS     IP ID   буфер    порядок опций SYN
    "linux": dict(ttl=64,  syn_win=64240, wscale=7, ts=True,  ipid="rand", recv=131072, style="linux"),
    "win":   dict(ttl=128, syn_win=64240, wscale=8, ts=False, ipid="inc",  recv=262144, style="win"),
    "mac":   dict(ttl=64,  syn_win=65535, wscale=6, ts=True,  ipid="rand", recv=131072, style="mac"),
    "iot":   dict(ttl=64,  syn_win=8192,  wscale=0, ts=False, ipid="inc",  recv=8192,   style="mss"),
}

EXT_SITES = [
    ("www.wikipedia.org",    "91.198.174.192", 0.028),
    ("github.com",           "140.82.121.4",   0.041),
    ("cdn.jsdelivr.net",     "151.101.1.229",  0.016),
    ("mail.yandex.ru",       "77.88.21.37",    0.019),
    ("teams.microsoft.com",  "52.113.194.132", 0.052),
    ("update.microsoft.com", "13.107.4.50",    0.047),
    ("habr.com",             "178.248.237.68", 0.023),
]

UA = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
]

WORDS = ("lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor "
         "incididunt ut labore et dolore magna aliqua enim ad minim veniam quis").split()


def rand_mac() -> str:
    return "02:%02x:%02x:%02x:%02x:%02x" % tuple(R.randrange(256) for _ in range(5))


def mcast_mac(ip: str) -> str:
    n = struct.unpack("!I", bytes(int(x) for x in ip.split(".")))[0] & 0x7FFFFF
    return "01:00:5e:%02x:%02x:%02x" % (n >> 16 & 0xFF, n >> 8 & 0xFF, n & 0xFF)


def chunk(data: bytes, n: int = MSS):
    return [data[i:i + n] for i in range(0, len(data), n)] or [b""]


def text_body(n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        out += (" ".join(R.choices(WORDS, k=R.randint(6, 16))) + "\n").encode()
    return bytes(out[:n])



class Host:
    def __init__(self, ip, mac, os="linux", role="client", services=(), name=None):
        p = PROFILES[os]
        self.ip, self.mac, self.os, self.role = ip, mac, os, role
        self.services, self.name = tuple(services), name or ip
        self.ttl0, self.syn_win, self.wscale = p["ttl"], p["syn_win"], p["wscale"]
        self.ts, self.recv, self.syn_style = p["ts"], p["recv"], p["style"]
        self.mss = MSS
        self._ipid_mode, self._ipid = p["ipid"], R.randint(1, 65535)
        self._uptime = R.uniform(3600, 900000)          # для TCP Timestamps
        self.local = ip.startswith(LAN)
        self.hops = 0 if self.local else R.randint(6, 14)
        self.rtt = R.uniform(0.0003, 0.0015) if self.local else 0.03

    @property
    def ttl(self):
        return max(1, self.ttl0 - self.hops)

    def ipid(self):
        if self._ipid_mode == "inc":
            self._ipid = (self._ipid + 1) & 0xFFFF
            return self._ipid
        return R.randint(0, 65535)

    def tsval(self, t):
        return int((t + self._uptime) * 1000) & 0xFFFFFFFF


def syn_options(style, mss=MSS, tsval=0, wscale=7):
    if style == "linux":
        return [("MSS", mss), ("SAckOK", b""), ("Timestamp", (tsval, 0)), ("NOP", None), ("WScale", wscale)]
    if style == "win":
        return [("MSS", mss), ("NOP", None), ("WScale", wscale), ("NOP", None), ("NOP", None), ("SAckOK", b"")]
    if style == "mac":
        return [("MSS", mss), ("NOP", None), ("WScale", wscale), ("NOP", None), ("NOP", None),
                ("Timestamp", (tsval, 0)), ("SAckOK", b""), ("EOL", None)]
    if style == "mss_sack":
        return [("MSS", mss), ("SAckOK", b"")]
    if style == "mss":
        return [("MSS", mss)]
    return []


class Timeline:

    def __init__(self):
        self.rows = []          
        self.scenarios = []

    def emit(self, t, pkt, label="legit", scenario="background", role="benign"):
        raw = bytes(pkt)
        if len(raw) < 60:                       
            raw += b"\x00" * (60 - len(raw))
        if pkt.haslayer(IP):
            ip = pkt[IP]
            src, dst = ip.src, ip.dst
            if pkt.haslayer(TCP):
                proto, sport, dport, flags = "TCP", pkt[TCP].sport, pkt[TCP].dport, str(pkt[TCP].flags)
            elif pkt.haslayer(UDP):
                proto, sport, dport, flags = "UDP", pkt[UDP].sport, pkt[UDP].dport, ""
            else:
                proto, sport, dport, flags = str(ip.proto), 0, 0, ""
        elif pkt.haslayer(ARP):
            proto, src, dst, sport, dport, flags = "ARP", pkt[ARP].psrc, pkt[ARP].pdst, 0, 0, ""
        else:
            proto, src, dst, sport, dport, flags = "L2", "", "", 0, 0, ""
        self.rows.append((t, raw, label, scenario, role, src, dst, proto, sport, dport, flags))

    def mark(self, name, label, t0, t1, **meta):
        self.scenarios.append(dict(name=name, label=label, t_start=BASE_T + t0,
                                   t_end=BASE_T + t1, offset_start=t0, offset_end=t1, **meta))


class Net:
    def __init__(self, tl: Timeline):
        self.tl, self.by_ip, self.gw = tl, {}, None
        self.arp_cache = {}
        self.dns_map = {}
        self.sites = []          

    def add(self, h: Host):
        self.by_ip[h.ip] = h
        return h

    def alive(self, ip):
        return ip in self.by_ip

    def macs(self, src: Host, dst_ip: str):
        smac = src.mac if src.local else self.gw.mac
        if dst_ip.startswith(LAN):
            dst = self.by_ip.get(dst_ip)
            dmac = dst.mac if dst else self.gw.mac
        else:
            dmac = self.gw.mac
        return smac, dmac

    def rtt(self, a: Host, b: Host):
        if a.local and b.local:
            return R.uniform(0.0003, 0.0015)
        ext = b if not b.local else a
        return ext.rtt * R.uniform(0.85, 1.3)

    def resolve(self, t, src: Host, dst_ip: str):
        if not src.local:
            return self.by_ip.get(dst_ip)
        target_ip = dst_ip if dst_ip.startswith(LAN) else GW_IP
        key = (src.ip, target_ip)
        if t - self.arp_cache.get(key, -1e9) < R.uniform(60, 180):
            return self.by_ip.get(dst_ip)
        self.arp_cache[key] = t
        tgt = self.by_ip.get(target_ip)
        for attempt in range(1 if tgt else 3):
            tt = t + attempt * 1.0
            self.tl.emit(tt, Ether(src=src.mac, dst="ff:ff:ff:ff:ff:ff") /
                         ARP(op=1, hwsrc=src.mac, psrc=src.ip, pdst=target_ip), scenario="arp")
            if tgt:
                self.tl.emit(tt + R.uniform(0.0002, 0.001),
                             Ether(src=tgt.mac, dst=src.mac) /
                             ARP(op=2, hwsrc=tgt.mac, psrc=target_ip, hwdst=src.mac, pdst=src.ip),
                             scenario="arp")
                break
        return tgt

class Tcp:
    def __init__(self, net, c: Host, s: Host, dport, sport=None, rtt=None,
                 label="legit", scenario="background", fp=None):
        self.net, self.tl = net, net.tl
        self.c, self.s = c, s
        self.sport = sport or R.randint(32768, 60999)     
        self.dport = dport
        self.rtt = rtt if rtt is not None else net.rtt(c, s)
        self.d = self.rtt / 2
        self.label, self.scenario = label, scenario
        self.fp = fp or {}                                
        self.c_isn, self.s_isn = R.getrandbits(32), R.getrandbits(32)
        self.c_nxt, self.s_nxt = self.c_isn, self.s_isn
        self.c_tsecr = self.s_tsecr = 0
        self.ts_on = c.ts and s.ts and self.fp.get("opts", "os") == "os"
        self.role_c = "attack" if label != "legit" else "benign"
        self.role_s = "response" if label != "legit" else "benign"

    def _auto_opts(self, side, t, syn):
        h = self.c if side == "c" else self.s
        if side == "c" and self.fp.get("opts", "os") != "os":
            if not syn:
                return []
            return syn_options(self.fp["opts"], self.fp.get("mss", MSS),
                               h.tsval(t), self.fp.get("wscale", 2))
        if syn:
            return syn_options(h.syn_style, h.mss, h.tsval(t), h.wscale)
        if self.ts_on:
            echo = self.c_tsecr if side == "c" else self.s_tsecr
            return [("NOP", None), ("NOP", None), ("Timestamp", (h.tsval(t), echo))]
        return []

    def _send(self, t, side, flags, payload=b"", seq=None, ack=None, win=None, opts=None):
        c2s = side == "c"
        h, peer = (self.c, self.s) if c2s else (self.s, self.c)
        smac, dmac = self.net.macs(h, peer.ip)
        syn = "S" in flags
        if opts is None:
            opts = self._auto_opts(side, t, syn)
        for o in opts:                                   
            if o[0] == "Timestamp":
                if c2s:
                    self.s_tsecr = o[1][0]
                else:
                    self.c_tsecr = o[1][0]
        if win is None:
            if syn:
                win = self.fp.get("win", h.syn_win) if c2s else h.syn_win
            else:
                win = max(1, int(h.recv * R.uniform(0.75, 1.0)) >> h.wscale)
        if seq is None:
            seq = self.c_nxt if c2s else self.s_nxt
        if ack is None:
            ack = 0 if flags == "S" else (self.s_nxt if c2s else self.c_nxt)
        ttl = self.fp.get("ttl", h.ttl) if c2s else h.ttl
        df = self.fp.get("df", True) if c2s else True
        ipid = R.randint(0, 65535) if (c2s and self.fp.get("ipid") == "rand") else h.ipid()
        pkt = (Ether(src=smac, dst=dmac) /
               IP(src=h.ip, dst=peer.ip, ttl=ttl, id=ipid, flags="DF" if df else 0) /
               TCP(sport=self.sport if c2s else self.dport,
                   dport=self.dport if c2s else self.sport,
                   flags=flags, seq=seq & 0xFFFFFFFF, ack=ack & 0xFFFFFFFF,
                   window=win, options=opts))
        if payload:
            pkt /= Raw(payload)
        self.tl.emit(t, pkt, self.label, self.scenario, self.role_c if c2s else self.role_s)

    def _bump(self, side, n):
        if side == "c":
            self.c_nxt += n
        else:
            self.s_nxt += n

 
    def connect(self, t, state="open"):
        self._send(t, "c", "S")
        self.c_nxt = self.c_isn + 1
        if state == "closed":                           
            self._send(t + self.d, "s", "RA", seq=0, ack=self.c_nxt, win=0, opts=[])
            return None
        if state == "filtered":                         
            for backoff in (1.0, 2.0):
                t += backoff
                self._send(t, "c", "S", seq=self.c_isn, ack=0)
            return None
        t_sa = t + self.d + R.uniform(0.00005, 0.0006)
        self._send(t_sa, "s", "SA", seq=self.s_isn, ack=self.c_nxt)
        self.s_nxt = self.s_isn + 1
        t_ack = t_sa + self.d
        self._send(t_ack, "c", "A")
        return t_ack

   
    def data(self, t, side, payload, push=True):
        if not payload:
            return t + self.d
        segs = chunk(payload)
        other = "s" if side == "c" else "c"
        i, cwnd = 0, min(10, len(segs))
        t_arr = t + self.d
        while i < len(segs):
            burst = segs[i:i + cwnd]
            for k, seg in enumerate(burst):
                last = (i + k == len(segs) - 1)
                self._send(t, side, "PA" if (push and last) else "A", payload=seg)
                self._bump(side, len(seg))
                t += max(len(seg) * 8 / 1e9, 1.5e-6) + R.uniform(0, 20e-6)  
            t_arr = t + self.d
            for j in range(max(1, len(burst) // 2)):                          
                self._send(t_arr + 0.0004 + j * 0.0004, other, "A")
            i += len(burst)
            if i < len(segs):
                t = t_arr + self.d
                cwnd = min(cwnd * 2, 64)
        return t_arr

    def ack(self, t, side):
        self._send(t, side, "A")

    def close(self, t, side="c"):
        other = "s" if side == "c" else "c"
        self._send(t, side, "FA")
        self._bump(side, 1)
        t2 = t + self.d + R.uniform(0.0002, 0.02)
        if R.random() < 0.5:                              
            self._send(t2, other, "A")
            t2 += R.uniform(0.0001, 0.004)
            self._send(t2, other, "FA")
        else:
            self._send(t2, other, "FA")
        self._bump(other, 1)
        self._send(t2 + self.d, side, "A")
        return t2 + self.d

    def rst(self, t, side="c"):
        self._send(t, side, "R" if R.random() < 0.3 else "RA",
                   win=0, opts=[])


def open_tcp(net, c, s, dport, t, sport=None, label="legit", scenario="background",
             fp=None, state="open", rtt=None):
    net.resolve(t, c, s.ip)
    conn = Tcp(net, c, s, dport, sport=sport, label=label, scenario=scenario, fp=fp, rtt=rtt)
    return conn, conn.connect(t + 0.0004, state=state)


def http_get(host, path="/", ua=None, keep=True, referer=None):
    lines = [f"GET {path} HTTP/1.1", f"Host: {host}",
             f"User-Agent: {ua or R.choice(UA)}",
             "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,*/*;q=0.8",
             "Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
             "Accept-Encoding: gzip, deflate",
             "Connection: keep-alive" if keep else "close",
             "Upgrade-Insecure-Requests: 1"]
    if referer:
        lines.append(f"Referer: {referer}")
    if R.random() < 0.6:
        lines.append("Cookie: session=" + R.randbytes(8).hex())
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def http_response(t, body, ctype="text/html; charset=utf-8", status="200 OK", keep=True, gzip=False):
    head = [f"HTTP/1.1 {status}", "Server: nginx/1.24.0",
            f"Date: {formatdate(BASE_T + t, usegmt=True)}",
            f"Content-Type: {ctype}", f"Content-Length: {len(body)}",
            "Connection: keep-alive" if keep else "close",
            "Cache-Control: max-age=300", "Vary: Accept-Encoding"]
    if gzip:
        head.append("Content-Encoding: gzip")
    return ("\r\n".join(head) + "\r\n\r\n").encode() + body


def _ext(t, body):
    return struct.pack("!HH", t, len(body)) + body


def tls_client_hello(sni):
    body = b"\x03\x03" + R.randbytes(32)
    sid = R.randbytes(32)
    body += bytes([len(sid)]) + sid
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C, 0x002F]
    body += struct.pack("!H", 2 * len(ciphers)) + b"".join(struct.pack("!H", c) for c in ciphers)
    body += b"\x01\x00"
    name = sni.encode()
    e = _ext(0, struct.pack("!H", len(name) + 3) + b"\x00" + struct.pack("!H", len(name)) + name)
    e += _ext(11, b"\x02\x01\x00")
    groups = [0x001D, 0x0017, 0x0018]
    e += _ext(10, struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups))
    alpn = b"".join(bytes([len(p)]) + p.encode() for p in ("h2", "http/1.1"))
    e += _ext(16, struct.pack("!H", len(alpn)) + alpn)
    e += _ext(23, b"") + _ext(65281, b"\x01\x00") + _ext(5, b"\x01\x00\x00\x00\x00")
    sig = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0401]
    e += _ext(13, struct.pack("!H", 2 * len(sig)) + b"".join(struct.pack("!H", s) for s in sig))
    e += _ext(43, b"\x02\x03\x04")
    ks = b"\x00\x1d" + struct.pack("!H", 32) + R.randbytes(32)
    e += _ext(51, struct.pack("!H", len(ks)) + ks)
    body += struct.pack("!H", len(e)) + e
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def tls_server_flight(cert_bytes=2600):
    body = b"\x03\x03" + R.randbytes(32)
    sid = R.randbytes(32)
    body += bytes([len(sid)]) + sid + struct.pack("!H", 0x1301) + b"\x00"
    e = _ext(43, b"\x03\x04") + _ext(51, b"\x00\x1d" + struct.pack("!H", 32) + R.randbytes(32))
    body += struct.pack("!H", len(e)) + e
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    out = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
    out += b"\x14\x03\x03\x00\x01\x01"                       
    left = cert_bytes
    while left > 0:                                        
        n = min(left, R.randint(1200, 1400))
        out += b"\x17\x03\x03" + struct.pack("!H", n) + R.randbytes(n)
        left -= n
    return out


def tls_app(n):
    out = b""
    while n > 0:
        k = min(n, R.randint(1000, 16384))
        out += b"\x17\x03\x03" + struct.pack("!H", k) + R.randbytes(k)
        n -= k
    return out


def ssh_pkt(payload):
    pad = 8 - ((5 + len(payload)) % 8)
    if pad < 4:
        pad += 8
    return struct.pack("!IB", 1 + len(payload) + pad, pad) + payload + R.randbytes(pad)


def ssh_kexinit():
    def nl(s):
        b = s.encode()
        return struct.pack("!I", len(b)) + b
    p = b"\x14" + R.randbytes(16)
    p += nl("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256")
    p += nl("rsa-sha2-512,rsa-sha2-256,ssh-ed25519,ecdsa-sha2-nistp256")
    p += nl("chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr") * 2
    p += nl("umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-256") * 2
    p += nl("none,zlib@openssh.com") * 2 + nl("") * 2
    p += b"\x00" + b"\x00\x00\x00\x00"
    return ssh_pkt(p)


def ntp_packet(mode=3, stratum=0, t=0.0):
    ntp_epoch = 2208988800
    sec = int(BASE_T + t) + ntp_epoch
    frac = int(((BASE_T + t) % 1) * 2 ** 32)
    ts = struct.pack("!II", sec, frac)
    return struct.pack("!BBbbII4s", 0x1B if mode == 3 else 0x24, stratum, 6, -20,
                       0x00000100, 0x00000200, b"\x00" * 4) + b"\x00" * 8 + b"\x00" * 8 + ts + ts


def dns_lookup(net, client: Host, name, t, qtype="A", label="legit", scenario="dns"):
    server = net.by_ip[LAN + "53"]
    sport, xid = R.randint(1024, 65535), R.getrandbits(16)
    smac, dmac = net.macs(client, server.ip)
    q = (Ether(src=smac, dst=dmac) / IP(src=client.ip, dst=server.ip, ttl=client.ttl, id=client.ipid()) /
         UDP(sport=sport, dport=53) / DNS(id=xid, rd=1, qd=DNSQR(qname=name, qtype=qtype)))
    net.tl.emit(t, q, label, scenario)
    host = net.dns_map.get(name)
    if host is None:
        return None, t + 0.002
    d = net.rtt(client, server) / 2
    tr = t + 2 * d + R.uniform(0.0004, 0.02)               
    smac2, dmac2 = net.macs(server, client.ip)
    an = DNSRR(rrname=name, type="A", ttl=R.choice([60, 300, 3600]), rdata=host.ip)
    if R.random() < 0.3:
        an = an / DNSRR(rrname=name, type="A", ttl=300, rdata=host.ip)
    r = (Ether(src=smac2, dst=dmac2) / IP(src=server.ip, dst=client.ip, ttl=server.ttl, id=server.ipid()) /
         UDP(sport=53, dport=sport) /
         DNS(id=xid, qr=1, ra=1, qd=DNSQR(qname=name, qtype=qtype), an=an))
    net.tl.emit(tr, r, label, scenario)
    return host, tr


def icmp_ping(net, src, dst, t, count=4, interval=1.0, label="legit",
              scenario="background", role_c="benign", role_s="benign"):
    pid = R.randint(1, 65535)
    win_style = src.os == "win"
    payload = (b"abcdefghijklmnopqrstuvwabcdefghi" if win_style else
               struct.pack("<II", int(BASE_T + t), 0) + bytes(range(0x10, 0x38)))
    alive = net.alive(dst.ip)
    for i in range(count):
        tt = t + i * interval + R.uniform(0, 0.004)
        smac, dmac = net.macs(src, dst.ip)
        net.tl.emit(tt, Ether(src=smac, dst=dmac) /
                    IP(src=src.ip, dst=dst.ip, ttl=src.ttl, id=src.ipid()) /
                    ICMP(type=8, id=pid, seq=i + 1) / Raw(payload), label, scenario, role_c)
        if alive:
            smac2, dmac2 = net.macs(dst, src.ip)
            net.tl.emit(tt + net.rtt(src, dst) + R.uniform(0.0001, 0.002),
                        Ether(src=smac2, dst=dmac2) /
                        IP(src=dst.ip, dst=src.ip, ttl=dst.ttl, id=dst.ipid()) /
                        ICMP(type=0, id=pid, seq=i + 1) / Raw(payload), label, scenario, role_s)
    return t + count * interval



def http_session(net, c, s, t, host_header, port=80, objects=4, label="legit", scenario="http"):
    conn, est = open_tcp(net, c, s, port, t, label=label, scenario=scenario)
    if est is None:
        return t + 1
    paths = ["/"] + [R.choice(["/static/app.js", "/static/main.css", "/img/logo.png",
                               "/api/v1/status", "/favicon.ico", "/docs/index.html"])
                     for _ in range(objects - 1)]
    for i, path in enumerate(paths):
        conn.data(est, "c", http_get(host_header, path, keep=True))
        est += R.uniform(0.004, 0.06)                     
        size = {"js": 90000, "css": 24000, "png": 16000}.get(path[-3:], R.randint(6000, 30000))
        body = R.randbytes(size) if path.endswith(("js", "png")) else text_body(size)
        ctype = {"js": "application/javascript", "css": "text/css",
                 "png": "image/png"}.get(path[-3:], "text/html; charset=utf-8")
        est = conn.data(est, "s", http_response(est, body, ctype, gzip=path.endswith("js")))
        est += R.uniform(0.01, 0.15)                      
    if R.random() < 0.25:
        conn.rst(est, "c")                               
    else:
        conn.close(est, "c")
    return est + 0.05


def tls_session(net, c, s, t, sni, requests=3, download=0, label="legit", scenario="https"):
    conn, est = open_tcp(net, c, s, 443, t, label=label, scenario=scenario)
    if est is None:
        return t + 1
    est = conn.data(est, "c", tls_client_hello(sni))
    est += R.uniform(0.008, 0.04)
    est = conn.data(est, "s", tls_server_flight(R.randint(2200, 4200)))
    est += conn.d
    est = conn.data(est, "c", b"\x14\x03\x03\x00\x01\x01" + tls_app(R.randint(64, 96)))
    for _ in range(requests):
        est = conn.data(est, "c", tls_app(R.randint(300, 900)))
        est += R.uniform(0.01, 0.08)
        est = conn.data(est, "s", tls_app(download or R.randint(4000, 60000)))
        est += R.uniform(0.02, 0.3)
    if R.random() < 0.4:                                 
        later = est + R.uniform(5, 25)
        conn.data(later, "c", tls_app(R.randint(200, 500)))
        conn.data(later + 0.05, "s", tls_app(R.randint(1000, 8000)))
        est = later + 1
    conn.close(est, "c" if R.random() < 0.7 else "s")
    return est + 0.05


def ssh_session(net, c, s, t, interactive=True, failed=0, label="legit", scenario="ssh"):
    conn, est = open_tcp(net, c, s, 22, t, label=label, scenario=scenario)
    if est is None:
        return t + 1
    est = conn.data(est, "c", b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
    est = conn.data(est + 0.002, "s", b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
    est = conn.data(est + 0.003, "c", ssh_kexinit())
    est = conn.data(est + 0.004, "s", ssh_kexinit())
    est = conn.data(est + 0.005, "c", ssh_pkt(b"\x1e" + struct.pack("!I", 32) + R.randbytes(32)))
    est = conn.data(est + 0.01, "s", ssh_pkt(R.randbytes(R.randint(200, 320))))
    est = conn.data(est + 0.004, "c", ssh_pkt(b"\x15"))
    est = conn.data(est + 0.002, "s", ssh_pkt(b"\x15"))
    for _ in range(failed):                               
        est = conn.data(est + R.uniform(0.4, 1.5), "c", ssh_pkt(R.randbytes(R.randint(80, 130))))
        est = conn.data(est + R.uniform(0.05, 0.2), "s", ssh_pkt(R.randbytes(R.randint(48, 80))))
    if interactive:
        for _ in range(R.randint(12, 40)):              
            est = conn.data(est + R.uniform(0.08, 1.4), "c", ssh_pkt(R.randbytes(R.randint(36, 80))))
            est = conn.data(est + R.uniform(0.01, 0.09), "s", ssh_pkt(R.randbytes(R.randint(48, 900))))
    est = conn.data(est + 0.2, "c", ssh_pkt(R.randbytes(24)))
    conn.close(est + 0.05, "c")
    return est + 0.3


def smb_session(net, c, s, t, read_bytes=60000, label="legit", scenario="smb"):
    conn, est = open_tcp(net, c, s, 445, t, label=label, scenario=scenario)
    if est is None:
        return t + 1
    neg = b"\xfeSMB" + struct.pack("<HHIIIIQQII", 64, 0, 0, 0, 0, 0, 0, 0, 0, 0) + R.randbytes(100)
    est = conn.data(est, "c", neg)
    est = conn.data(est + 0.004, "s", b"\xfeSMB" + R.randbytes(R.randint(180, 260)))
    est = conn.data(est + 0.006, "c", b"\xfeSMB" + R.randbytes(R.randint(400, 1400)))
    est = conn.data(est + 0.01, "s", b"\xfeSMB" + R.randbytes(R.randint(150, 400)))
    est = conn.data(est + 0.005, "c", b"\xfeSMB" + R.randbytes(R.randint(150, 250)))
    est = conn.data(est + 0.008, "s", R.randbytes(read_bytes))
    conn.close(est + 0.05, "c")
    return est + 0.1


def print_job(net, c, printer, t, size=120000):
    conn, est = open_tcp(net, c, printer, 9100, t, scenario="print")
    if est is None:
        return t + 1
    head = b"%!PS-Adobe-3.0\n%%Creator: Windows PSCRIPT\n%%Pages: 3\n"
    est = conn.data(est, "c", head + R.randbytes(size))
    conn.close(est + R.uniform(0.05, 0.4), "c")
    return est + 0.5


def udp_noise(net, hosts, t):
    c = R.choice(hosts["clients"])
    kind = R.choices(["mdns", "llmnr", "nbns", "ssdp", "ntp"], [4, 3, 2, 2, 2])[0]
    if kind == "ntp":
        srv = net.by_ip[LAN + "53"]
        sport = R.randint(1024, 65535)
        smac, dmac = net.macs(c, srv.ip)
        net.tl.emit(t, Ether(src=smac, dst=dmac) / IP(src=c.ip, dst=srv.ip, ttl=c.ttl, id=c.ipid()) /
                    UDP(sport=sport, dport=123) / Raw(ntp_packet(3, 0, t)), scenario="ntp")
        smac2, dmac2 = net.macs(srv, c.ip)
        net.tl.emit(t + net.rtt(c, srv), Ether(src=smac2, dst=dmac2) /
                    IP(src=srv.ip, dst=c.ip, ttl=srv.ttl, id=srv.ipid()) /
                    UDP(sport=123, dport=sport) / Raw(ntp_packet(4, 2, t)), scenario="ntp")
        return
    if kind == "mdns":
        dst, dport = "224.0.0.251", 5353
        payload = DNS(id=0, qd=DNSQR(qname="_services._dns-sd._udp.local", qtype="PTR"))
    elif kind == "llmnr":
        dst, dport = "224.0.0.252", 5355
        payload = DNS(id=R.getrandbits(16), qd=DNSQR(qname=R.choice(["wpad", "fileserver", "nas"]), qtype="A"))
    elif kind == "nbns":
        dst, dport = BCAST, 137
        payload = Raw(struct.pack("!HHHHHH", R.getrandbits(16), 0x0110, 1, 0, 0, 0) +
                      b"\x20" + b"FILESERVER".ljust(32, b"\x00") + b"\x00\x20\x00\x01")
    else:
        dst, dport = "239.255.255.250", 1900
        payload = Raw(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                      b'MAN: "ssdp:discover"\r\nMX: 3\r\nST: ssdp:all\r\n\r\n')
    dmac = "ff:ff:ff:ff:ff:ff" if dst == BCAST else mcast_mac(dst)
    pkt = Ether(src=c.mac, dst=dmac) / IP(src=c.ip, dst=dst, ttl=1 if dst.startswith("224.") else 64,
                                          id=c.ipid()) / UDP(sport=dport if kind != "ssdp" else R.randint(40000, 60000),
                                                             dport=dport)
    pkt = pkt / (payload if isinstance(payload, Raw) else payload)
    net.tl.emit(t, pkt, scenario=kind)


def make_topology(net: Net):
    def add(ip, os="linux", role="client", services=(), name=None):
        return net.add(Host(ip, rand_mac(), os, role, services, name))

    net.gw = add(GW_IP, "linux", "router", name="gw")
    dns = add(LAN + "53", "linux", "dns", (53, 123), "dns")
    web = add(LAN + "20", "linux", "web", (80, 443), "portal")
    app = add(LAN + "21", "linux", "app", (8080,), "git")
    jump = add(LAN + "22", "linux", "ssh", (22,), "jump")
    files = add(LAN + "25", "win", "files", (445, 139, 3389), "fileserver")
    printer = add(LAN + "40", "iot", "printer", (80, 631, 9100), "printer")
    clients = [add(LAN + str(101 + i), R.choice(["win", "win", "mac", "linux"]), "client")
               for i in range(20)]
    insider = add(LAN + "66", "linux", "insider", name="compromised-ws")

    for name, ip, rtt in EXT_SITES:
        h = add(ip, R.choice(["linux", "linux", "win"]), "ext-web", (80, 443), name)
        h.rtt = rtt
        net.dns_map[name] = h
        net.sites.append((name, h))
    for name, h in [("portal.corp.local", web), ("git.corp.local", app),
                    ("jump.corp.local", jump), ("files.corp.local", files),
                    ("printer.corp.local", printer)]:
        net.dns_map[name] = h
    net.sites.append(("portal.corp.local", web))

    ext_atk = add("203.0.113.66", "linux", "attacker", name="scanner")
    ext_atk.rtt = 0.055
    sweeper = add("198.51.100.23", "linux", "attacker", name="sweeper")
    sweeper.rtt = 0.07
    hping = add("198.51.100.99", "linux", "attacker", name="craft")
    hping.rtt = 0.06

    return dict(gw=net.gw, dns=dns, web=web, app=app, jump=jump, files=files,
                printer=printer, clients=clients, admin=clients[0], insider=insider,
                ext_atk=ext_atk, sweeper=sweeper, hping=hping)


def background(net, hosts, t0, t1, scale):
    
    lam = 3.0 * scale
    t = t0
    while t < t1:
        t += R.expovariate(lam * (0.7 + 0.5 * math_wave(t, t1)))
        if t >= t1:
            break
        c = R.choice(hosts["clients"])
        kind = R.choices(
            ["http", "https", "dns", "smb", "ssh", "download", "print", "telemetry"],
            [22, 30, 10, 8, 3, 5, 2, 12])[0]
        if kind == "http":
            name, s = R.choice(net.sites)
            s2, tr = dns_lookup(net, c, name, t)
            http_session(net, c, s2 or s, tr + 0.001, name, 80, R.randint(3, 8))
        elif kind == "https":
            name, s = R.choice(net.sites)
            s2, tr = dns_lookup(net, c, name, t)
            tls_session(net, c, s2 or s, tr + 0.001, name, R.randint(2, 5))
        elif kind == "dns":
            dns_lookup(net, c, R.choice(net.sites)[0], t, R.choice(["A", "A", "AAAA"]))
        elif kind == "smb":
            smb_session(net, c, hosts["files"], t, R.randint(20000, 300000))
        elif kind == "ssh":
            ssh_session(net, hosts["admin"], hosts["jump"], t, True, failed=R.choice([0, 0, 1]))
        elif kind == "download":
            name, s = R.choice(net.sites)
            tls_session(net, c, s, t, name, requests=1, download=int(R.randint(200000, 900000) * scale))
        elif kind == "print":
            print_job(net, c, hosts["printer"], t, int(R.randint(30000, 200000) * scale))
        else:
            name, s = R.choice(net.sites)
            tls_session(net, c, s, t, name, requests=1)

    
    t = t0
    while t < t1:
        t += R.expovariate(2.0 * scale)
        if t < t1:
            udp_noise(net, hosts, t)


def math_wave(t, total):
    import math
    return 0.5 + 0.5 * math.sin(2 * math.pi * t / max(total, 1))


def hard_negatives(net, hosts, D):
    mon = hosts["app"]
    alive = [h for h in net.by_ip.values() if h.local and h.role != "attacker"]
    t = 5.0
    while t < D:
        for h in alive:
            icmp_ping(net, mon, h, t + R.uniform(0, 0.4), count=1, scenario="monitoring")
        for srv in (hosts["web"], hosts["jump"], hosts["files"], hosts["printer"]):
            for port in srv.services[:3]:
                conn, est = open_tcp(net, mon, srv, port, t + R.uniform(0, 0.5), scenario="monitoring")
                if est is not None:
                    conn.rst(est + 0.01, "c")          
        t += 30.0

    
    ssh_session(net, hosts["admin"], hosts["jump"], 0.38 * D, True, failed=3, scenario="ssh-typo")

   
    name, s = net.sites[1]
    for i in range(12):
        tls_session(net, hosts["clients"][3], s, 0.6 * D + i * 0.05, name, requests=1,
                    download=150000, scenario="parallel-download")


    for i in range(10):
        smb_session(net, hosts["files"], hosts["app"], 0.66 * D + i * 1.2, 40000, scenario="backup")



NMAP_FP = dict(win=1024, opts="mss", ttl=51, df=False, ipid="rand")     # nmap -sS
HPING_FP = dict(win=512, opts="none", ttl=64, df=False, ipid="inc")     # hping3

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995,
             1433, 1521, 1723, 2049, 2121, 3306, 3389, 5432, 5900, 5901, 6379, 8000, 8080,
             8081, 8443, 8888, 9000, 9090, 9100, 9200, 11211, 27017, 631, 515, 161, 389, 636]


def port_scan(net, atk, victim, t0, nports=200):
   
    ports = list(dict.fromkeys(TOP_PORTS + R.sample(range(1, 1025), min(nports, 1024))))
    ports = ports[:nports]
    R.shuffle(ports)
    t, end = t0, t0
    for i, port in enumerate(ports):
        t += R.uniform(0.004, 0.025)                     
        sport = 40000 + (i % 50) * 7 + R.randint(0, 5)
        if port in victim.services:
            state = "open"
        elif port in (135, 139, 445, 3389, 1433):
            state = "filtered"
        else:
            state = "closed"
        conn, est = open_tcp(net, atk, victim, port, t, sport=sport,
                             label="port_scan", scenario="port_scan", fp=NMAP_FP, state=state)
        if state == "open":
            conn.rst(est + conn.d + R.uniform(0.0001, 0.001), "c")   # half-open: RST вместо ACK
            end = max(end, est + 0.01)
        elif state == "filtered":
            end = max(end, t + 3.2)
        else:
            end = max(end, t + conn.rtt)
    net.tl.mark("port_scan", "port_scan", t0, end, attacker=atk.ip, victim=victim.ip,
                ports=len(ports), tool="nmap -sS -T4")
    return end


def network_sweep(net, atk, t0):
    
    tl = net.tl
    order = list(range(1, 255))
    R.shuffle(order)
    t = t0
    for n in order:
        ip = LAN + str(n)
        t += R.uniform(0.003, 0.02)
        dst = net.by_ip.get(ip)
        target = dst or Host(ip, "00:00:00:00:00:00", "linux")
        icmp_ping(net, atk, target, t, count=1, label="network_sweep",
                  scenario="network_sweep", role_c="attack", role_s="response")
        conn, est = open_tcp(net, atk, target, 445, t + 0.002, sport=50000 + n,
                             label="network_sweep", scenario="network_sweep",
                             fp=NMAP_FP, state="open" if (dst and 445 in dst.services) else "closed")
        if not dst:                                     
            for k in range(2):
                tl.emit(t + 0.004 + k, Ether(src=net.gw.mac, dst="ff:ff:ff:ff:ff:ff") /
                        ARP(op=1, hwsrc=net.gw.mac, psrc=GW_IP, pdst=ip),
                        "network_sweep", "network_sweep", "response")
        elif est is not None:
            conn.rst(est + conn.d, "c")
    end = t + 3
    net.tl.mark("network_sweep_ext", "network_sweep", t0, end, attacker=atk.ip,
                targets="192.168.10.0/24", tool="nmap -sn + SYN 445")
    return end


def internal_sweep(net, atk, t0):
    
    tl = net.tl
    t = t0
    alive = []
    for n in range(1, 255):
        ip = LAN + str(n)
        t += R.uniform(0.001, 0.008)
        tl.emit(t, Ether(src=atk.mac, dst="ff:ff:ff:ff:ff:ff") /
                ARP(op=1, hwsrc=atk.mac, psrc=atk.ip, pdst=ip),
                "network_sweep", "network_sweep_int", "attack")
        h = net.by_ip.get(ip)
        if h and h.ip != atk.ip:
            tl.emit(t + R.uniform(0.0002, 0.0015), Ether(src=h.mac, dst=atk.mac) /
                    ARP(op=2, hwsrc=h.mac, psrc=h.ip, hwdst=atk.mac, pdst=atk.ip),
                    "network_sweep", "network_sweep_int", "response")
            alive.append(h)
    for h in alive:
        t += R.uniform(0.01, 0.06)
        state = "open" if 22 in h.services else "closed"
        conn, est = open_tcp(net, atk, h, 22, t, label="network_sweep",
                             scenario="network_sweep_int", fp=NMAP_FP, state=state)
        if est is not None:
            conn.rst(est + conn.d, "c")
    net.tl.mark("network_sweep_int", "network_sweep", t0, t + 1, attacker=atk.ip,
                tool="arp-scan + SYN 22")
    return t + 1


def ssh_bruteforce(net, atk, victim, t0, nattempts=120, parallel=6):
    banners = [b"SSH-2.0-libssh2_1.10.0\r\n", b"SSH-2.0-libssh_0.9.6\r\n",
               b"SSH-2.0-PuTTY_Release_0.78\r\n"]
    kex = ssh_kexinit()
    srv_banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
    srv_kex = ssh_kexinit()
    ends = []
    for i in range(nattempts):
        t = t0 + (i // parallel) * R.uniform(0.35, 1.1) + (i % parallel) * R.uniform(0.002, 0.05)
        drop = R.random() < 0.07                        
        conn, est = open_tcp(net, atk, victim, 22, t, sport=R.randint(33000, 60000),
                             label="brute_force", scenario="brute_force",
                             state="filtered" if drop else "open")
        if est is None:
            ends.append(t + 3.1)
            continue
        est = conn.data(est, "c", R.choice(banners))
        est = conn.data(est + 0.002, "s", srv_banner)
        est = conn.data(est + 0.003, "c", kex)
        est = conn.data(est + 0.005, "s", srv_kex)
        est = conn.data(est + 0.004, "c", ssh_pkt(b"\x1e" + struct.pack("!I", 32) + R.randbytes(32)))
        est = conn.data(est + 0.012, "s", ssh_pkt(R.randbytes(R.randint(200, 300))))
        est = conn.data(est + 0.003, "c", ssh_pkt(b"\x15"))
        est = conn.data(est + 0.002, "s", ssh_pkt(b"\x15"))
        for _ in range(R.randint(1, 3)):                
            est = conn.data(est + R.uniform(0.02, 0.12), "c", ssh_pkt(R.randbytes(R.randint(90, 140))))
            est = conn.data(est + R.uniform(0.03, 0.15), "s", ssh_pkt(R.randbytes(R.randint(48, 80))))
        est = conn.data(est + 0.01, "s", ssh_pkt(b"\x01" + struct.pack("!I", 11) +
                                                 b"Too many authentication failures" + b"\x00\x00"))
        conn.close(est + R.uniform(0.005, 0.05), "c")
        ends.append(est + 0.1)
    end = max(ends)
    net.tl.mark("brute_force_ssh", "brute_force", t0, end, attacker=atk.ip, victim=victim.ip,
                attempts=nattempts, parallel=parallel, tool="hydra-like (libssh2)")
    return end


def flag_anomalies(net, atk, victim, t0, label="tcp_flag_anomaly"):
    t = t0
    probes = [("N", ""), ("F", "F"), ("X", "FPU"), ("A", "A"), ("SF", "SF"), ("FR", "FR")]
    for tool, flags in probes:
        for port in R.sample(TOP_PORTS, 6):
            t += R.uniform(0.02, 0.12)
            conn = Tcp(net, atk, victim, port, sport=R.randint(40000, 60000),
                       label=label, scenario="flag_anomaly",
                       fp=NMAP_FP if tool != "SF" else HPING_FP)
            conn._send(t, "c", flags, seq=R.getrandbits(32) if tool in ("A", "SF", "FR") else 0,
                       ack=R.getrandbits(32) if tool in ("A", "FR") else 0)
            if port not in victim.services and tool != "N" or tool == "A":
                if R.random() < 0.8:
                    conn._send(t + conn.d, "s", "RA", seq=0, ack=R.getrandbits(32), win=0, opts=[])
    net.tl.mark("flag_anomaly", label, t0, t + 0.5, attacker=atk.ip, victim=victim.ip,
                tool="nmap -sN/-sF/-sX/-sA + hping3 --syn --fin")
    return t + 0.5


BOT_FINGERPRINTS = [
    dict(win=64240, ttl=64, opts="linux", mss=1460, wscale=7),
    dict(win=8192, ttl=128, opts="win", mss=1460, wscale=8),
    dict(win=65535, ttl=64, opts="mac", mss=1460, wscale=6),
    dict(win=16384, ttl=64, opts="mss", mss=1380, wscale=0),
    dict(win=512, ttl=64, opts="none", mss=1460, wscale=0),     
    dict(win=29200, ttl=64, opts="mss_sack", mss=1400, wscale=7),
]


def syn_flood(net, victim, t0, dur=10.0, pps=2000, mode="spoofed", clients=()):
    tl = net.tl
    dport = 443
    bots = []
    for i in range(300):
        bots.append((f"{R.choice([45, 91, 103, 185, 193])}.{R.randint(1,254)}."
                     f"{R.randint(1,254)}.{R.randint(1,254)}", R.choice(BOT_FINGERPRINTS)))
    t, n_sent = t0, 0
    while t < t0 + dur:
        phase = (t - t0) / dur
        rate = pps * (0.35 + 0.65 * min(1.0, phase * 3)) * R.uniform(0.7, 1.35)  # ramp + бёрсты
        t += R.expovariate(max(rate, 1))
        if t >= t0 + dur:
            break
        if mode == "botnet":
            src_ip, fp = bots[n_sent % len(bots)]
        else:
            src_ip = (f"{R.choice([23, 45, 62, 91, 103, 141, 185, 193, 212])}."
                      f"{R.randint(1,254)}.{R.randint(1,254)}.{R.randint(1,254)}")
            fp = R.choice(BOT_FINGERPRINTS)
        isn = R.getrandbits(32)
        opts = syn_options(fp["opts"], fp["mss"], R.getrandbits(32), fp["wscale"])
        tl.emit(t, Ether(src=net.gw.mac, dst=victim.mac) /
                IP(src=src_ip, dst=victim.ip, ttl=max(1, fp["ttl"] - R.randint(3, 15)),
                   id=R.randint(0, 65535), flags="DF" if R.random() < 0.8 else 0) /
                TCP(sport=R.randint(1024, 65535), dport=dport, flags="S", seq=isn,
                    window=fp["win"], options=opts),
                "syn_flood", "syn_flood", "attack")
        n_sent += 1
        if R.random() < 0.3:
            s_isn = R.getrandbits(32)
            for k, backoff in enumerate((0.0, 1.0, 3.0)):
                if k and R.random() < 0.4:
                    break
                tl.emit(t + 0.0004 + backoff, Ether(src=victim.mac, dst=net.gw.mac) /
                        IP(src=victim.ip, dst=src_ip, ttl=victim.ttl, id=victim.ipid(), flags="DF") /
                        TCP(sport=dport, dport=R.randint(1024, 65535), flags="SA", seq=s_isn,
                            ack=(isn + 1) & 0xFFFFFFFF, window=65160,
                            options=syn_options("linux", MSS, victim.tsval(t), 7)),
                        "syn_flood", "syn_flood", "response")
    for i, c in enumerate(clients[:6]):
        tc = t0 + 0.5 + i * 0.7
        conn = Tcp(net, c, victim, dport, label="legit", scenario="flood_collateral")
        isn = conn.c_isn
        conn._send(tc, "c", "S")
        for backoff in (1.0, 2.0, 4.0):
            tc += backoff
            conn._send(tc, "c", "S", seq=isn, ack=0)
        if i % 2 == 0:                                   
            est = conn.connect(tc + 8.0)
            if est:
                conn.rst(est + 0.5, "c")
    end = t0 + dur + 12
    net.tl.mark("syn_flood", "syn_flood", t0, end, victim=victim.ip, mode=mode,
                syn_packets=n_sent, mean_pps=round(n_sent / dur, 1))
    return end

def build(args):
    tl = Timeline()
    net = Net(tl)
    hosts = make_topology(net)
    D = args.duration

    background(net, hosts, 0.0, D, args.scale)
    if not args.no_hard_negatives:
        hard_negatives(net, hosts, D)

    a = args.attack_scale
    port_scan(net, hosts["ext_atk"], hosts["web"], 0.12 * D, int(200 * a))
    flag_anomalies(net, hosts["ext_atk"], hosts["web"], 0.22 * D)
    network_sweep(net, hosts["sweeper"], 0.32 * D)
    internal_sweep(net, hosts["insider"], 0.45 * D)
    ssh_bruteforce(net, hosts["insider"], hosts["jump"], 0.55 * D, int(120 * a), parallel=6)
    syn_flood(net, hosts["web"], 0.72 * D, dur=min(12.0, 0.15 * D),
              pps=int(args.flood_pps * a), mode=args.flood_mode, clients=hosts["clients"])
    flag_anomalies(net, hosts["hping"], hosts["app"], 0.92 * D)

    tl.rows.sort(key=lambda r: r[0])
    return tl, net, hosts


def write_outputs(tl, args):
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        w = PcapWriter(str(out), linktype=1, nano=args.nano)
    except TypeError:
        w = PcapWriter(str(out), linktype=1)
    for t, raw, *_ in tl.rows:
        frame = Ether(raw)
        frame.time = BASE_T + t
        w.write(frame)
    w.close()

    lp = Path(args.labels)
    lp.parent.mkdir(parents=True, exist_ok=True)
    with lp.open("w", newline="", encoding="utf-8") as f:
        wr = csv.writer(f)
        wr.writerow(["frame", "time", "label", "scenario", "role",
                     "src", "dst", "proto", "sport", "dport", "flags"])
        for i, (t, raw, label, sc, role, src, dst, proto, sp, dp, fl) in enumerate(tl.rows, 1):
            wr.writerow([i, f"{BASE_T + t:.6f}", label, sc, role, src, dst, proto, sp, dp, fl])

    Path(args.meta).write_text(json.dumps(dict(
        base_time=BASE_T, duration=args.duration, seed=args.seed,
        packets=len(tl.rows), scenarios=tl.scenarios), ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def report(tl, args):
    rows = tl.rows
    by_label = Counter(r[2] for r in rows)
    by_sc = Counter(r[3] for r in rows)
    print(f"[+] PCAP: {args.out}   пакетов: {len(rows)}   длительность: {args.duration:.1f} c")
    print(f"[+] Метки: {dict(by_label)}")
    print("[+] Сценарии:")
    for k, v in by_sc.most_common():
        print(f"      {k:24s} {v}")
        
    scan = [r for r in rows if r[2] == "port_scan" and r[4] == "attack"]
    sweep = [r for r in rows if r[2] == "network_sweep" and r[4] == "attack"]
    bf = [r for r in rows if r[2] == "brute_force" and r[4] == "attack" and r[10] == "S"]
    anom = Counter(r[10] for r in rows if r[2] == "tcp_flag_anomaly" and r[4] == "attack")
    flood = [r for r in rows if r[2] == "syn_flood" and r[4] == "attack"]
    bins = defaultdict(int)
    for r in flood:
        bins[int(r[0])] += 1
    print("\n[i] Проверка порогов:")
    print(f"    port_scan:        уникальных портов = {len({r[9] for r in scan})}")
    print(f"    network_sweep:    уникальных целей  = {len({r[6] for r in sweep})}")
    print(f"    brute_force:      SYN к 22          = {len(bf)}")
    print(f"    tcp_flag_anomaly: флаги             = {dict(anom)}")
    print(f"    syn_flood:        пик pps           = {max(bins.values()) if bins else 0}")


def main():
    p = argparse.ArgumentParser(description="Генератор реалистичного трафика (5 атак + фон)")
    p.add_argument("--out", default="data/samples/attacks.pcap")
    p.add_argument("--labels", default="data/samples/labels.csv")
    p.add_argument("--meta", default="data/samples/scenarios.json")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--duration", type=float, default=120.0, help="длина captures, c")
    p.add_argument("--scale", type=float, default=1.0, help="интенсивность фона")
    p.add_argument("--attack-scale", type=float, default=1.0, help="интенсивность атак")
    p.add_argument("--flood-pps", type=int, default=2000)
    p.add_argument("--flood-mode", choices=["spoofed", "botnet"], default="spoofed")
    p.add_argument("--nano", action="store_true", help="pcapng-совместимая наносекундная точность")
    p.add_argument("--no-hard-negatives", action="store_true")
    args = p.parse_args()

    R.seed(args.seed)
    tl, net, hosts = build(args)
    write_outputs(tl, args)
    report(tl, args)


if __name__ == "__main__":
    main()
