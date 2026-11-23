import sys
import os
import struct
import socket

from flow_builder import FlowAggregator
from detectors import run_all, print_alerts
from wireshark_exporter import export

DLT_NAMES = {
    0:   'NULL (loopback, BSD)',
    1:   'EN10MB (Ethernet)',
    12:  'RAW (IP без обёртки)',
    108: 'LOOP (loopback, OpenBSD)',
    113: 'LINUX_SLL (Linux cooked)',
}


def read_linktype(filepath):
    with open(filepath, 'rb') as f:
        g = f.read(24)
    if len(g) < 24:
        return 1, 'заголовок короче 24 байт'
    magic = g[0:4]
    if magic == b'\xd4\xc3\xb2\xa1':
        endian = '<'
    elif magic == b'\xa1\xb2\xc3\xd4':
        endian = '>'
    else:
        return 1, f'неизвестный magic: {magic.hex()}'
    network = struct.unpack(endian + 'I', g[20:24])[0]
    return network, 'ok'


def ip_offset(buf, linktype):
    if linktype in (0, 108):
        return 4
    if linktype == 12:
        return 0
    if linktype == 113:
        return 16
    if linktype == 1:
        if len(buf) < 14:
            return -1
        etype = struct.unpack('!H', buf[12:14])[0]
        if etype == 0x0800:
            return 14
        if etype == 0x8100:
            if len(buf) < 18:
                return -1
            etype2 = struct.unpack('!H', buf[16:18])[0]
            return 18 if etype2 == 0x0800 else -1
        return -1
    return -1


def parse_packet(buf, off):
    if off < 0 or len(buf) < off + 20:
        return None
    ver_ihl = buf[off]
    if (ver_ihl >> 4) != 4:
        return None
    ip_len = (ver_ihl & 0x0F) * 4
    if ip_len < 20 or len(buf) < off + ip_len:
        return None
    proto = buf[off + 9]
    src = socket.inet_ntoa(buf[off + 12:off + 16])
    dst = socket.inet_ntoa(buf[off + 16:off + 20])
    tcoff = off + ip_len
    sport = dport = 0
    flags = 0
    if proto == 6:
        if len(buf) < tcoff + 14:
            return None
        sport = struct.unpack('!H', buf[tcoff:tcoff + 2])[0]
        dport = struct.unpack('!H', buf[tcoff + 2:tcoff + 4])[0]
        flags = buf[tcoff + 13]
    elif proto == 17:
        if len(buf) < tcoff + 4:
            return None
        sport = struct.unpack('!H', buf[tcoff:tcoff + 2])[0]
        dport = struct.unpack('!H', buf[tcoff + 2:tcoff + 4])[0]
    return {'src': src, 'dst': dst, 'proto': proto,
            'sport': sport, 'dport': dport, 'flags': flags}


def analyze_pcap(filepath):
    import dpkt
    print(f"[*] Opening PCAP file: {filepath}")

    linktype, status = read_linktype(filepath)
    name = DLT_NAMES.get(linktype, f'неизвестный ({linktype})')
    print(f"[*] Link-layer type (DLT): {linktype} -> {name}   [{status}]")
    print(f"[*] Aggregating ALL packets into flows...\n")

    agg = FlowAggregator()
    total = 0
    ip_total = 0

    try:
        with open(filepath, 'rb') as f:
            pcap = dpkt.pcap.Reader(f)
            for ts, buf in pcap:
                total += 1
                off = ip_offset(buf, linktype)
                p = parse_packet(buf, off)
                if p is None:
                    continue
                ip_total += 1
                agg.add(ts, len(buf), p['src'], p['dst'],
                        p['sport'], p['dport'], p['proto'], p['flags'])

        print(f"[+] Всего пакетов в файле: {total}, из них IPv4: {ip_total}\n")
        print(agg.report())
        print()
        print("=== РЕЗУЛЬТАТ ДЕТЕКТОРОВ ===\n")
        alerts = run_all(agg, filepath)
        print_alerts(alerts)

        out_dir = export(alerts, filepath, "results")
        print(f"[+] Wireshark-артефакты записаны в папку: {out_dir}/")

    except FileNotFoundError:
        print("[!] File not found. Check path.")
    except Exception as e:
        print(f"[!] Critical error: {type(e).__name__}: {e}")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        target_file = sys.argv[1]
    else:
        target_file = "data/samples/vnc-sample.pcap"
    if not os.path.exists(target_file):
        print(f"[-] Test file '{target_file}' does not exist.")
        sys.exit(1)
    analyze_pcap(target_file)