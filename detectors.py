
import shlex
from collections import defaultdict, deque, Counter

THRESHOLDS = {
    'port_scan':      {'min_uniq_dports': 25, 'min_syn': 20, 'window': 10.0, 'merge': 5.0},
    'sweep':          {'min_uniq_dst': 25, 'window': 10.0, 'merge': 5.0},
    'brute_force':    {'service_ports': {22, 23, 21, 25, 110, 143, 3389, 445, 3306, 1433, 5432},
                       'min_attempts': 25, 'window': 60.0, 'merge': 5.0},
    'flag_anomaly':   {'min_hard': 3, 'merge': 10.0},
    'dos_like_flood': {'min_uniq_src': 50, 'min_syn': 300, 'window': 1.0, 'merge': 5.0},
}


def _filter_src_dst(src, dst):
    return f"ip.src == {src} && ip.dst == {dst}"


def _tshark(pcap, disp):
    return (f'tshark -n -r {shlex.quote(str(pcap))} -Y {shlex.quote(disp)} -T fields '
            f'-e frame.number -e frame.time -e ip.src -e ip.dst -e tcp.dstport -e tcp.flags')


def _groups(events, key):
    g = defaultdict(list)
    for e in events:
        g[key(e)].append(e)
    return g


def _volume_episodes(events, key, value, window, min_uniq, min_count, merge):
   
    out = defaultdict(list)
    for k, evs in _groups(events, key).items():
        q, cnt, active = deque(), Counter(), None
        for e in evs:
            ts = e[0]
            v = value(e) if value else None
            q.append((ts, v))
            if v is not None:
                cnt[v] += 1
            while q and ts - q[0][0] > window:
                _, old = q.popleft()
                if old is not None:
                    cnt[old] -= 1
                    if cnt[old] <= 0:
                        del cnt[old]
            uniq = len(cnt) if value else 0
            count = len(q)
            if uniq >= min_uniq and count >= min_count:
                if active and ts - active['t_end'] <= merge:
                    active['t_end'] = ts
                    active['uniq'] = max(active['uniq'], uniq)
                    active['count'] = max(active['count'], count)
                else:
                    if active:
                        out[k].append(active)
                    active = {'t_start': q[0][0], 't_end': ts, 'uniq': uniq, 'count': count}
        if active:
            out[k].append(active)
    return out


def detect_port_scan(agg, pcap):
    th = THRESHOLDS['port_scan']
    out = []
    eps = _volume_episodes(agg.syn_events, lambda e: (e[1], e[2]), lambda e: e[4],
                           th['window'], th['min_uniq_dports'], th['min_syn'], th['merge'])
    for (src, dst), episodes in eps.items():
        for ep in episodes:
            disp = f"{_filter_src_dst(src, dst)} && tcp.flags.syn == 1 && tcp.flags.ack == 0"
            out.append({
                'type': 'port_scan', 'severity': 'high',
                'src_ip': src, 'dst_ip': dst,
                't_start': ep['t_start'], 't_end': ep['t_end'],
                'evidence': (f"источник {src} за {ep['t_end'] - ep['t_start']:.1f} c обратился к "
                             f"{ep['uniq']} разным портам {dst}, SYN: {ep['count']}"),
                'metrics': {'uniq_dports': ep['uniq'], 'syn': ep['count']},
                'wireshark_filter': disp, 'tshark_command': _tshark(pcap, disp),
            })
    return out


def detect_sweep(agg, pcap):
    th = THRESHOLDS['sweep']
    out = []
    eps = _volume_episodes(agg.syn_events, lambda e: (e[1], e[4]), lambda e: e[2],
                           th['window'], th['min_uniq_dst'], 1, th['merge'])
    for (src, dport), episodes in eps.items():
        for ep in episodes:
            disp = (f"ip.src == {src} && tcp.dstport == {dport} && "
                    f"tcp.flags.syn == 1 && tcp.flags.ack == 0")
            out.append({
                'type': 'network_sweep', 'severity': 'medium',
                'src_ip': src, 'dst_ip': '(несколько)', 'dst_port': dport,
                't_start': ep['t_start'], 't_end': ep['t_end'],
                'evidence': (f"источник {src} за {ep['t_end'] - ep['t_start']:.1f} c "
                             f"просканировал {ep['uniq']} адресов на порту {dport}"),
                'metrics': {'uniq_dst': ep['uniq'], 'syn': ep['count'], 'dst_port': dport},
                'wireshark_filter': disp, 'tshark_command': _tshark(pcap, disp),
            })
    return out


def detect_brute_force(agg, pcap):
    th = THRESHOLDS['brute_force']
    out = []
    events = [e for e in agg.syn_events if e[4] in th['service_ports']]
    eps = _volume_episodes(events, lambda e: (e[1], e[2], e[4]), None,
                           th['window'], 0, th['min_attempts'], th['merge'])
    for (src, dst, dport), episodes in eps.items():
        for ep in episodes:
            disp = f"{_filter_src_dst(src, dst)} && tcp.dstport == {dport}"
            out.append({
                'type': 'brute_force', 'severity': 'high',
                'src_ip': src, 'dst_ip': dst, 'dst_port': dport,
                't_start': ep['t_start'], 't_end': ep['t_end'],
                'evidence': (f"к сервисному порту {dport} на {dst} источник {src} "
                             f"выполнил {ep['count']} попыток соединения за "
                             f"{ep['t_end'] - ep['t_start']:.1f} c"),
                'metrics': {'attempts': ep['count'], 'dst_port': dport},
                'wireshark_filter': disp, 'tshark_command': _tshark(pcap, disp),
            })
    return out


def detect_flag_anomaly(agg, pcap):
    th = THRESHOLDS['flag_anomaly']
    out = []
    groups = defaultdict(list)
    for ts, src, dst, dport, kind in agg.hard_events:
        groups[(src, dst)].append((ts, dport, kind))
    for (src, dst), evs in groups.items():
        episodes, active = [], None
        for ts, dport, kind in evs:
            if active and ts - active['t_end'] <= th['merge']:
                active['t_end'] = ts
                active[kind] += 1
                active['dports'].add(dport)
            else:
                if active:
                    episodes.append(active)
                active = {'t_start': ts, 't_end': ts, 'null': 0, 'xmas': 0,
                          'synfin': 0, 'dports': {dport}}
                active[kind] += 1
        if active:
            episodes.append(active)
        for g in episodes:
            hard = g['null'] + g['xmas'] + g['synfin']
            if hard < th['min_hard']:
                continue
            parts = []
            if g['null']:
                parts.append(f"NULL: {g['null']}")
            if g['xmas']:
                parts.append(f"Xmas: {g['xmas']}")
            if g['synfin']:
                parts.append(f"SYN+FIN: {g['synfin']}")
            disp = (f"{_filter_src_dst(src, dst)} && "
                    f"(tcp.flags == 0x000 || tcp.flags == 0x029 || tcp.flags == 0x003)")
            out.append({
                'type': 'tcp_flag_anomaly', 'severity': 'medium',
                'src_ip': src, 'dst_ip': dst,
                't_start': g['t_start'], 't_end': g['t_end'],
                'evidence': "; ".join(parts) + f"; портов: {len(g['dports'])}",
                'metrics': {'null': g['null'], 'xmas': g['xmas'], 'synfin': g['synfin'],
                            'uniq_dports': len(g['dports'])},
                'wireshark_filter': disp, 'tshark_command': _tshark(pcap, disp),
            })
    return out


def detect_dos_flood(agg, pcap):
    th = THRESHOLDS['dos_like_flood']
    out = []
    eps = _volume_episodes(agg.syn_events, lambda e: (e[2], e[4]), lambda e: e[1],
                           th['window'], th['min_uniq_src'], th['min_syn'], th['merge'])
    for (dst, dport), episodes in eps.items():
        for ep in episodes:
            disp = (f"ip.dst == {dst} && tcp.dstport == {dport} && "
                    f"tcp.flags.syn == 1 && tcp.flags.ack == 0")
            out.append({
                'type': 'dos_like_flood', 'severity': 'critical',
                'src_ip': '(распределённо)', 'dst_ip': dst, 'dst_port': dport,
                't_start': ep['t_start'], 't_end': ep['t_end'],
                'evidence': (f"на {dst}:{dport} за {ep['t_end'] - ep['t_start']:.1f} c "
                             f"поступило до {ep['count']} SYN/с от {ep['uniq']} источников"),
                'metrics': {'uniq_src': ep['uniq'], 'syn_per_sec': ep['count'],
                            'dst_port': dport},
                'wireshark_filter': disp, 'tshark_command': _tshark(pcap, disp),
            })
    return out


def run_all(agg, pcap):
    alerts = []
    alerts += detect_port_scan(agg, pcap)
    alerts += detect_sweep(agg, pcap)
    alerts += detect_brute_force(agg, pcap)
    alerts += detect_flag_anomaly(agg, pcap)
    alerts += detect_dos_flood(agg, pcap)
    return alerts


def print_alerts(alerts):
    if not alerts:
        print("[=] Аномалий не обнаружено.")
        return
    print(f"[!] Обнаружено аномалий: {len(alerts)}\n")
    for i, a in enumerate(alerts, 1):
        print(f"--- ALERT {i}: {a['type']} [{a['severity']}] ---")
        print(f"    src = {a['src_ip']}  dst = {a['dst_ip']}")
        if 't_start' in a:
            print(f"    окно: {a['t_start']:.3f} - {a['t_end']:.3f}")
        print(f"    evidence: {a['evidence']}")
        print(f"    metrics: {a['metrics']}")
        print()
