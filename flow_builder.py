FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


class FlowAggregator:
    def __init__(self):
        self.directed = {}    
        self.bidir = {}      
        self.scan = {}       
        self.svc = {}         
        self.dst_agg = {}     
        self.syn_events = []    
        self.hard_events = []   
        self.max_events = 1_000_000

    def _new_stream(self, ts):
        return {'pkts': 0, 'bytes': 0, 'first': ts, 'last': ts,
                'syn': 0, 'ack': 0, 'fin': 0, 'rst': 0, 'psh': 0, 'urg': 0,
                'null': 0, 'xmas': 0, 'synfin': 0}

    def add(self, ts, length, src, dst, sport, dport, proto, flags):
        is_tcp = (proto == 6)
        if is_tcp:
            flags = flags or 0

        
        dk = (src, dst, sport, dport, proto)
        d = self.directed.get(dk)
        if d is None:
            d = self._new_stream(ts)
            self.directed[dk] = d
        d['pkts'] += 1
        d['bytes'] += length
        d['first'] = min(d['first'], ts)
        d['last'] = max(d['last'], ts)
        
        if is_tcp:
            if flags & SYN: d['syn'] += 1
            if flags & ACK: d['ack'] += 1
            if flags & FIN: d['fin'] += 1
            if flags & RST: d['rst'] += 1
            if flags & PSH: d['psh'] += 1
            if flags & URG: d['urg'] += 1
            
           
            if flags == 0:
                d['null'] += 1
            if (flags & (FIN | PSH | URG)) == (FIN | PSH | URG):
                d['xmas'] += 1
            if (flags & (SYN | FIN)) == (SYN | FIN):
                d['synfin'] += 1

           
            if (flags & SYN) and not (flags & ACK):
                self.syn_events.append((ts, src, dst, sport, dport))

            if flags == 0:
                self.hard_events.append((ts, src, dst, dport, 'null'))
            if (flags & (FIN | PSH | URG)) == (FIN | PSH | URG):
                self.hard_events.append((ts, src, dst, dport, 'xmas'))
            if (flags & (SYN | FIN)) == (SYN | FIN):
                self.hard_events.append((ts, src, dst, dport, 'synfin'))

            if len(self.syn_events) + len(self.hard_events) > self.max_events:
                raise RuntimeError(
                    "Слишком много событий: уменьшите --duration/--flood-pps/--scale "
                    "или используйте --flood-mode botnet"
                )

      
        a = (src, sport)
        b = (dst, dport)
        bk = tuple(sorted([a, b])) + (proto,)
        c = self.bidir.get(bk)
        if c is None:
            c = {'pkts': 0, 'bytes': 0, 'first': ts, 'last': ts}
            self.bidir[bk] = c
        c['pkts'] += 1
        c['bytes'] += length
        c['first'] = min(c['first'], ts)
        c['last'] = max(c['last'], ts)
        sk = (src, dst)
        s = self.scan.get(sk)
        if s is None:
            s = {'dports': set(), 'syn': 0, 'pkts': 0, 'bytes': 0,
                 'first': ts, 'last': ts}
            self.scan[sk] = s
        s['dports'].add(dport)
        s['pkts'] += 1
        s['bytes'] += length
        s['first'] = min(s['first'], ts)
        s['last'] = max(s['last'], ts)
        if is_tcp and (flags & SYN):
            s['syn'] += 1
        vk = (src, dst, dport)
        v = self.svc.get(vk)
        if v is None:
            v = {'sports': set(), 'syn': 0, 'pkts': 0, 'first': ts, 'last': ts}
            self.svc[vk] = v
        v['sports'].add(sport)
        v['pkts'] += 1
        v['first'] = min(v['first'], ts)
        v['last'] = max(v['last'], ts)
        if is_tcp and (flags & SYN):
            v['syn'] += 1

        t = self.dst_agg.get(dst)
        if t is None:
            t = {'srcs': set(), 'syn': 0, 'pkts': 0, 'bytes': 0}
            self.dst_agg[dst] = t
        t['srcs'].add(src)
        t['pkts'] += 1
        t['bytes'] += length
        if is_tcp and (flags & SYN):
            t['syn'] += 1

    def report(self, top=10):
        lines = []
        lines.append(f"Направленных потоков: {len(self.directed)}")
        lines.append(f"Бинаправленных соединений: {len(self.bidir)}")
        lines.append("")
        lines.append("--- топ направленных потоков (по пакетам) ---")
        
        import heapq
        items = heapq.nlargest(top, self.directed.items(), key=lambda kv: kv[1]['pkts'])
        
        for (src, dst, sp, dp, proto), d in items:
            dur = d['last'] - d['first']
            lines.append(
                f"{src}:{sp} -> {dst}:{dp} proto={proto} | pkts={d['pkts']} "
                f"bytes={d['bytes']} dur={dur:.3f}s | "
                f"SYN={d['syn']} ACK={d['ack']} FIN={d['fin']} RST={d['rst']} "
                f"uniq_dports=1"
            )
        lines.append("")
        lines.append("--- бинаправленные соединения ---")
        
        from itertools import islice
        for (pa, pb, proto), c in islice(self.bidir.items(), top):
            dur = c['last'] - c['first']
            lines.append(f"{pa} <-> {pb} proto={proto} | pkts={c['pkts']} "
                         f"bytes={c['bytes']} dur={dur:.3f}s")
        return "\n".join(lines)
