
import argparse
import sys
from types import SimpleNamespace

import synth


def main():
    p = argparse.ArgumentParser(description="Только легитимный фон, без атак")
    p.add_argument("--duration", type=float, default=120.0)
    p.add_argument("--scale", type=float, default=1.0)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out", default="out/bg.pcap")
    p.add_argument("--labels", default="out/bg_labels.csv")
    p.add_argument("--meta", default="out/bg_sc.json")
    a = p.parse_args()

    needed = ("Timeline", "Net", "make_topology", "background", "hard_negatives", "write_outputs")
    missing = [n for n in needed if not hasattr(synth, n)]
    if missing:
        sys.exit(f"[!] В synth.py нет: {missing}. Пришлите synth.py — адаптирую скрипт.")

    synth.R.seed(a.seed)
    tl = synth.Timeline()
    net = synth.Net(tl)
    hosts = synth.make_topology(net)

    synth.background(net, hosts, 0.0, a.duration, a.scale)
    synth.hard_negatives(net, hosts, a.duration)   # мониторинг, backup, параллельные загрузки
    tl.rows.sort(key=lambda r: r[0])

   
    args = SimpleNamespace(
        out=a.out, labels=a.labels, meta=a.meta, nano=False,
        duration=a.duration, scale=a.scale, seed=a.seed,
        attack_scale=0.0, flood_pps=0, flood_mode="botnet",
        no_hard_negatives=False, background_only=True,
        max_packets=2_000_000, force=True,
    )
    synth.write_outputs(tl, args)

    labels = {}
    for row in tl.rows:
        labels[row[2]] = labels.get(row[2], 0) + 1
    print(f"[+] Чистый фон готов: {a.out}  ({len(tl.rows)} пакетов)")
    print(f"[+] Метки: {labels}")


if __name__ == "__main__":
    main()
