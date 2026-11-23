
import argparse
import csv
import json
import os
import sys
import time
import tracemalloc
from collections import Counter
from pathlib import Path

import dpkt
from main import read_linktype, ip_offset, parse_packet
from flow_builder import FlowAggregator
from detectors import run_all

LABEL_TO_TYPE = {"syn_flood": "dos_like_flood"}
DEFAULT_EXPECTED = {"port_scan": 1, "network_sweep": 2, "brute_force": 1,
                    "tcp_flag_anomaly": 2, "dos_like_flood": 1}
EPS = 0.5


def run_pipeline(path):
    linktype, _ = read_linktype(path)
    agg = FlowAggregator()
    total = ip_total = 0
    with open(path, "rb") as f:
        for ts, buf in dpkt.pcap.Reader(f):
            total += 1
            p = parse_packet(buf, ip_offset(buf, linktype))
            if p is None:
                continue
            ip_total += 1
            agg.add(ts, len(buf), p["src"], p["dst"],
                    p["sport"], p["dport"], p["proto"], p["flags"])
    return total, ip_total, run_all(agg, path)


def scored_run(path, mem=True):
    if mem:
        tracemalloc.start()
    t0 = time.perf_counter()
    total, ip_total, alerts = run_pipeline(path)
    dt = time.perf_counter() - t0
    peak = 0.0
    if mem:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    return {"total": total, "ip": ip_total, "alerts": alerts,
            "sec": dt, "peak_mb": peak / 1024 / 1024}


def confusion(detected, expected):
    tp = fp = fn = 0
    rows = []
    for t in sorted(set(expected) | set(detected)):
        e, d = expected.get(t, 0), detected.get(t, 0)
        t_, f_, n_ = min(e, d), max(0, d - e), max(0, e - d)
        tp += t_; fp += f_; fn += n_
        rows.append((t, e, d, t_, f_, n_))
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * prec * rec / (prec + rec)) if (prec and rec) else None
    return rows, tp, fp, fn, prec, rec, f1


def fmt(x):
    return "-" if x is None else "%.2f" % x


def expected_from_scenarios(path):
    if not path or not os.path.exists(path):
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    sc = data.get("scenarios", [])
    return Counter(LABEL_TO_TYPE.get(s["label"], s["label"]) for s in sc)


def covers(a, row, t):
    if not (a["t_start"] - EPS <= t <= a["t_end"] + EPS):
        return False
    det, dp = a["type"], a.get("dst_port")
    if det == "network_sweep":
        if row["src"] != a["src_ip"]:
            return False
        return dp is None or int(row["dport"] or 0) == dp
    if det == "dos_like_flood":
        if row["dst"] != a["dst_ip"]:
            return False
        return dp is None or int(row["dport"] or 0) == dp
    if row["src"] != a["src_ip"] or row["dst"] != a["dst_ip"]:
        return False
    if det == "brute_force" and dp is not None and int(row["dport"] or 0) != dp:
        return False
    return True


def packet_metrics(labels_path, alerts):
    per, fp_sc, fn_sc = {}, Counter(), Counter()
    with open(labels_path, encoding="utf-8") as f:
        for r in csv.DictReader(f):
            t = float(r["time"])
            hits = [a for a in alerts if covers(a, r, t)]
            if r["label"] != "legit":
                if r.get("role") != "attack":
                    continue
                d = per.setdefault(r["label"], {"attack": 0, "covered": 0})
                d["attack"] += 1
                if any(LABEL_TO_TYPE.get(r["label"], r["label"]) == a["type"] for a in hits):
                    d["covered"] += 1
                else:
                    fn_sc[r["scenario"]] += 1
            elif hits:
                fp_sc[r["scenario"]] += 1
    return per, fp_sc, fn_sc


def main():
    ap = argparse.ArgumentParser(description="Оценка качества обнаружения")
    ap.add_argument("--attacks", default="out/full.pcap")
    ap.add_argument("--background", default="out/bg.pcap")
    ap.add_argument("--scenarios", default="out/full_sc.json")
    ap.add_argument("--labels", default="out/full_labels.csv")
    ap.add_argument("--out", default="results/metrics.md")
    ap.add_argument("--fast", action="store_true", help="без tracemalloc (быстрее)")
    a = ap.parse_args()

    for p in (a.attacks, a.background):
        if not os.path.exists(p):
            sys.exit("[-] Нет файла %s" % p)

    exp1 = expected_from_scenarios(a.scenarios)
    if exp1 is None:
        exp1 = Counter(DEFAULT_EXPECTED)
        print("[i] Эталон взят из констант (scenarios.json не найден)")
    else:
        print("[i] Эталон взят из %s: %s" % (a.scenarios, dict(exp1)))

    print("=== ОЦЕНКА КАЧЕСТВА ===")
    print()

    r1 = scored_run(a.attacks, mem=not a.fast)
    det1 = Counter(x["type"] for x in r1["alerts"])
    rows1, tp1, fp1, fn1, p1, rc1, f11 = confusion(det1, exp1)
    print("[Корпус 1] %s" % a.attacks)
    print("  пакетов: %d, IPv4: %d, алертов: %d" % (r1["total"], r1["ip"], len(r1["alerts"])))
    print("  время: %.3f с | скорость: %.0f пак/с | пик кучи: %.1f МБ"
          % (r1["sec"], r1["total"] / max(r1["sec"], 1e-9), r1["peak_mb"]))
    print("  класс            посажено  поймано   TP  FP  FN")
    for t, e, d, tp_, fp_, fn_ in rows1:
        print("  %-16s %8d  %7d  %3d  %2d  %2d" % (t, e, d, tp_, fp_, fn_))
    print("  precision=%s  recall=%s  F1=%s" % (fmt(p1), fmt(rc1), fmt(f11)))
    print()

    r2 = scored_run(a.background, mem=not a.fast)
    det2 = Counter(x["type"] for x in r2["alerts"])
    _, tp2, fp2, fn2, _, _, _ = confusion(det2, Counter())
    print("[Корпус 2] %s" % a.background)
    print("  пакетов: %d, IPv4: %d, алертов: %d" % (r2["total"], r2["ip"], len(r2["alerts"])))
    print("  время: %.3f с | скорость: %.0f пак/с | пик кучи: %.1f МБ"
          % (r2["sec"], r2["total"] / max(r2["sec"], 1e-9), r2["peak_mb"]))
    print("  ложных срабатываний (FP): %d  (ожидалось 0)" % fp2)
    print()

    per = fp_sc = fn_sc = None
    if os.path.exists(a.labels):
        per, fp_sc, fn_sc = packet_metrics(a.labels, r1["alerts"])
        print("[Попакетная сверка с разметкой]")
        for lab, d in sorted(per.items()):
            rec = d["covered"] / d["attack"] if d["attack"] else 0
            print("  %-18s атака=%-7d покрыто=%-7d recall=%.3f"
                  % (lab, d["attack"], d["covered"], rec))
        print("  ложно захвачено легитимных: %d %s" % (sum(fp_sc.values()), dict(fp_sc)))
        print("  пропущено атакующих: %d %s" % (sum(fn_sc.values()), dict(fn_sc)))
        print()

    L = ["# Метрики качества (глава 3)", "",
         "## Корпус 1 - синтетика с атаками", "",
         "- Файл: `%s`; пакетов: %d, IPv4: %d, алертов: %d"
         % (a.attacks, r1["total"], r1["ip"], len(r1["alerts"])),
         "- Время: %.3f с; скорость: %.0f пак/с; пик кучи Python: %.1f МБ"
         % (r1["sec"], r1["total"] / max(r1["sec"], 1e-9), r1["peak_mb"]), "",
         "| Класс аномалии | Посажено | Поймано | TP | FP | FN |",
         "|---|---:|---:|---:|---:|---:|"]
    for t, e, d, tp_, fp_, fn_ in rows1:
        L.append("| %s | %d | %d | %d | %d | %d |" % (t, e, d, tp_, fp_, fn_))
    L.append("| **Итого** | **%d** | **%d** | **%d** | **%d** | **%d** |"
             % (sum(x[1] for x in rows1), sum(x[2] for x in rows1), tp1, fp1, fn1))
    L += ["", "Precision = %s; Recall = %s; F1 = %s." % (fmt(p1), fmt(rc1), fmt(f11)), "",
          "## Корпус 2 - легитимный фон (негативный контроль)", "",
          "- Файл: `%s`; пакетов: %d, IPv4: %d, алертов: %d"
          % (a.background, r2["total"], r2["ip"], len(r2["alerts"])),
          "- Время: %.3f с; скорость: %.0f пак/с; пик кучи Python: %.1f МБ"
          % (r2["sec"], r2["total"] / max(r2["sec"], 1e-9), r2["peak_mb"]),
          "- Ложных срабатываний (FP): **%d** (ожидалось 0)." % fp2, ""]
    if per:
        L += ["## Попакетная сверка с разметкой", "",
              "| Метка | Атакующих пакетов | Покрыто алертами | Recall |",
              "|---|---:|---:|---:|"]
        for lab, d in sorted(per.items()):
            rec = d["covered"] / d["attack"] if d["attack"] else 0
            L.append("| %s | %d | %d | %.3f |" % (lab, d["attack"], d["covered"], rec))
        L += ["", "Ложно захваченные легитимные пакеты: %d" % sum(fp_sc.values()), ""]
        for s, c in fp_sc.most_common():
            L.append("- `%s`: %d" % (s, c))
        L += ["", "Пропущенные атакующие пакеты: %d" % sum(fn_sc.values()), ""]
        for s, c in fn_sc.most_common():
            L.append("- `%s`: %d" % (s, c))
        L.append("")
    L += ["## Ограничения", "",
          "- Значения получены на синтетическом корпусе с известным эталоном и не переносятся напрямую на реальный трафик.",
          "- Часть проб (FIN-only, ACK-скан) принципиально не отличима по флагам от нормального трафика - отсюда recall < 1 у tcp_flag_anomaly.",
          "- Легитимные клиенты, пострадавшие от флуда, попадают в окно алерта: это сопутствующий трафик жертвы, а не ошибка детектора.",
          "- Пик памяти измерен по куче Python (tracemalloc), не по RSS процесса.",
          "- IPv6 и IP-фрагменты текущим парсером не разбираются."]

    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    Path(a.out).write_text("\n".join(L) + "\n", encoding="utf-8")
    print("[+] Метрики сохранены: %s" % a.out)


if __name__ == "__main__":
    main()