import os
import csv
import json
import hashlib
from collections import Counter
from datetime import datetime, timezone

REQUIRED = ("type", "severity", "src_ip", "dst_ip",
            "evidence", "metrics", "wireshark_filter", "tshark_command")


def _ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def _md(x):
    return str(x).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _dumps(x):
    return json.dumps(x, ensure_ascii=False, default=str)


def _normalize_tshark(cmd):
    cmd = str(cmd).strip()
    if cmd.startswith("tshark") and " -n" not in cmd:
        cmd = cmd.replace("tshark", "tshark -n", 1)
    return cmd


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def export(alerts, pcap_path, out_dir="results", max_incidents=200, run_subdir=True):
    alerts = list(alerts)                       

    bad = [(i + 1, [k for k in REQUIRED if k not in a]) for i, a in enumerate(alerts)]
    bad = [(i, m) for i, m in bad if m]
    if bad:
        raise ValueError(f"Алерты без обязательных полей: {bad[:5]}")

    if run_subdir:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        out_dir = os.path.join(out_dir, f"run_{stamp}")
    _ensure_dir(out_dir)
    inc_dir = os.path.join(out_dir, "incidents")
    _ensure_dir(inc_dir)

    enriched = []
    for i, a in enumerate(alerts, 1):
        it = {"alert_id": f"INC-{i:03d}", **a}
        it["tshark_command"] = _normalize_tshark(it["tshark_command"])
        enriched.append(it)

    has_time = all("t_start" in it and "t_end" in it for it in enriched) and enriched


    with open(os.path.join(out_dir, "alerts.json"), "w", encoding="utf-8") as f:
        f.write(_dumps(enriched))
    with open(os.path.join(out_dir, "alerts.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["alert_id", "type", "severity", "src_ip", "dst_ip",
                    "t_start", "t_end", "evidence"])
        for it in enriched:
            w.writerow([it["alert_id"], it["type"], it["severity"], it["src_ip"], it["dst_ip"],
                        it.get("t_start", ""), it.get("t_end", ""), _md(it["evidence"])])

    
    with open(os.path.join(out_dir, "wireshark_filters.txt"), "w", encoding="utf-8") as f:
        for it in enriched:
            f.write(f"# {it['alert_id']} {it['type']} [{it['severity']}]\n{it['wireshark_filter']}\n\n")
    with open(os.path.join(out_dir, "tshark_commands.txt"), "w", encoding="utf-8") as f:
        f.write("# Команды НЕ выполнялись генератором. Запускайте вручную, путь к pcap — в кавычках.\n\n")
        for it in enriched:
            f.write(f"# {it['alert_id']} {it['type']}\n{it['tshark_command']}\n\n")

    by_type = Counter(a["type"] for a in alerts)
    by_sev = Counter(a["severity"] for a in alerts)
            
    L = ["# Отчёт первичного анализа pcap", "",
         f"- Файл: `{pcap_path}`",
         f"- Сформирован: {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC",
         f"- Всего аномалий: **{len(alerts)}**",
         "- По критичности: " + ", ".join(f"{k}={v}" for k, v in by_sev.most_common()),
         "- По типам: " + ", ".join(f"{k}={v}" for k, v in by_type.most_common()), ""]
    if not enriched:
        L.append("Аномалий не обнаружено. Если во входном файле есть размеченные атаки — "
                 "это пропуск детектора, требуется разбор.")
    else:
        head = "| ID | Тип | Критичность | Источник | Цель |"
        sep = "|----|-----|-------------|----------|------|"
        if has_time:
            head += " Время |"
            sep += "-------|"
        head += " Доказательство |"
        sep += "----------------|"
        L += [head, sep]
        for it in enriched:
            row = (f"| {it['alert_id']} | {it['type']} | {it['severity']} | "
                   f"{it['src_ip']} | {it['dst_ip']} |")
            if has_time:
                row += f" {it['t_start']}–{it['t_end']} |"
            row += f" {_md(it['evidence'])} |"
            L.append(row)
        L += ["", "## Детали по каждому инциденту"]
        for it in enriched:
            L += ["", f"### {it['alert_id']} — {it['type']} [{it['severity']}]",
                  f"- src = `{it['src_ip']}`, dst = `{it['dst_ip']}`"]
            if has_time:
                L.append(f"- окно: {it['t_start']} – {it['t_end']}")
            L += [f"- evidence: {_md(it['evidence'])}",
                  f"- metrics: `{_dumps(it['metrics'])}`",
                  "- Wireshark filter:", "  ```", "  " + it["wireshark_filter"], "  ```",
                  "- tshark command (не выполнялась):", "  ```", "  " + it["tshark_command"], "  ```"]

    skipped = max(0, len(enriched) - max_incidents)
    if skipped:
        L += ["", f"> Папки доказательств созданы для первых {max_incidents} инцидентов; "
                  f"ещё {skipped} доступны в `alerts.json` / `alerts.csv`."]
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")

    for it in enriched[:max_incidents]:
        d = os.path.join(inc_dir, it["alert_id"])
        _ensure_dir(d)
        with open(os.path.join(d, "alert.json"), "w", encoding="utf-8") as f:
            f.write(_dumps(it))
        with open(os.path.join(d, "evidence.txt"), "w", encoding="utf-8") as f:
            for k in ("alert_id", "type", "severity", "src_ip", "dst_ip", "evidence"):
                f.write(f"{k}: {it[k]}\n")
            f.write(f"metrics: {_dumps(it['metrics'])}\n")
            f.write(f"wireshark_filter: {it['wireshark_filter']}\n")
            f.write(f"tshark_command: {it['tshark_command']}\n")

    meta = {"generated_at": datetime.now(timezone.utc).isoformat(),
            "pcap": os.path.abspath(pcap_path), "alerts": len(enriched),
            "by_type": dict(by_type), "by_severity": dict(by_sev)}
    try:
        meta["pcap_size"] = os.path.getsize(pcap_path)
        meta["pcap_sha256"] = _sha256(pcap_path)
    except OSError:
        pass
    with open(os.path.join(out_dir, "run_meta.json"), "w", encoding="utf-8") as f:
        f.write(_dumps(meta))

    return out_dir
