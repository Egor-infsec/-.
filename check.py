
import json
import sys
import collections
from pathlib import Path


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "out/bg_results"
    path = Path(arg)
    if path.is_dir():
        path = path / "alerts.json"
    if not path.exists():
        sys.exit("[!] Нет файла: %s" % path)

    alerts = json.loads(path.read_text(encoding="utf-8"))
    print("Файл: %s" % path)
    print("Всего алертов: %d" % len(alerts))
    print("По типам: %s" % dict(collections.Counter(a["type"] for a in alerts)))
    print("По критичности: %s" % dict(collections.Counter(a["severity"] for a in alerts)))
    print()
    for a in alerts[:20]:
        t0, t1 = a.get("t_start"), a.get("t_end")
        win = "%.3f - %.3f" % (t0, t1) if isinstance(t0, (int, float)) else "без времени"
        print("  %-18s %-18s -> %-22s [%s]" % (a["type"], a["src_ip"], a["dst_ip"], win))
        print("      %s" % a["evidence"])
    if len(alerts) > 20:
        print("  ... и ещё %d" % (len(alerts) - 20))


if __name__ == "__main__":
    main()
