#!/usr/bin/env python3
"""[verify] Прогон целевых сценариев (w_*) на оригинале и реконструкции.

Каждый сценарий — отдельный процесс testharness.exe для каждой DLL; печатает
код возврата процесса (0xC0000005 = access violation, 0xC0000409 = stack
buffer overrun /GS) и расхождения логов api/dev (keep-alive отфильтрован).
Запуск:  py -I run_edge.py [сценарий ...]
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
ROOT = os.path.dirname(PROJ)
ORIG = os.path.join(ROOT, "I7565CPM.dll")
NEW = os.path.join(PROJ, "I7565CPM_rebuilt.dll")
HARNESS = os.path.join(HERE, "testharness.exe")
RUNS = os.path.join(HERE, "edge_runs")
KEEP = "> 3a 01 40"

ALL = [
    "w_ok", "w_abort", "w_status_err", "w_long", "w_flow_paren", "w_writefail",
    "w_tdlen",
    # rlen < 4 при статусе 0
    "w_stzero", "w_stzero_deep", "w_short3", "w_short3_deep", "w_short4_deep",
    "w_short5_deep", "w_short6_deep",
    # TDLen > 503
    "w_tdlen504", "w_tdlen600", "w_tdlen1000", "w_tdlen65535", "w_tdlen65540",
    "w_cancelfail",
    # фрагментация входящего кадра
    "w_frag_ctrl", "w_frag7", "w_frag1x3", "w_frag1x10", "w_fragseg",
    # выход за границы ReqTable::pdo при отмене класса 0x3A (Н-5)
    "x_oob_cancel",
]


def load(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return [ln.rstrip("\n") for ln in f
                if ln.strip() and ln.strip() != KEEP
                and not ln.startswith("== dll:")]


def diff(a, b, max_show=6):
    la, lb = load(a), load(b)
    out = []
    for i in range(max(len(la), len(lb))):
        x = la[i] if i < len(la) else "<EOF>"
        y = lb[i] if i < len(lb) else "<EOF>"
        if x != y:
            out.append((i + 1, x, y))
            if len(out) >= max_show:
                break
    return out, len(la), len(lb)


def run(tag, dll, scen):
    d = os.path.join(RUNS, scen + "_" + tag)
    if not os.path.isdir(d):
        os.makedirs(d)
    p = subprocess.Popen([HARNESS, dll, scen, "log"], cwd=d,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         universal_newlines=True)
    try:
        out, _ = p.communicate(timeout=60)
    except Exception:
        p.kill()
        out = "TIMEOUT"
    rc = p.returncode & 0xFFFFFFFF
    return rc, out, os.path.join(d, "log")


def main():
    scens = sys.argv[1:] or ALL
    for dll in (ORIG, NEW, HARNESS):
        if not os.path.isfile(dll):
            print("not found: %s" % dll)
            return 2
    bad = []
    for s in scens:
        rco, outo, bo = run("orig", ORIG, s)
        rcn, outn, bn = run("new", NEW, s)
        cells = []
        same = True
        for kind in ("api", "dev"):
            try:
                d, na, nb = diff(bo + "." + kind + ".log", bn + "." + kind + ".log")
            except (IOError, OSError) as e:
                d, na, nb = [("?", "missing log", str(e))], 0, 0
            if d:
                same = False
                cells.append("---- %s.%s.log: DIFF (%d vs %d строк)" % (s, kind, na, nb))
                for ln, x, y in d:
                    cells.append("  %d ORIG: %s" % (ln, x[:200]))
                    cells.append("  %d NEW : %s" % (ln, y[:200]))
        print("%-16s rc orig=0x%08X new=0x%08X  %s" % (s, rco, rcn, "SAME" if same else "DIFF"))
        for line in cells:
            print(line)
        if not same or rco != rcn:
            bad.append(s)
    print("\n==== %d/%d совпадают (rc и логи); расхождения: %s" %
          (len(scens) - len(bad), len(scens), ", ".join(bad) if bad else "нет"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
