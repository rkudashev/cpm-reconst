#!/usr/bin/env python3
"""Реальное железо: батарея r_* на I-7565-CPM (COM-порт хоста) + CANopen-узел.

Запуск:  py -I run_real.py <COMпорт> [--baud B --node N] [сценарий...]

С --baud/--node проба (r_probe) пропускается — батарея сразу работает на
указанной скорости и узле. Без них сначала r_probe на ОБЕИХ DLL: перебор
скоростей от 1 Мбит вниз (прошивки многих узлов не выходят из bus-off
автоматически, поэтому неверными скоростями узел проще «оглушить» — высокие
проверяются первыми); найденные скорость и node-id должны совпасть в обоих
прогонах. Далее батарея r_info, r_scan, r_sdo, r_nmt, r_events, r_pdo, r_eds:
каждый сценарий — отдельный процесс на оригинале и реконструкции, сравнение
api.log (коды возврата + буферы). dev.log в реальном режиме пуст (каркас не
подменяет порт).

Каждый изменяющий узел сценарий делает stash/restore (см. scenarios_real.cpp),
так что состояние узла между прогонами DLL одинаково.

ВНИМАНИЕ: сценарии пишут в узел только те значения, что прочитали перед
этим; конфигурация по EDS (r_eds) восстанавливается. Если что-то пошло не
так — просто перезапустите питание узла: прошивка GCAN хранит параметры
словаря в ОЗУ до команды сохранения (0x1010), которую батарея не подаёт.
"""
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LIBROOT = os.path.dirname(os.path.dirname(HERE))   # "vc 64-bit lib"
ORIG_DLL = os.path.join(LIBROOT, "I7565CPM.dll")
NEW_DLL = os.path.join(os.path.dirname(HERE), "I7565CPM_rebuilt.dll")
HARNESS = os.path.join(HERE, "testharness.exe")
RUNS = os.path.join(HERE, "test_runs")
EDS_DIR = os.path.join(os.path.dirname(HERE), "eds")
COMPARE = os.path.join(HERE, "compare.py")

BATTERY = ["r_info", "r_scan", "r_sdo", "r_nmt", "r_events", "r_pdo", "r_eds"]


def run_one(tag, dll, scen, com, baud=None, node=None):
    d = os.path.join(RUNS, "%s_%s" % (scen, tag))
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    if "eds" in scen and os.path.isdir(EDS_DIR):       # EDS-файлы — в рабочий каталог
        for fn in os.listdir(EDS_DIR):
            shutil.copy2(os.path.join(EDS_DIR, fn), os.path.join(d, fn))
    cmd = [HARNESS, dll, scen, "log", "--real", str(com)]
    if baud is not None:
        cmd += ["--baud", str(baud)]
    if node is not None:
        cmd += ["--node", str(node)]
    t0 = time.time()
    proc = subprocess.Popen(cmd, cwd=d, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, universal_newlines=True)
    try:
        out, _ = proc.communicate(timeout=240)
    except:
        proc.kill()
        print("  !! %s/%s: TIMEOUT (>240 c)" % (scen, tag))
        return False
    if proc.returncode != 0:
        print("  !! %s/%s: rc=%s  %s" % (scen, tag, proc.returncode,
                                         (out or "").strip()[:200]))
        return False
    print("     %s/%s ok (%.1f c)" % (scen, tag, time.time() - t0))
    return True


def compare_one(scen):
    """Сравнение api.log (dev.log в реальном режиме пуст — тоже сравнивается)."""
    bad = False
    for kind in ("api", "dev"):
        a = os.path.join(RUNS, "%s_orig" % scen, "log.%s.log" % kind)
        b = os.path.join(RUNS, "%s_new" % scen, "log.%s.log" % kind)
        proc = subprocess.Popen([sys.executable, "-I", COMPARE, a, b],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, universal_newlines=True)
        out, _ = proc.communicate(timeout=60)
        if proc.returncode != 0:
            bad = True
            print("  ---- %s/%s.log ----" % (scen, kind))
            print("\n".join(out.strip().splitlines()[:40]))
    return not bad


def parse_probe(tag):
    """(скорость, node-id) по логу r_probe. Приоритет: скан 1..127 -> скан 0,0
    -> прямой SDO-ответ узла 1/2 (0 = ответ данными, 25 = abort живого узла)."""
    path = os.path.join(RUNS, "r_probe_" + tag, "log.api.log")
    rx_init = re.compile(r"^InitMaster\(baud=(\d+)\) -> (\d+)$")
    rx_scan = re.compile(r"^ScanNode\((\d+),(\d+) baud=(\d+)\) -> (\d+) list=\[([0-9a-f ]*)\]$")
    rx_sdo = re.compile(r"^SDORead Node(\d+) 0x1000 \(0x1000:0\) -> (\d+) RDLen=(\d+)")

    def first_node(hexs):
        data = bytes(int(x, 16) for x in hexs)
        for i, byte in enumerate(data):
            for j in range(8):
                if (byte >> j) & 1 and i * 8 + j >= 1:
                    return i * 8 + j
        return None

    scan127 = scan00 = sdo = None
    cur_baud = None
    for ln in open(path, encoding="utf-8", errors="replace"):
        ln = ln.strip()
        m = rx_init.match(ln)
        if m:
            cur_baud = int(m.group(1))
            continue
        m = rx_scan.match(ln)
        if m:
            lo, hi, baud, rc = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
            hexs = m.group(5).split()
            if rc != 0 or not hexs:
                continue
            node = first_node(hexs)
            if node is None:
                continue
            if (lo, hi) == (1, 127) and scan127 is None:
                scan127 = (baud, node)
            elif (lo, hi) == (0, 0) and scan00 is None:
                scan00 = (baud, node)
            continue
        m = rx_sdo.match(ln)
        if m and sdo is None:
            node, rc, rdlen = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if rc in (0, 25) and rdlen > 0:
                sdo = (cur_baud, node)
    return scan127 or scan00 or sdo


def main():
    com = None
    baud = node = None
    scen_args = []
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--baud" and i + 1 < len(argv):
            baud = int(argv[i + 1]); i += 2
        elif a == "--node" and i + 1 < len(argv):
            node = int(argv[i + 1]); i += 2
        elif com is None:
            com = int(a.upper().replace("COM", "")); i += 1
        else:
            scen_args.append(a); i += 1
    if com is None:
        print(__doc__)
        return 2

    for dll in (ORIG_DLL, NEW_DLL):
        if not os.path.isfile(dll):
            print("не найдена DLL: %s" % dll)
            return 2
    if not os.path.isfile(HARNESS):
        print("не найден каркас: %s — соберите сначала" % HARNESS)
        return 2

    os.makedirs(RUNS, exist_ok=True)

    # 1) probe: скорость и node-id — из аргументов или поиском по шине
    if baud is not None and node is not None:
        print("== скорость задана: baud=%d, node=%d (probe пропущен)" % (baud, node))
    else:
        print("== r_probe: поиск скорости шины и node-id")
        if not (run_one("orig", ORIG_DLL, "r_probe", com) and
                run_one("new", NEW_DLL, "r_probe", com)):
            print("r_probe не прошёл — см. test_runs/r_probe_*/")
            return 1
        po, pn = parse_probe("orig"), parse_probe("new")
        print("   orig: %s, new: %s" % (po, pn))
        if po is None:
            print("узел не найден ни на одной скорости — проверьте питание/подключение узла")
            return 1
        if po != pn:
            print("прогоны нашли разные узлы/скорости — шина нестабильна, сравнение отменено")
            return 1
        baud, node = po
    print("   скорость шины: %d, node-id: %d" % (baud, node))

    # 2) батарея
    scenarios = scen_args or BATTERY
    failed = []
    for scen in scenarios:
        ok_o = run_one("orig", ORIG_DLL, scen, com, baud, node)
        ok_n = run_one("new", NEW_DLL, scen, com, baud, node)
        if ok_o and ok_n and compare_one(scen):
            print("  == %s: OK (api совпадают)" % scen)
        else:
            failed.append(scen)

    print("\n==== итог: %d/%d реальных сценариев совпадают ====" %
          (len(scenarios) - len(failed), len(scenarios)))
    if failed:
        print("расхождения: %s" % ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
