#!/usr/bin/env python3
"""Матрица дифференциальных прогонов: сценарии x {оригинал, реконструкция}.

Каждый прогон — отдельный процесс testharness.exe со своим рабочим каталогом
(изолированные .seg-файлы, EDS). Логи сравниваются compare.py.
Запуск:  py -I run_all.py [имя_сценария ...]
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LIBDIR = os.path.dirname(os.path.dirname(HERE))                 # "vc 64-bit lib"
ORIG_DLL = os.path.join(LIBDIR, "I7565CPM.dll")
NEW_DLL = os.path.join(os.path.dirname(HERE), "I7565CPM_rebuilt.dll")
HARNESS = os.path.join(HERE, "testharness.exe")
RUNS = os.path.join(HERE, "test_runs")

SCENARIOS = [
    "init", "sdo_rw", "sdo_processing", "sdo_timeout", "seg_read",
    "pdo_fast", "pdo_info", "node_mgmt", "pdo_config", "sync_misc",
    "events", "slave_resp", "eds", "err_paths",
    # сценарии из фирменной утилиты CPMUtility.exe (docs/utility_scenarios.md)
    "u_connect", "u_scan", "u_addnode", "u_slave_test", "u_nmt",
    "u_sync_emcy", "u_pdo_edit", "u_isr_queue", "u_eds", "u_sdo_tab",
    "u_device_io", "u_pm_meter", "u_pm_thread",
    # целевые сценарии SDOWriteData/RX-потока (docs/sdo_write_verification.md);
    # нештатные варианты, способные уронить процесс, — отдельно в run_edge.py
    "w_ok", "w_abort", "w_status_err", "w_long", "w_flow_paren",
    "w_writefail", "w_cancelfail", "w_tdlen",
    "w_frag_ctrl", "w_frag7", "w_frag1x3", "w_frag1x10", "w_fragseg",
]

COMPARE = os.path.join(HERE, "compare.py")
LIBROOT = os.path.dirname(os.path.dirname(HERE))    # "vc 64-bit lib"


def compare_logs(path_a, path_b):
    """Сравнение в контейнере book-ocr (python 3.12); логи видны через /w."""
    rel_a = os.path.relpath(path_a, LIBROOT).replace("\\", "/")
    rel_b = os.path.relpath(path_b, LIBROOT).replace("\\", "/")
    cmd = ["docker", "run", "--rm", "-v", LIBROOT + ":/w", "-w", "/w",
           "book-ocr", "python3",
           "I7565CPM_reconstructed/test/compare.py", rel_a, rel_b]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, universal_newlines=True)
    try:
        out, _ = proc.communicate(timeout=120)
    except:
        proc.kill()
        return False, "compare timeout"
    return proc.returncode == 0, out


EDS_DIR = os.path.join(os.path.dirname(HERE), "eds")    # реальные EDS-файлы


def run_one(tag, dll, scen):
    d = os.path.join(RUNS, "%s_%s" % (scen, tag))
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    if "eds" in scen and os.path.isdir(EDS_DIR):     # EDS-файлы — в рабочий каталог
        for fn in os.listdir(EDS_DIR):
            shutil.copy2(os.path.join(EDS_DIR, fn), os.path.join(d, fn))
    t0 = time.time()
    proc = subprocess.Popen([HARNESS, dll, scen, "log"], cwd=d,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True)
    try:
        out, _ = proc.communicate(timeout=180)
    except:
        proc.kill()
        print("  !! %s/%s: TIMEOUT (>180 c)" % (scen, tag))
        return False
    dt = time.time() - t0
    if proc.returncode != 0:
        print("  !! %s/%s: rc=%s  %s" % (scen, tag, proc.returncode,
                                         (out or "").strip()[:200]))
        return False
    print("     %s/%s ok (%.1f c)" % (scen, tag, dt))
    return True


def main():
    scenarios = sys.argv[1:] or SCENARIOS
    for dll, tag in ((ORIG_DLL, "orig"), (NEW_DLL, "new")):
        if not os.path.isfile(dll):
            print("не найдена DLL: %s" % dll)
            return 2
    if not os.path.isfile(HARNESS):
        print("не найден каркас: %s — соберите сначала" % HARNESS)
        return 2

    os.makedirs(RUNS, exist_ok=True)
    failed = []
    print("== сценарий: orig vs new")
    for scen in scenarios:
        ok_o = run_one("orig", ORIG_DLL, scen)
        ok_n = run_one("new", NEW_DLL, scen)
        if not (ok_o and ok_n):
            failed.append(scen)
            continue
        base_o = os.path.join(RUNS, scen + "_orig", "log")
        base_n = os.path.join(RUNS, scen + "_new", "log")
        bad = False
        for kind in ("api", "dev"):
            proc = subprocess.Popen([sys.executable, "-I", COMPARE,
                                     base_o + "." + kind + ".log",
                                     base_n + "." + kind + ".log"],
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT,
                                    universal_newlines=True)
            out, _ = proc.communicate(timeout=60)
            if proc.returncode != 0:
                bad = True
                print("  ---- %s/%s.log ----" % (scen, kind))
                print("\n".join(out.strip().splitlines()[:40]))
                break
        if bad:
            failed.append(scen)
        else:
            print("  == %s: OK (api+dev совпадают)" % scen)

    print("\n==== итог: %d/%d сценариев совпадают ====" %
          (len(scenarios) - len(failed), len(scenarios)))
    if failed:
        print("расхождения: %s" % ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
