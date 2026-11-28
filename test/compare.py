#!/usr/bin/env python3
"""Сравнение логов двух прогонов (оригинал vs реконструкция).

Нормализация: удаляются keep-alive кадры {':',1,0x40} — их момент отправки
зависит от планировщика. Всё остальное (кадры шины, коды возврата, буферы)
должно совпадать побайтово.
"""
import sys

KEEPALIVE = "> 3a 01 40"


def load(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return [ln.rstrip("\n") for ln in f
                if ln.strip() and ln.strip() != KEEPALIVE
                and not ln.startswith("== dll:")]     # путь DLL всегда разный


def compare(path_a, path_b, max_show=30):
    la, lb = load(path_a), load(path_b)
    diffs = []
    for i in range(max(len(la), len(lb))):
        x = la[i] if i < len(la) else "<EOF>"
        y = lb[i] if i < len(lb) else "<EOF>"
        if x != y:
            diffs.append((i + 1, x, y))
            if len(diffs) >= max_show:
                break
    return len(la), len(lb), diffs


def main():
    if len(sys.argv) != 3:
        print("usage: compare.py <logA> <logB>")
        return 2
    na, nb, diffs = compare(sys.argv[1], sys.argv[2])
    if not diffs:
        print("OK   %-40s == %-40s (%d строк)" % (sys.argv[1], sys.argv[2], na))
        return 0
    print("DIFF %-40s != %-40s (%d vs %d строк)" % (sys.argv[1], sys.argv[2], na, nb))
    for ln, x, y in diffs:
        print("  строка %d:\n    A: %s\n    B: %s" % (ln, x[:240], y[:240]))
    return 1


if __name__ == "__main__":
    sys.exit(main())
