//=========================================================================//
// LinuxSo.cpp — ТОЧКА ЗАГРУЗКИ .SO ПОД LINUX (жизненный цикл библиотеки)  //
//=========================================================================//
// Партнёр platform/win/WinDll.cpp (DllMain). Оригинал в PROCESS_ATTACH
// делал timeBeginPeriod(1) — грануляция таймера 1 мс, без неё Sleep(1)-
// циклы превращаются в ~15 мс. На Linux таймер наносекундной грануляции
// (nanosleep/clock_gettime не зависят от timeBeginPeriod), поэтому
// загрузка/выгрузка библиотеки в настройках не нуждаются; конструктор и
// деструктор оставлены явными — симметрия точкам входа оригинала.

#include <stdint.h>

__attribute__((constructor)) static void I7565CPM_SoLoad(void) {
  // Ничего не требуется: таймеры Linux уже дают нужную грануляцию.
  // (см. platform/linux/Sys.cpp — nanosleep/CLOCK_MONOTONIC)
}

__attribute__((destructor)) static void I7565CPM_SoUnload(void) {
}
