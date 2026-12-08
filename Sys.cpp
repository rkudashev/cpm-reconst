//=========================================================================//
// СИСТЕМНЫЕ ПРИМИТИВЫ (реализация)                                         //
//=========================================================================//
// Последняя (вместе с Thread.cpp/ComPort.cpp) windows-зависимость ядра:
// пауза и монотонный счётчик миллисекунд для таймаутов. Остальное ядро
// I7565CPM.cpp видит только эти имена.
// На Linux: MsSleep -> nanosleep, TickMs -> clock_gettime(CLOCK_MONOTONIC).

#include "Sys.hpp"

#include <windows.h>  // Sleep/GetTickCount (единственная зависимость этого файла)

void MsSleep(uint32_t ms) {
  Sleep(ms);
}
uint32_t TickMs(void) {
  return GetTickCount();
}
