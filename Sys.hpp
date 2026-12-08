#ifndef SYS_HPP
#define SYS_HPP

//=========================================================================//
// СИСТЕМНЫЕ ПРИМИТИВЫ                                                     //
//=========================================================================//
// Последняя (вместе с Thread.hpp/ComPort.hpp) windows-зависимость ядра:
// пауза и монотонный счётчик миллисекунд для таймаутов. Остальное ядро
// I7565CPM.cpp видит только эти имена.
// На Linux: MsSleep -> nanosleep, TickMs -> clock_gettime(CLOCK_MONOTONIC).

#include <stdint.h>
#include <windows.h>   // Sleep/GetTickCount (единственная зависимость этого файла)

inline void     MsSleep(uint32_t ms) { Sleep(ms); }
inline uint32_t TickMs(void)         { return GetTickCount(); }

#endif // SYS_HPP
