//=========================================================================//
// СИСТЕМНЫЕ ПРИМИТИВЫ — WINDOWS (реализация class Sys)                     //
//=========================================================================//
// Платформенные реализации контракта Sys.hpp для Windows: пауза, монотонный
// счётчик миллисекунд и два CRT-шима (fopen_s/wcstombs_s — приложения K,
// которых нет в POSIX). Оригинал: Sleep/GetTickCount/wcstombs_s (MFC/CRT).

#include "Sys.hpp"

#include <wchar.h>    // wcstombs_s
#include <windows.h>  // Sleep/GetTickCount

void Sys::MsSleep(uint32_t ms) {
  Sleep(ms);
}

uint32_t Sys::TickMs(void) {
  return GetTickCount();
}

FILE *Sys::OpenFile(const char *path, const char *mode)  // ориг.: fopen_s
{
  FILE *f = NULL;
  if (fopen_s(&f, path, mode) != 0)
    return NULL;
  return f;
}

size_t Sys::WideToMbs(char *dst, size_t cap, const wchar_t *src)  // ориг.: wcstombs_s(_TRUNCATE)
{
  size_t n = 0;
  if (wcstombs_s(&n, dst, cap, src, _TRUNCATE) != 0)
    return 0;
  return n;
}
