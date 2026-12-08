//=========================================================================//
// СИСТЕМНЫЕ ПРИМИТИВЫ — LINUX (реализация class Sys)                       //
//=========================================================================//
// Платформенные реализации контракта Sys.hpp для Linux: пауза, монотонный
// счётчик миллисекунд и CRT-шимы вместо приложений K (fopen_s/wcstombs_s —
// их в glibc нет). Поведение подобрано 1:1 к Windows-ветке:
//   TickMs — uint32 и здесь: как GetTickCount, заворачивается на ~49.7 сут,
//   арифметика таймаутов (t0 + funcTimeout) даёт тот же квирк на обеих ОС;
//   WideToMbs — wchar_t 4 байта и только C-локаль: не-ASCII даёт ошибку
//   преобразования -> 0 -> файл EDS «не найдётся» (0x32), как при неудаче
//   wcstombs_s в оригинале.

#include "Sys.hpp"

#include <errno.h>
#include <stdio.h>   // fopen
#include <stdlib.h>  // wcstombs
#include <time.h>    // nanosleep, clock_gettime
#include <unistd.h>

void Sys::MsSleep(uint32_t ms) {
  struct timespec ts;
  ts.tv_sec = (time_t)(ms / 1000);
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
    ;  // доснуть остаток после сигнала
}

uint32_t Sys::TickMs(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint32_t)(ts.tv_sec * 1000u + (uint32_t)(ts.tv_nsec / 1000000L));
}

FILE *Sys::OpenFile(const char *path, const char *mode)  // аналог fopen_s
{
  return fopen(path, mode);
}

size_t Sys::WideToMbs(char *dst, size_t cap, const wchar_t *src)  // аналог wcstombs_s(_TRUNCATE)
{
  // wcstombs в glibc при усечении НЕ пишет NUL и вернёт (size_t)-1 при ошибке
  size_t n = wcstombs(dst, src, cap - 1);
  if (n == (size_t)-1) {
    dst[0] = '\0';
    return 0;
  }
  dst[n] = '\0';
  return n;
}
