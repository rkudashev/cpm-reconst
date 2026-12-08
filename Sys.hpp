#ifndef SYS_HPP
#define SYS_HPP

//=========================================================================//
// СИСТЕМНЫЕ ПРИМИТИВЫ (class Sys)                                          //
//=========================================================================//
// Платформенно-зависимые примитивы ядра, собранные в один статический
// класс: время, пауза и два CRT-шима для функций приложения K C99
// (fopen_s/wcstombs_s), которых нет в glibc. Реализации —
// platform/win/Sys.cpp и platform/linux/Sys.cpp; все прочие модули
// (I7565CPM.cpp, Eds.cpp, Protocol) видят только этот класс и не содержат
// платформенных веток.
//   MsSleep  : Windows Sleep / POSIX nanosleep (досыпает после EINTR)
//   TickMs   : Windows GetTickCount / POSIX clock_gettime(CLOCK_MONOTONIC);
//              uint32 на обеих ОС — заворачивается на ~49.7 сут, квирк
//              арифметики таймаутов одинаков
//   OpenFile / WideToMbs — fopen_s / wcstombs_s(_TRUNCATE) на Windows,
//              fopen / wcstombs на Linux (см. комментарии в реализациях)

#include <stdint.h>
#include <stdio.h>   // FILE (OpenFile)
#include <stddef.h>  // size_t
#include <wchar.h>   // wchar_t

class Sys {
 public:
  Sys() = delete;  // только статические методы: инстансировать нечего

  static void MsSleep(uint32_t ms);
  static uint32_t TickMs(void);

  static FILE *OpenFile(const char *path, const char *mode);

  // Wide -> multibyte с усечением до cap-1 и гарантированным NUL.
  // Возврат: число записанных байт; 0 — ошибка преобразования.
  static size_t WideToMbs(char *dst, size_t cap, const wchar_t *src);
};

#endif  // SYS_HPP
