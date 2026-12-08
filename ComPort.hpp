#ifndef COMPORT_HPP
#define COMPORT_HPP

//=========================================================================//
// ТРАНСПОРТ: ОДИН COM-ПОРТ И ЕГО RX-ПОТОК                                  //
//=========================================================================//
// Транспортный слой реконструкции I7565CPM: открытие/закрытие порта,
// обмен кадрами ':'/LEN и RX-поток. Уровень протокола (разбор кадров,
// записи ожидания, очереди событий) сюда не входит — он живёт в контексте
// I7565CPM.cpp и получает байты через read()/write().
// Реализация — platform/<ОС>/ComPort.cpp (win: Win32 Comm API, поведение
// оригинала; linux: termios). Здесь только контракты: дескриптор порта,
// номер порта и RX-поток спрятаны в Impl (никаких HANDLE/void* в заголовке).

#include <stdint.h>
#include "I7565CPM.h"  // коды ошибок CPM_ComPortErr/OpenComErr/SendCmdErr/...
#include "Thread.hpp"  // ThreadFn для startRx

// Инварианты задаёт конструктор. Состояние меняют только методы.
class ComPort {
 public:
  ComPort();  // порт не привязан
  ~ComPort(); // RAII: остановка RX-потока, CloseHandle

  ComPort(const ComPort &) = delete;             // дескриптор порта уникален
  ComPort &operator=(const ComPort &) = delete;

  bool bound(uint8_t port) const;  // порт привязан и номер совпадает
  uint8_t port(void) const;        // номер привязанного порта 1..255; 0 = не привязан
  uint16_t open(uint8_t port, uint32_t baudRate);  // CreateFileA + таймауты + DCB + привязка
  void close(void);  // CloseHandle + отвязка (ориг. CloseCom)
  uint16_t write(uint16_t len, const void *buf);  // ориг. ComWrite: 39/38 при ошибке
  uint16_t read(uint16_t *len, void *buf);        // ориг. ComRead: до 0x200 байт
  void startRx(ThreadFn fn, void *param);         // ориг. StartRxThread
  void killRx(void);                              // ориг. KillRxThread
  bool rxActive(void) const;                      // RX-поток запущен
  bool rxStopRequested(void) const;               // поллинг из тела RX-потока

 private:
  class Impl;   // платформенное состояние: номер порта, HANDLE, RX-поток
  Impl *impl;
};

#endif  // COMPORT_HPP
