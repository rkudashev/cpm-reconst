//=========================================================================//
// ТРАНСПОРТ: ОДИН COM-ПОРТ — WINDOWS (реализация)                          //
//=========================================================================//
// Открытие/закрытие порта и обмен кадрами ':'/LEN. Класс пассивен: RX-поток
// приёма живёт в Protocol (rx/runRx) и получает байты через read()/write().
// Поведение оригинала: OpenCom FUN_180002940, CloseCom FUN_1800028F0,
// ComWrite/ComRead (39/38/14 при ошибках). StartRxThread/KillRxThread
// (FUN_180003940/FUN_180001670) — теперь Protocol::startRx/stopRx.
// Партнёр по порту — platform/linux/ComPort.cpp (termios).

#include "ComPort.hpp"

#include <stdio.h>     // sprintf (имя "\\\\.\\COM%d")
#include <windows.h>   // HANDLE, DCB, COMMTIMEOUTS, CreateFileA, ...
#include "I7565CPM.h"  // коды ошибок CPM_ComPortErr/OpenComErr/SendCmdErr/...

// Платформенное состояние порта: дескриптор не покидает этот файл ни
// в каком виде (в заголовке — только неполный Impl*).
class ComPort::Impl {
 public:
  uint8_t portNo;  // номер COM-порта 1..255; 0 = не привязан (ориг.: slot)
  HANDLE hCom;     // дескриптор последовательного порта
};

ComPort::ComPort() : impl(new Impl) {
  impl->portNo = 0;
  impl->hCom = INVALID_HANDLE_VALUE;
}

ComPort::~ComPort() {
  if (impl->portNo != 0)
    close();  // RAII: отвязать и CloseHandle
  delete impl;
}

bool ComPort::bound(uint8_t port) const {
  return impl->portNo != 0 && impl->portNo == port;
}

uint8_t ComPort::port(void) const {
  return impl->portNo;
}

uint16_t ComPort::open(uint8_t port, uint32_t baudRate)  // оригинал FUN_180002940
{
  char name[16];
  DCB dcb;
  COMMTIMEOUTS tmo;
  HANDLE h;

  if (port == 0)
    return CPM_ComPortErr;  // 3
  // [рефакторинг] проверка «g_openCount >= 8» удалена: контексты независимы

  sprintf(name, "\\\\.\\COM%d", port);
  h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return CPM_OpenComErr;  // 2

  tmo.ReadIntervalTimeout = MAXDWORD;
  tmo.ReadTotalTimeoutMultiplier = 0;
  tmo.ReadTotalTimeoutConstant = 0;
  tmo.WriteTotalTimeoutMultiplier = 0;
  tmo.WriteTotalTimeoutConstant = 100;
  if (!SetCommTimeouts(h, &tmo)) {
    CloseHandle(h);
    return CPM_OpenComErr;
  }

  GetCommState(h, &dcb);
  dcb.StopBits = 0;  // 1 стоп-бит
  dcb.ByteSize = 8;
  dcb.Parity = 0;  // нет чётности
  dcb.fParity = 0;
  dcb.BaudRate = baudRate;  // 0xE1000 = 921600
  if (!SetCommState(h, &dcb)) {
    CloseHandle(h);
    return CPM_OpenComErr;
  }

  impl->portNo = port;  // привязка (оригинал: slot = openCount++)
  impl->hCom = h;
  return 0;
}

void ComPort::close(void)  // оригинал FUN_1800028F0
{
  CloseHandle(impl->hCom);
  impl->portNo = 0;  // отвязать порт (оригинал: slot = 8)
  impl->hCom = INVALID_HANDLE_VALUE;
}

uint16_t ComPort::write(uint16_t len, const void *buf)  // ориг. ComWrite
{
  uint32_t written = 0;
  if (!WriteFile(impl->hCom, buf, len, (LPDWORD)&written, NULL))
    return CPM_SendCmdErr;  // 0x27 = 39
  if (written != len)
    return CPM_SendLose;  // 0x26 = 38
  return 0;
}

uint16_t ComPort::read(uint16_t *len, void *buf)  // ориг. ComRead: до 0x200 байт
{
  uint32_t n = 0;
  *len = 0;
  // cppcheck-suppress knownConditionTrueFalse ; false positive: ReadFile
  // заполняет n, анализатор модель WinAPI не знает; n==0 — «нет байт» = 14
  if (!ReadFile(impl->hCom, buf, 0x200, (LPDWORD)&n, NULL) || n == 0)
    return CPM_CmdReceErr;  // 0x0E = 14
  *len = (uint16_t)n;
  return 0;
}
