//=========================================================================//
// ТРАНСПОРТ: ОДИН COM-ПОРТ — LINUX (реализация)                            //
//=========================================================================//
// Открытие/закрытие порта и обмен кадрами ':'/LEN на termios. RX-поток
// здесь только стартуется/останавливается (семантика — в Thread.cpp);
// уровень протокола живёт в Protocol.cpp и получает байты через
// read()/write(). Аналоги: OpenCom FUN_180002940, CloseCom FUN_1800028F0,
// ComWrite/ComRead (39/38/14 при ошибках). Партнёр по порту —
// platform/win/ComPort.cpp (Win32 Comm API, поведение оригинала).

#include "ComPort.hpp"

#include <stdio.h>   // sprintf
#include "I7565CPM.h"  // коды ошибок CPM_ComPortErr/OpenComErr/SendCmdErr/...

#include <fcntl.h>
#include <termios.h>
#include <unistd.h>

// Платформенное состояние порта: дескриптор и RX-поток не покидают этот
// файл ни в каком виде (в заголовке — только неполный Impl*).
class ComPort::Impl {
 public:
  uint8_t portNo;  // номер порта 1..255; 0 = не привязан (ориг.: slot)
  int fd;          // дескриптор /dev/ttySN; -1 = не привязан
  Thread rx;       // RX-поток
};

// DWORD-скорость -> константа termios (на Linux B* не равны числу бод).
// 0 = скорость не маппится — open вернёт CPM_OpenComErr.
// DLL всегда вызывает open(..., 0xE1000) = 921600.
static speed_t baudConstant(uint32_t baud) {
  switch (baud) {
    case 9600: return B9600;
    case 19200: return B19200;
    case 38400: return B38400;
    case 57600: return B57600;
    case 115200: return B115200;
    case 230400: return B230400;
    case 460800: return B460800;
    case 921600: return B921600;
    default: return 0;
  }
}

ComPort::ComPort() : impl(new Impl) {
  impl->portNo = 0;
  impl->fd = -1;
}

ComPort::~ComPort() {
  if (impl->portNo != 0)
    close();  // RAII: отвязать и ::close (RX-поток остановит ~Thread)
  delete impl;
}

bool ComPort::bound(uint8_t port) const {
  return impl->portNo != 0 && impl->portNo == port;
}

uint8_t ComPort::port(void) const {
  return impl->portNo;
}

uint16_t ComPort::open(uint8_t port, uint32_t baudRate)  // аналог FUN_180002940
{
  // [порт Linux] порт 1..255 -> /dev/ttyS0..ttyS254 (нумерация устройств с нуля);
  // USB-адаптеры (/dev/ttyUSB*) в нумерацию DLL не влезают — открывайте через
  // симлинк либо расширяйте маппинг.
  char name[24];
  if (port == 0)
    return CPM_ComPortErr;  // 3

  speed_t speed = baudConstant(baudRate);
  if (speed == 0)
    return CPM_OpenComErr;  // 2: скорость вне таблицы termios-констант

  sprintf(name, "/dev/ttyS%d", (int)port - 1);
  // O_NONBLOCK: read() не ждёт данных — эквивалент ReadIntervalTimeout=MAXDWORD
  int fd = ::open(name, O_RDWR | O_NOCTTY | O_NONBLOCK);
  if (fd < 0)
    return CPM_OpenComErr;  // 2

  struct termios tio;
  if (tcgetattr(fd, &tio) != 0) {
    ::close(fd);
    return CPM_OpenComErr;
  }
  cfmakeraw(&tio);  // 8N1 без постобработки — то же, что DCB оригинала
  cfsetispeed(&tio, speed);
  cfsetospeed(&tio, speed);
  tio.c_cflag |= CLOCAL | CREAD;
  tio.c_cc[VMIN] = 0;   // read возвращает сразу: 0 байт = «нет данных»,
  tio.c_cc[VTIME] = 0;  // оригинал: ReadIntervalTimeout=MAXDWORD, const=0
  if (tcsetattr(fd, TCSANOW, &tio) != 0) {
    ::close(fd);
    return CPM_OpenComErr;
  }
  tcflush(fd, TCIOFLUSH);  // старые байты порта не должны попасть в фреймер

  impl->portNo = port;  // привязка (оригинал: slot = openCount++)
  impl->fd = fd;
  return 0;
}

void ComPort::close(void)  // аналог FUN_1800028F0
{
  if (impl->fd >= 0)
    ::close(impl->fd);
  impl->portNo = 0;  // отвязать порт (оригинал: slot = 8)
  impl->fd = -1;
}

uint16_t ComPort::write(uint16_t len, const void *buf)  // аналог ComWrite
{
  // [порт Linux] write-таймаута, как WriteTotalTimeoutConstant=100, в termios
  // нет: частичная запись возможна только при переполнении буфера tty —
  // трактуется так же, как в оригинале (CPM_SendLose = 38).
  ssize_t written = ::write(impl->fd, buf, len);
  if (written < 0)
    return CPM_SendCmdErr;  // 0x27 = 39
  if ((uint32_t)written != (uint32_t)len)
    return CPM_SendLose;  // 0x26 = 38
  return 0;
}

uint16_t ComPort::read(uint16_t *len, void *buf)  // аналог ComRead: до 0x200 байт
{
  ssize_t n = ::read(impl->fd, buf, 0x200);
  *len = 0;
  if (n <= 0)  // ошибка или EAGAIN/0 байт — «нет данных», как в оригинале (14)
    return CPM_CmdReceErr;  // 0x0E = 14
  *len = (uint16_t)n;
  return 0;
}

//-------------------------------------------------------------------------//
// Общие для обеих платформ методы (обёртки над Thread). Чтобы не иметь
// третьего файла, продублированы в win/linux вариантах буквально.
//-------------------------------------------------------------------------//

void ComPort::startRx(ThreadFn fn, void *param)
{
  impl->rx.start(fn, param);
}

void ComPort::killRx(void)
{
  impl->rx.kill();
}

bool ComPort::rxActive(void) const {
  return !impl->rx.idle();
}

bool ComPort::rxStopRequested(void) const {
  return impl->rx.stopRequested();
}
