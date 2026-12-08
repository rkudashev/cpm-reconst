#ifndef COMPORT_HPP
#define COMPORT_HPP

//=========================================================================//
// ТРАНСПОРТ: ОДИН COM-ПОРТ И ЕГО RX-ПОТОК                                 //
//=========================================================================//
// Транспортный слой реконструкции I7565CPM: открытие/закрытие порта,
// обмен кадрами ':'/LEN и RX-поток. Уровень протокола (разбор кадров,
// записи ожидания, очереди событий) сюда не входит — он живёт в контексте
// I7565CPM.cpp и получает байты через read()/write().
// Оригинальные функции: OpenCom FUN_180002940, CloseCom FUN_1800028F0,
// ComWrite/ComRead (39/38/14 при ошибках), StartRxThread FUN_180003940,
// KillRxThread FUN_180001670.

#include <stdint.h>
#include <stdio.h>     // sprintf (имя "\\\\.\\COM%d")
#include <windows.h>   // HANDLE, DCB, COMMTIMEOUTS, CreateThread, ...
#include "I7565CPM.h"  // коды ошибок CPM_ComPortErr/OpenComErr/SendCmdErr/...
#include "Thread.hpp"  // RX-поток (единственная thread-зависимость от windows.h — там)

// Инварианты задаёт конструктор. Состояние меняют только методы.
class ComPort {
public:
    ComPort() : portNo(0), hCom(INVALID_HANDLE_VALUE) {}

    bool     bound(uint8_t port) const { return portNo != 0 && portNo == port; }
    uint16_t open(uint8_t port, uint32_t baudRate);   // CreateFileA + таймауты + DCB + привязка
    void     close(void);                             // CloseHandle + отвязка (ориг. CloseCom)
    uint16_t write(uint16_t len, const void *buf);    // ориг. ComWrite: 39/38 при ошибке
    uint16_t read(uint16_t *len, void *buf);          // ориг. ComRead: до 0x200 байт
    void     startRx(ThreadFn fn, void *param) { rx.start(fn, param); }   // ориг. StartRxThread
    void     killRx(void) { rx.kill(); }                           // ориг. KillRxThread
    bool     rxActive(void) const { return !rx.idle(); }

    uint8_t  portNo;              // номер COM-порта 1..255; 0 = не привязан
    HANDLE   hCom;                // дескриптор последовательного порта
    Thread   rx;                  // RX-поток
};

inline uint16_t ComPort::open(uint8_t port, uint32_t baudRate)   // оригинал FUN_180002940
{
    char name[16];
    DCB dcb;
    COMMTIMEOUTS tmo;
    HANDLE h;

    if (port == 0)
        return CPM_ComPortErr;                    // 3
    // [рефакторинг] проверка «g_openCount >= 8» удалена: контексты независимы

    sprintf(name, "\\\\.\\COM%d", port);
    h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return CPM_OpenComErr;                    // 2

    tmo.ReadIntervalTimeout = MAXDWORD;
    tmo.ReadTotalTimeoutMultiplier = 0;
    tmo.ReadTotalTimeoutConstant = 0;
    tmo.WriteTotalTimeoutMultiplier = 0;
    tmo.WriteTotalTimeoutConstant = 100;
    if (!SetCommTimeouts(h, &tmo)) { CloseHandle(h); return CPM_OpenComErr; }

    GetCommState(h, &dcb);
    dcb.StopBits = 0;                             // 1 стоп-бит
    dcb.ByteSize = 8;
    dcb.Parity = 0;                               // нет чётности
    dcb.fParity = 0;
    dcb.BaudRate = baudRate;                      // 0xE1000 = 921600
    if (!SetCommState(h, &dcb)) { CloseHandle(h); return CPM_OpenComErr; }

    portNo = port;                                // привязка (оригинал: slot = openCount++)
    hCom = h;
    return 0;
}

inline void ComPort::close(void)                  // оригинал FUN_1800028F0
{
    CloseHandle(hCom);
    portNo = 0;                                   // отвязать порт (оригинал: slot = 8)
    hCom = 0;
}

inline uint16_t ComPort::write(uint16_t len, const void *buf)
{
    uint32_t written = 0;
    if (!WriteFile(hCom, buf, len, (LPDWORD)&written, NULL))
        return CPM_SendCmdErr;                    // 0x27 = 39
    if (written != len)
        return CPM_SendLose;                      // 0x26 = 38
    return 0;
}

inline uint16_t ComPort::read(uint16_t *len, void *buf)
{
    uint32_t n = 0;
    *len = 0;
    if (!ReadFile(hCom, buf, 0x200, (LPDWORD)&n, NULL) || n == 0)
        return CPM_CmdReceErr;                    // 0x0E = 14
    *len = (uint16_t)n;
    return 0;
}



#endif // COMPORT_HPP
