#ifndef THREAD_HPP
#define THREAD_HPP

//=========================================================================//
// ОБЁРТКА НАД ПОТОКАМИ                                                    //
//=========================================================================//
// Единственное место DLL, где потоки зависят от windows.h: CreateThread /
// GetExitCodeThread / TerminateThread. Все остальные модули (ComPort.hpp,
// Eds.hpp, I7565CPM.cpp) видят только Thread и ThreadFn.
//
// Интерфейс намеренно без windows-типов: дескриптор хранится как void*
// (HANDLE на Windows — это и есть void*), сигнатура потока — собственный
// ThreadFn без WINAPI/DWORD. Приведение к LPTHREAD_START_ROUTINE безопасно
// ТОЛЬКО на x64 (одно соглашение вызова); при порте на x86 понадобится
// трамплин с WINAPI.
//
// Семантика оригинала сохранена: kill() сначала читает текущий код выхода
// (GetExitCodeThread), затем завершает поток с тем же кодом
// (TerminateThread) — ровно как KillRxThread FUN_180001670 /
// KillSyncThread FUN_180002740; вызов на «пустом» объекте так же безвреден
// (неудачные вызовы API игнорируются).

#include <stdint.h>
#include <windows.h>   // единственная windows-зависимость потоков

typedef uint32_t (*ThreadFn)(void *);

class Thread {
public:
    Thread() : h(NULL) {}

    bool     idle(void) const { return h == NULL; }   // «дескриптора нет» (ориг.: hRxThread == 0)

    void     start(ThreadFn fn, void *param)          // CreateThread с нулевыми атрибутами
    {
        h = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)fn, param, 0, NULL);
    }

    void     kill(void)                               // ориг.: GetExitCodeThread + TerminateThread
    {
        uint32_t code = 0;
        GetExitCodeThread((HANDLE)h, (LPDWORD)&code);
        TerminateThread((HANDLE)h, code);
        h = NULL;
    }

private:
    void *h;                                         // HANDLE, спрятанный от интерфейса
};

#endif // THREAD_HPP
