//=========================================================================//
// WinDll.cpp — ТОЧКА ВХОДА DLL ПОД WINDOWS (жизненный цикл библиотеки)    //
//=========================================================================//
// Вынесен из I7565CPM.cpp: протокольное ядро больше не включает windows.h.
// Партнёр по порту — LinuxSo.cpp (constructor/destructor .so).
// Оригинал: CI7565CPMApp::CI7565CPMApp -> timeBeginPeriod(1).

#include <windows.h>
#include <mmsystem.h>  // timeBeginPeriod/timeEndPeriod (winmm)

BOOL WINAPI DllMain(HINSTANCE hInstDLL, DWORD reason, LPVOID reserved)
{
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hInstDLL);   // не звать нас на каждый поток
        timeBeginPeriod(1);                    // грануляция таймера 1 мс — без неё
        break;                                 // Sleep(1)-циклы превращаются в ~15 мс
    case DLL_PROCESS_DETACH:
        if (reserved == NULL) {                // явная FreeLibrary (не смерть процесса)
            timeEndPeriod(1);
        }
        break;
    }
    return TRUE;
}
