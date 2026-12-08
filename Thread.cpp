//=========================================================================//
// ОБЁРТКА НАД ПОТОКАМИ (реализация)                                        //
//=========================================================================//
// Платформенная реализация Thread: std::thread (POSIX-модель mingw —
// winpthreads, линкуется статически) + atomic-флаг остановки. Стандартная
// библиотека сама решает и конвенцию вызова входа потока (никаких кастов к
// LPTHREAD_START_ROUTINE), и 32/64-битность, и POSIX-порт: в заголовке
// Thread.hpp не появляется ни одного платформенного типа.
//
// [отступление от оригинала] TerminateThread (KillRxThread FUN_180001670 /
// KillSyncThread FUN_180002740) заменён на кооперативную остановку —
// мотивация и цена решения описаны в шапке Thread.hpp.

#include "Thread.hpp"

#include <atomic>
#include <thread>

class Thread::Impl {
 public:
  std::thread t;                  // не-joinable <=> idle() (см. контракт)
  std::atomic<bool> stop{false};  // кооперативный сигнал остановки
  ThreadFn fn = NULL;             // вход: плоский ThreadFn без конвенции вызова
  void *param = NULL;
};

Thread::Thread() : impl(new Impl) {
}

Thread::~Thread() {
  // RAII: std::thread с joinable-потоком в деструкторе зовёт std::terminate —
  // останавливаем и дожидаемся. Оба тела в DLL (RX, EDS) поллят
  // stopRequested(), так что ожидание ограничено одним шагом цикла.
  kill();
  delete impl;
}

bool Thread::idle(void) const  // ориг.: hRxThread == 0
{
  return !impl->t.joinable();
}

void Thread::start(ThreadFn fn, void *param) {
  if (impl->t.joinable())  // защита от terminate(): по контракту перед
    kill();                // повторным start зовут kill() — сюда не попадаем
  impl->fn = fn;
  impl->param = param;
  impl->stop = false;
  Impl *p = impl;
  p->t = std::thread([p] { p->fn(p->param); });
}

void Thread::requestStop(void) {
  impl->stop = true;
}

bool Thread::stopRequested(void) const {
  return impl->stop;
}

void Thread::kill(void)  // [отступление от оригинала]: было GetExitCodeThread+TerminateThread
{
  impl->stop = true;
  if (impl->t.joinable())
    impl->t.join();  // дождаться фактического выхода тела потока
  // Флаг принадлежит «живому» запуску: сбрасываем после остановки, иначе
  // stopRequested() залип бы до следующего start() — а ConfigureFromEDS
  // в block-пути (вызов из текущего потока, без start) поллит этот же флаг.
  impl->stop = false;
}

//=========================================================================//
// (Если std::thread недоступен в тулчейне, тот же контракт реализуется
// вручную: CreateThread + статический DWORD WINAPI entry(void*)-трамплин,
// вызывающий impl->fn(impl->param); правки заголовка не требуется.)
//=========================================================================//
