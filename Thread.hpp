#ifndef THREAD_HPP
#define THREAD_HPP

//=========================================================================//
// ОБЁРТКА НАД ПОТОКАМИ                                                     //
//=========================================================================//
// Потоками пользуются двое: Protocol.cpp (поток приёма, Protocol::rx) и
// EdsRunner (Eds.cpp, поток конфигуратора); I7565CPM.cpp видит только
// ThreadFn (сигнатура EdsThreadProc). Реализация — Thread.cpp (там
// единственная платформенная зависимость потоков: std::thread/std::atomic).
// Хендл потока не покидает .cpp ни в каком виде — ни HANDLE, ни void*,
// ни uintptr_t.
//
// Контракт намеренно платформенно-нейтрален и на 32/64-битной Windows, и на
// POSIX: сигнатура потока — собственный ThreadFn без WINAPI/DWORD и без
// конвенции вызова (её подбирает реализация: std::thread сам, либо
// CreateThread + трамплин с WINAPI внутри .cpp — в обоих случаях заголовок
// не меняется).
//
// Семантика (кооперативная, [отступление от оригинала]):
//   kill() = requestStop() + ожидание фактического завершения потока.
//   Оригинал делал GetExitCodeThread + TerminateThread
//   (KillRxThread FUN_180001670 / KillSyncThread FUN_180002740) — поток
//   умирал в произвольной точке: с возможностью порвать WriteFile на
//   середине кадра и писать в очереди параллельно со сбросом состояния.
//   Здесь тело потока само выходит по stopRequested() (см. Protocol::runRx и
//   ConfigureFromEDS), kill() дождивается его выхода: грязные исходы
//   «убили посреди записи» исчезли; цена — kill() ждёт окончания текущего
//   шага (RX: до ~1 мс, EDS: до окончания одного блокирующего API-вызова).
//   Код выхода оригинала был наблюдаем только самим TerminateThread —
//   снаружи ничего не меняется.
//   Вызов на «пустом» объекте (не start) по-прежнему безвреден.

#include <stdint.h>

typedef uint32_t (*ThreadFn)(void *);

class Thread {
 public:
  Thread();
  ~Thread();  // RAII: остановка и ожидание, если поток ещё крутится

  Thread(const Thread &) = delete;             // владение потока уникально
  Thread &operator=(const Thread &) = delete;  // (раньше копировался сырой хендл)

  bool idle(void) const;  // поток не запущен либо уже остановлен kill()'ом
                          // (ориг.: hRxThread == 0; «завершился сам, но kill
                          // ещё не звали» — НЕ idle, как и в оригинале)

  void start(ThreadFn fn, void *param);  // запустить; повторный start до kill —
                                         // защитно останавливает прежний поток
  void requestStop(void);                // кооперативный сигнал остановки
  bool stopRequested(void) const;        // поллинг из тела потока
  void kill(void);                       // requestStop + ожидание завершения
                                         // (ориг.: GetExitCodeThread+TerminateThread)

 private:
  class Impl;  // платформенная реализация (Thread.cpp)
  Impl *impl;  // std::thread + atomic stop + параметры входа
};

#endif  // THREAD_HPP
