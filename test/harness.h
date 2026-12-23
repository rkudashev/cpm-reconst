// harness.h — общий каркас дифференциального тестирования I7565CPM.dll
//
// testharness.exe <dll> <scenario> <logprefix>
//   Загружает DLL (оригинал или реконструкцию), перехватывает её COM-вызовы
//   (IAT-хуки), подставляет виртуальное устройство — мок прошивки I-7565-CPM,
//   прогоняет сценарий и пишет два лога:
//     <prefix>.api.log — вызовы API, коды возврата, выходные буферы
//     <prefix>.dev.log — кадры на «шине» (устройство ↔ DLL), по одному на строку
//   Затем compare.py сравнивает логи двух DLL (keep-alive фильтруется).
#ifndef HARNESS_H__
#define HARNESS_H__

#include <windows.h>

//=========================================================================//
// Константы протокола, нужные для сборки кадров моком
//=========================================================================//

// Биты маски кадра события 0x40 (байт p[3]) — те же, что enum EvtMask
// в I7565CPM.cpp; поля события следуют с p[4] в этом же порядке.
enum EvtMask : BYTE {
  EVTM_BOOTUP = 0x40,     // {Node}
  EVTM_EMCY = 0x20,       // {Node, 8 байт}
  EVTM_NMTERR = 0x10,     // {Node, Mode}
  EVTM_READSDO = 0x08,    // {pad, idx16, sub}
  EVTM_WRITESDO = 0x04,   // {len, данные}
  EVTM_REMOTEPDO = 0x02,  // {cobid16}
  EVTM_RXPDO = 0x01       // {cobid16, len, данные}
};

//=========================================================================//
// Указатели на экспорты тестируемой DLL
//=========================================================================//

typedef WORD(CALLBACK *P_GetVersion)(void);
typedef void(CALLBACK *P_SetFunctionTimeout)(BYTE, DWORD);
typedef WORD(CALLBACK *P_InitMaster)(BYTE, BYTE, BYTE, BYTE);
typedef WORD(CALLBACK *P_ShutdownMaster)(BYTE);
typedef WORD(CALLBACK *P_MasterSendBootupMsg)(BYTE, BYTE);
typedef WORD(CALLBACK *P_GetCANStatus)(BYTE, BYTE *);
typedef WORD(CALLBACK *P_SetMasterMode)(BYTE, BYTE, BYTE);
typedef WORD(CALLBACK *P_GetMasterMode)(BYTE, BYTE *, BYTE);
typedef WORD(CALLBACK *P_GetFirmwareVersion)(BYTE, WORD *, BYTE);
typedef WORD(CALLBACK *P_EDS_Load)(BYTE, BYTE, char *, WORD, WORD, BYTE);
typedef WORD(CALLBACK *P_AddNode)(BYTE, BYTE, BYTE, WORD, WORD, BYTE);
typedef WORD(CALLBACK *P_RemoveNode)(BYTE, BYTE, BYTE);
typedef WORD(CALLBACK *P_RemoveAndResetNode)(BYTE, BYTE, BYTE);
typedef WORD(CALLBACK *P_DelayAndResponseTimeout)(BYTE, BYTE, WORD, WORD, BYTE);
typedef WORD(CALLBACK *P_ScanNode)(BYTE, BYTE, BYTE, BYTE *, BYTE);
typedef WORD(CALLBACK *P_GetNodeList)(BYTE, BYTE *, BYTE);
typedef WORD(CALLBACK *P_NMTChangeState)(BYTE, BYTE, BYTE, BYTE);
typedef WORD(CALLBACK *P_NMTGetState)(BYTE, BYTE, BYTE *, BYTE);
typedef WORD(CALLBACK *P_NMTGuarding)(BYTE, BYTE, WORD, BYTE, BYTE);
typedef WORD(CALLBACK *P_NMTHeartbeat)(BYTE, BYTE, WORD, WORD, BYTE);
typedef WORD(CALLBACK *P_SDOReadData)(BYTE, BYTE, WORD, BYTE, DWORD *, BYTE *, BYTE);
typedef WORD(CALLBACK *P_SDOReadFile)(BYTE, BYTE, WORD, BYTE, DWORD, DWORD, DWORD *, BYTE *);
typedef WORD(CALLBACK *P_SDOWriteData)(BYTE, BYTE, WORD, BYTE, DWORD, BYTE *, WORD *, BYTE *, BYTE);
typedef WORD(CALLBACK *P_SDOAbortTransmit)(BYTE, BYTE, WORD, BYTE, DWORD, BYTE);
typedef WORD(CALLBACK *P_PDOWrite)(BYTE, WORD, BYTE, BYTE, BYTE *, BYTE);
typedef WORD(CALLBACK *P_PDOWrite_Fast)(BYTE, WORD, BYTE, BYTE, BYTE *);
typedef WORD(CALLBACK *P_PDORemote)(BYTE, WORD, BYTE *, BYTE *, BYTE);
typedef WORD(CALLBACK *P_PDORemote_Fast)(BYTE, WORD);
typedef WORD(CALLBACK *P_SetPDORemotePolling)(BYTE, BYTE, WORD *, WORD, BYTE);
typedef WORD(CALLBACK *P_GetPDOLastData)(BYTE, WORD, BYTE *, BYTE *, BYTE *, BYTE);
typedef WORD(CALLBACK *P_GetMultiPDOData)(BYTE, BYTE, WORD *, BYTE *, BYTE *, BYTE *, BYTE);
typedef WORD(CALLBACK *P_GetRxPDOID)(BYTE, BYTE, BYTE *, WORD *, BYTE);
typedef WORD(CALLBACK *P_GetTxPDOID)(BYTE, BYTE, BYTE *, WORD *, BYTE);
typedef WORD(CALLBACK *P_InstallPDO)(BYTE, BYTE, WORD, BYTE, WORD, BYTE);
typedef WORD(CALLBACK *P_DynamicPDO)(BYTE, BYTE, WORD, BYTE, BYTE, DWORD, BYTE);
typedef WORD(CALLBACK *P_RemovePDO)(BYTE, BYTE, WORD, BYTE, BYTE);
typedef WORD(CALLBACK *P_ChangePDOID)(BYTE, WORD, WORD, BYTE);
typedef WORD(CALLBACK *P_GetPDOMapInfo)(BYTE, WORD, WORD *, BYTE *, BYTE *, WORD *, BYTE *, DWORD *, BYTE);
typedef WORD(CALLBACK *P_InstallPDO_List)(BYTE, BYTE, WORD, BYTE, WORD, BYTE, WORD, BYTE, DWORD *, BYTE);
typedef WORD(CALLBACK *P_RemovePDO_List)(BYTE, BYTE, WORD, BYTE, BYTE);
typedef WORD(CALLBACK *P_PDOUseEntry)(BYTE, WORD, BYTE, BYTE);
typedef WORD(CALLBACK *P_PDOTxType)(BYTE, WORD, BYTE, BYTE);
typedef WORD(CALLBACK *P_PDOEventTimer)(BYTE, WORD, WORD, BYTE);
typedef WORD(CALLBACK *P_PDOInhibitTime)(BYTE, WORD, WORD, BYTE);
typedef WORD(CALLBACK *P_ChangeSYNCID)(BYTE, BYTE, WORD, BYTE);
typedef WORD(CALLBACK *P_SetSYNC_List)(BYTE, BYTE, WORD, BYTE);
typedef WORD(CALLBACK *P_GetSYNCID)(BYTE, BYTE, WORD *, BYTE);
typedef WORD(CALLBACK *P_SendSYNCMsg)(BYTE, WORD, WORD, DWORD, BYTE);
typedef WORD(CALLBACK *P_GetCyclicSYNCInfo)(BYTE, WORD *, WORD *, DWORD *, BYTE);
typedef WORD(CALLBACK *P_ChangeEMCYID)(BYTE, BYTE, WORD, BYTE);
typedef WORD(CALLBACK *P_SetEMCY_List)(BYTE, BYTE, WORD, BYTE);
typedef WORD(CALLBACK *P_GetEMCYID)(BYTE, BYTE, WORD *, BYTE);
typedef WORD(CALLBACK *P_ReadLastEMCY)(BYTE, BYTE, BYTE *, BYTE *, BYTE);
typedef WORD(CALLBACK *P_GetBootUpNodeAfterAdd)(BYTE *, BYTE *);
typedef WORD(CALLBACK *P_InstallBootUpISR)(BYTE, void (*)());
typedef WORD(CALLBACK *P_RemoveBootUpISR)(BYTE);
typedef WORD(CALLBACK *P_InstallEMCYISR)(BYTE, void (*)());
typedef WORD(CALLBACK *P_RemoveEMCYISR)(BYTE);
typedef WORD(CALLBACK *P_InstallNMTErrISR)(BYTE, void (*)());
typedef WORD(CALLBACK *P_RemoveNMTErrISR)(BYTE);
typedef WORD(CALLBACK *P_InstallReadSDOISR)(BYTE, void (*)());
typedef WORD(CALLBACK *P_RemoveReadSDOISR)(BYTE);
typedef WORD(CALLBACK *P_InstallWriteSDOISR)(BYTE, void (*)());
typedef WORD(CALLBACK *P_RemoveWriteSDOISR)(BYTE);
typedef WORD(CALLBACK *P_InstallRxPDOISR)(BYTE, void (*)());
typedef WORD(CALLBACK *P_RemoveRxPDOISR)(BYTE);
typedef WORD(CALLBACK *P_InstallRemotePDOISR)(BYTE, void (*)());
typedef WORD(CALLBACK *P_RemoveRemotePDOISR)(BYTE);
typedef WORD(CALLBACK *P_GetEMCYData)(BYTE *, BYTE *, BYTE *);
typedef WORD(CALLBACK *P_GetNMTError)(BYTE *, BYTE *, BYTE *);
typedef WORD(CALLBACK *P_GetMasterReadSDOEvent)(BYTE *, WORD *, BYTE *);
typedef WORD(CALLBACK *P_GetMasterWriteSDOEvent)(BYTE *, WORD *, BYTE *, BYTE *, BYTE *);
typedef WORD(CALLBACK *P_GetMasterRemotePDOEvent)(BYTE *, WORD *);
typedef WORD(CALLBACK *P_GetMasterRxPDOEvent)(BYTE *, WORD *, BYTE *, BYTE *);
typedef WORD(CALLBACK *P_ResponseMasterSDO)(BYTE, BYTE, WORD, BYTE, BYTE, BYTE *);
typedef WORD(CALLBACK *P_ResponseMasterPDO)(BYTE, WORD, BYTE, BYTE *);

// Таблица всех экспортов (заполняется по GetProcAddress в harness.cpp)
struct Api {
  P_GetVersion GetVersion;
  P_SetFunctionTimeout SetFunctionTimeout;
  P_InitMaster InitMaster;
  P_ShutdownMaster ShutdownMaster;
  P_MasterSendBootupMsg MasterSendBootupMsg;
  P_GetCANStatus GetCANStatus;
  P_SetMasterMode SetMasterMode;
  P_GetMasterMode GetMasterMode;
  P_GetFirmwareVersion GetFirmwareVersion;
  P_EDS_Load EDS_Load;
  P_AddNode AddNode;
  P_RemoveNode RemoveNode;
  P_RemoveAndResetNode RemoveAndResetNode;
  P_DelayAndResponseTimeout DelayAndResponseTimeout;
  P_ScanNode ScanNode;
  P_GetNodeList GetNodeList;
  P_NMTChangeState NMTChangeState;
  P_NMTGetState NMTGetState;
  P_NMTGuarding NMTGuarding;
  P_NMTHeartbeat NMTHeartbeat;
  P_SDOReadData SDOReadData;
  P_SDOReadFile SDOReadFile;
  P_SDOWriteData SDOWriteData;
  P_SDOAbortTransmit SDOAbortTransmit;
  P_PDOWrite PDOWrite;
  P_PDOWrite_Fast PDOWrite_Fast;
  P_PDORemote PDORemote;
  P_PDORemote_Fast PDORemote_Fast;
  P_SetPDORemotePolling SetPDORemotePolling;
  P_GetPDOLastData GetPDOLastData;
  P_GetMultiPDOData GetMultiPDOData;
  P_GetRxPDOID GetRxPDOID;
  P_GetTxPDOID GetTxPDOID;
  P_InstallPDO InstallPDO;
  P_DynamicPDO DynamicPDO;
  P_RemovePDO RemovePDO;
  P_ChangePDOID ChangePDOID;
  P_GetPDOMapInfo GetPDOMapInfo;
  P_InstallPDO_List InstallPDO_List;
  P_RemovePDO_List RemovePDO_List;
  P_PDOUseEntry PDOUseEntry;
  P_PDOTxType PDOTxType;
  P_PDOEventTimer PDOEventTimer;
  P_PDOInhibitTime PDOInhibitTime;
  P_ChangeSYNCID ChangeSYNCID;
  P_SetSYNC_List SetSYNC_List;
  P_GetSYNCID GetSYNCID;
  P_SendSYNCMsg SendSYNCMsg;
  P_GetCyclicSYNCInfo GetCyclicSYNCInfo;
  P_ChangeEMCYID ChangeEMCYID;
  P_SetEMCY_List SetEMCY_List;
  P_GetEMCYID GetEMCYID;
  P_ReadLastEMCY ReadLastEMCY;
  P_GetBootUpNodeAfterAdd GetBootUpNodeAfterAdd;
  P_InstallBootUpISR InstallBootUpISR;
  P_RemoveBootUpISR RemoveBootUpISR;
  P_InstallEMCYISR InstallEMCYISR;
  P_RemoveEMCYISR RemoveEMCYISR;
  P_InstallNMTErrISR InstallNMTErrISR;
  P_RemoveNMTErrISR RemoveNMTErrISR;
  P_InstallReadSDOISR InstallReadSDOISR;
  P_RemoveReadSDOISR RemoveReadSDOISR;
  P_InstallWriteSDOISR InstallWriteSDOISR;
  P_RemoveWriteSDOISR RemoveWriteSDOISR;
  P_InstallRxPDOISR InstallRxPDOISR;
  P_RemoveRxPDOISR RemoveRxPDOISR;
  P_InstallRemotePDOISR InstallRemotePDOISR;
  P_RemoveRemotePDOISR RemoveRemotePDOISR;
  P_GetEMCYData GetEMCYData;
  P_GetNMTError GetNMTError;
  P_GetMasterReadSDOEvent GetMasterReadSDOEvent;
  P_GetMasterWriteSDOEvent GetMasterWriteSDOEvent;
  P_GetMasterRemotePDOEvent GetMasterRemotePDOEvent;
  P_GetMasterRxPDOEvent GetMasterRxPDOEvent;
  P_ResponseMasterSDO ResponseMasterSDO;
  P_ResponseMasterPDO ResponseMasterPDO;
};

//=========================================================================//
// Конфигурация мока прошивки (сценарий настраивает до/между вызовами)
//=========================================================================//

struct MockCfg {
  bool silent[256];         // класс без ответа (сценарий таймаута)
  bool processing[256];     // первый запрос класса -> '(' вместо данных
  bool addNodeProcessing;   // AddNode -> только '(' (pre-check ветка [№8])
  int triggerCls;           // перед ответом этого класса сбросить очередь событий
  int remainingEvents;      // сколько событий ещё не сброшено
  WORD pdoCob[8];           // COB-ID с данными в GetPDOLastData (0x38); 0 — конец списка
  int holdCls;              // класс: запрос «замораживается» без ответа до кадра releaseCls
  int releaseCls;           // класс-триггер: ответ на него, затем — замороженный ответ
  volatile int heldActive;  // запрос holdCls + его отмена отправлены: вызывающий ждёт внутри DLL
  // --- [verify] расширение только для проверки точности реконструкции ---
  int sdoWriteMode;         // вариант ответа мока на SDO-запись (класс 0x11), см. RespondData
  int failWrite[256];       // сколько ещё записей кадров этого класса «провалить» (WriteFile)
  int failWriteAfter[256];  // сколько записей этого класса пропустить до начала провалов
  bool partialWrite;        // провал = короткая запись (38), иначе FALSE (39)
  bool parenDefer;          // после '(' данные шлются не по кадру отмены, а по TestFollowupNow()

  void Reset() {
    memset(silent, 0, sizeof(silent));
    memset(processing, 0, sizeof(processing));
    addNodeProcessing = false;
    triggerCls = -1;
    remainingEvents = 0;
    SetPdoData(0x185);
    holdCls = releaseCls = -1;
    heldActive = 0;
    sdoWriteMode = 0;
    memset(failWrite, 0, sizeof(failWrite));
    memset(failWriteAfter, 0, sizeof(failWriteAfter));
    partialWrite = false;
    parenDefer = false;
  }

  // список COB-ID, для которых GetPDOLastData отдаёт «новые» данные
  void SetPdoData(WORD c0 = 0, WORD c1 = 0, WORD c2 = 0, WORD c3 = 0, WORD c4 = 0, WORD c5 = 0, WORD c6 = 0, WORD c7 = 0) {
    pdoCob[0] = c0;
    pdoCob[1] = c1;
    pdoCob[2] = c2;
    pdoCob[3] = c3;
    pdoCob[4] = c4;
    pdoCob[5] = c5;
    pdoCob[6] = c6;
    pdoCob[7] = c7;
  }

  // Многопоточный сценарий: запрос класса hold остаётся без ответа, пока не
  // придёт кадр класса release (DLL шлёт отмена сразу же за командой): мок
  // отвечает на release как обычно, а по кадру его отмены отпускает
  // замороженный ответ. Пока запрос hold ждёт, heldActive == 1 — по этому
  // флагу второй поток понимает, что первый заблокирован внутри DLL.
  // Оба класса должны иметь кадр отмены (1..0x2A, 0x30..0x39, 0x40..0x48).
  void Hold(int hold, int release) {
    holdCls = hold;
    releaseCls = release;
  }
};

extern MockCfg g_cfg;
extern Api g_api;

// Порт/скорость/node-id. В мочном режиме g_com=1, g_baud=3 (как раньше);
// в реальном (--real COM [--baud B] [--node N]) — из командной строки.
extern BYTE g_com;
extern BYTE g_baud;
extern BYTE g_node;
extern bool g_realMode;  // true: COM-порт не подменяется, DLL работает с железом

// Лог вызовов API (api.log). Однострочный, детерминированный формат.
void ApiLog(const char *fmt, ...);
// Строка hex-дампа "0a 1b ...", пишется в api.log через ApiLog("%s", ...)
char *HexStr(const BYTE *p, int n);  // буфер потоковый; в одном потоке — не реентерабельно

void DummyISR(void);                        // заглушка для Install*ISR
void TestQueueEvent(const BYTE *p, int n);  // событие в очередь мока (к триггеру)
// Виртуальные тики: после TestTickSet GetTickCount библиотеки (IAT-хук)
// возвращает now — так сценарий попадает в окна у переполнения uint32-счётчика
// (../docs/protocol.md §8 п.15). Sleep и остальные импорты идут как есть.
// TestTickReal — снова настоящие тики.
void TestTickSet(DWORD now);
void TestTickReal(void);
// [verify] фрагментация входящих данных: перед первой порцией idleBefore
// «пустых» чтений (WritePort вернул 0 байт = ошибка 14 для DLL), затем не
// более fragBytes байт за чтение, между порциями — gapIdle пустых чтений.
// Одноразово: после полного опустошения буфера режим снимается.
void TestFrag(int idleBefore, int fragBytes, int gapIdle);
// [verify] то же, но режим не снимается: фрагментируется весь последующий поток
void TestFragPersist(int fragBytes, int gapIdle);
// [verify] при parenDefer: дослать отложенный ответ-данные на класс cls
// (безопасно из другого потока — сценарии block-режима).
void TestFollowupNow(int cls);

// Сценарий: функция без аргументов, использует g_api.
struct Scenario {
  const char *name;
  void (*fn)();
};
extern const Scenario g_scenarios[];
extern const int g_scenarioCount;

// Отдельный реестр сценариев для реального железа (scenarios_real.cpp).
// В режиме --real ищутся только они — мочные сценарии к железу не допускаются.
extern const Scenario g_realScenarios[];
extern const int g_realScenarioCount;

#endif  // HARNESS_H__
