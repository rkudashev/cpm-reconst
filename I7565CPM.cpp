//*****************************************************************************
//
//  I7565CPM.cpp - Реконструкция исходного кода I7565CPM.dll (ICP DAS)
//
//  Восстановлено методом реверс-инжиниринга из I7565CPM.dll
//  (x64, PE, ImageBase 0x180000000, FileVersion 2.0.4.0, сборка VS2008/MFC).
//
//  Метод: декомпиляция всех 229 функций (Ghidra 11.3.2) + точечная
//  дизассемблика (capstone) для констант протокола. Оригинал использовал
//  MFC (CWinApp/CString/CFile); здесь чистый Win32 — поведение сохранено.
//
//  Структура файла:
//    §1  Глобальное состояние (карта .data оригинала)
//    §2  Константы протокола (классы команд, маркеры кадров)
//    §3  Низкий уровень: COM-порт, слоты, потоки
//    §4  Хелперы порядка байтов и сборки кадров
//    §5  Ядро команды: WaitResponse / SendMarked / CmdVoid / CmdData
//    §6  Приём: диспетчер кадров, RX-поток
//    §7  CheckResponse / CancelRequest
//    §8  Экспортируемые функции API
//    §9  ISR и очереди событий
//    §10 EDS-конфигуратор
//    §11 DllMain
//
//  =======================  ПРОТОКОЛ COM-ПОРТА  =========================
//
//  Порт открывается на фиксированные 921600 бод (8N1). После открытия
//  посылается ASCII-рукопожатие "$00M\0" и ожидается ответ, начинающийся
//  с "!007565CPM".
//
//  Кадр:  ':' (0x3A) | LEN | PAYLOAD[LEN]     (LEN = длина полезной нагрузки)
//
//  Команда (PC -> устройство):  PAYLOAD = { CLASS, id, параметры... }
//    - 16-битные поля в кадрах КОМАНД передаются little-endian;
//    - в ОТВЕТАХ SDO-чтения индекс идёт big-endian ([idx_hi][idx_lo][sub]).
//  Ответ-статус (устройство -> PC): { CLASS|0x80, id, x, STATUS }  (LEN=4)
//  Ответ-данные:  { CLASS, id, x, данные... }  (старший бит CLASS сброшен)
//
//  Полная документация протокола: docs/protocol.md
//  Карта соответствия функций с оригиналом (FUN_18xxxxxx ↔ наши): docs/map.md
//  Как DLL использует фирменная утилита CPMUtility.exe (сценарии, тесты u_*):
//  docs/utility_scenarios.md
//
//  Особенности/баги оригинала сохранены намеренно; места помечены
//  «[особенность оригинала]» или «[protocol.md §8 п.N]» — расшифровка там же.
//
//*****************************************************************************

#include <windows.h>
#include <stdint.h>                        // uint8_t/uint16_t/uint32_t вместо WORD/BYTE/DWORD
#include "I7565CPM.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _MSC_VER
#pragma comment(lib, "winmm.lib")     // mingw: линкуется через -lwinmm
#endif

//=========================================================================//
// §1. ГЛОБАЛЬНОЕ СОСТОЯНИЕ                                                //
//=========================================================================//

// [рефакторинг] Глобальное состояние оригинала (таблица портов PORT_TABLE[256],
// слоты 0..7, общие на все слоты очереди событий) перенесено в per-port
// структуру CPM_CTX: один контекст = один открытый COM-порт со своим полным
// набором состояния. Понятие «слот» исчезло — внутри контекста всегда
// slot = 0; размерности массивов сохранены ([8] и т.д.), чтобы все формулы
// индексации, включая квирки оригинала (см. evt), остались без изменений.
// Оригинальные адреса структур сохранены в комментариях для сверки.

#pragma pack(push, 1)

// Запись ожидания ответа (24 байта). Ключевое понятие DLL — с ней работают
// все отправители и приёмники. Жизненный цикл (номера § — где происходит):
//
//   свободна: flag=0, status=0xFF, buf=NULL
//        │  MarkPending: flag=1, t0=GetTickCount()                (§5)
//        ▼
//   в полёте: flag=1 ◄────── RX-поток: OnFrame / OnSdoReadSegment (§6)
//        │           │   status = p[3] кадра; при данных ещё
//        │           │     buf=malloc(len), len=N, status=0
//        │           │     ('(' — только статус; сегменты — buf или .seg-файл)
//        │           └─ CancelRequest: free(buf), len=0, status=0xFF,
//        │              t0=0, flag=0                                   (§7)
//        ▼
//   выборка результата: CheckResponse (§7), один вызов = один шаг:
//     status=0xFF: t0+timeout не истёк → CPM_Wait; истёк → сброс → CPM_Timeout
//     status='(' : → CPM_Processing (вызывающий шлёт CancelRequest, потом
//                  продолжает опрос)
//     прочий     : *pStatus=status, *pLen=len, pData ← buf;
//                  free(buf), сброс → CPM_NoError
//
// Буфер buf всегда меньше REC_BUF_MAX (0x400) байт — сегментированный приём
// больших ответов (total >= REC_BUF_MAX) идёт через временный .seg-файл.
typedef struct {
    uint32_t flag;
    uint32_t t0;        // GetTickCount() момента отправки
    uint32_t len;       // длина принятых данных
    uint8_t  status;
    uint8_t  pad[3];
    uint8_t *buf;       // буфер данных (malloc), < REC_BUF_MAX
} REQ_REC;           // ctx->pdo @0x180434570 [8][42][128], ctx->sdo @0x180014DB0 [8][11][2047]

// Запись событий 0x40..0x42 (12 байт) @0x180014C90
typedef struct {
    uint32_t flag;
    uint32_t t0;
    uint8_t  status;    // +8
    uint8_t  data;      // +9
    uint8_t  pad[2];
} EVT_REC;
#pragma pack(pop)

// [8][3] @0x180014C90 (индекс слот*3+(кл-0x40)). [особенность оригинала] он
// индексирует до slot*3+9 и выходит за 24 записи — добавлены заполнители.

// Таблица ISR: 7 групп по 8 слотов @0x180014AD0..0x180014C50, шаг группы 0x40
typedef void (*CPM_ISR)(void);
enum {
    ISR_REMOTEPDO = 0,   // 0x180014AD0
    ISR_RXPDO     = 1,   // 0x180014B10
    ISR_WRITESDO  = 2,   // 0x180014B50
    ISR_READSDO   = 3,   // 0x180014B90
    ISR_NMTERR    = 4,   // 0x180014BD0
    ISR_EMCY      = 5,   // 0x180014C10
    ISR_BOOTUP    = 6,   // 0x180014C50
    ISR_GROUP_COUNT
};

// ---- Кольцевые очереди событий (глобальные, по 256 записей) ----
#pragma pack(push, 1)
typedef struct { uint8_t node; }                                  QBOOT;   // ориг. 2 (+slot)
typedef struct { uint8_t b[9]; }                                  QEMCY;   // ориг. 10 (+slot): b[0]=узел, b[1..8]=EMCY (см. GetEMCYData)
typedef struct { uint8_t node, mode; }                            QNMT;    // ориг. 3 (+slot)
typedef struct { uint16_t index; uint8_t sub; }                   QRSDO;   // ориг. 5 (+slot,pad); кадр: pad,idx16,sub
typedef struct { uint8_t  len;   uint8_t d[9]; }                  QWSDO;   // ориг. 10 (+slot)
typedef struct { uint16_t cobid; }                                QRPDO;   // ориг. 3 (+slot)
typedef struct { uint16_t cobid; uint8_t len; uint8_t d[8]; }     QXPDO;   // ориг. 12 (+slot)
#pragma pack(pop)

// [оригинал] массивы+BYTE-индексы по адресам:
// boot: массив+0x180530572(tail)/...573(head), emcy: ...574/575, nmt: ...576/577,
// rsdo: 0x1805314A0/A1, wsdo: A2/A3, rpdo: A4/A5, xpdo: A6/A7.
// Queue<> воспроизводит их семантику (головка=head, хвост=tail, вытеснение
// старейшего при переполнении) — см. Queue.hpp.
#include "Queue.hpp"

// Параметры EDS-конфигурации @0x1800121B0, шаг 0x106.
// [рефакторинг] поле slot из оригинальной записи удалено: в реконструкции
// EdsThreadProc получает весь контекст, поле было только записываемым.
typedef struct {
    char    path[0x100];
    uint8_t node;
    uint16_t delay;
    uint16_t timeout;
} EDS_PARAM;

// Контекст: всё состояние одного «мастера» (одного открытого COM-порта).
// Замена глобалов оригинала; портовая часть заменяет PORT_TABLE[256]
// (оригинал: +0x00 slot, +0x08 hCom, +0x10 hRxThread, +0x18 portNo).
// Поля, бывшие в оригинале массивами [8] «по слоту», ужаты до одиночных
// значений: слотовая индексация исчезла вместе со слотами.
typedef struct CPM_CTX {
    // --- порт (привязывается I7565CPM_InitMaster) ---
    uint8_t   portNo;                 // номер COM-порта 1..255; 0 = не привязан
    HANDLE hCom;
    HANDLE hRxThread;
    // --- состояние мастера ---
    uint8_t   nodeId;                 // 0x180530578[8], 0xFF = не инициализирован
    uint32_t  funcTimeout;            // 0x180530580[8], по умолчанию 1000 мс
    CRITICAL_SECTION cs;           // 0x180012AA8
    REQ_REC *pdo;                  // [0x4B][128] — плоское пространство записей
                                   // node-классов (формула cmd*128+id, cmd до
                                   // 0x49=73 с id=CobId до 2047 — так сбрасывает
                                   // CancelRequest «по формуле g_pdo для любых
                                   // классов»; в оригинале [8][42][128] эти
                                   // индексы приходились на чужие слоты и потому
                                   // были аллоцированы). 9600 записей ≈ 230 КБ.
    REQ_REC *sdo;                  // [11][2047]     @0x180014DB0[8][11][2047]
    EVT_REC  evt[10];              // @0x180014C90[24+8]: 0..2 — события 0x40..0x42,
                                   // 9 — квирк-запись BootUp (ориг. слот*3+9)
    CPM_ISR  isr[ISR_GROUP_COUNT]; // @0x180014AD0[7][8]
    Queue<QBOOT, 256> qBoot;       // очереди событий — СВОИ у каждого контекста
    Queue<QEMCY, 256> qEmcy;       // (в оригинале были общими на все слоты)
    Queue<QNMT,  256> qNmt;
    Queue<QRSDO, 256> qRsdo;
    Queue<QWSDO, 256> qWsdo;
    Queue<QRPDO, 256> qRpdo;
    Queue<QXPDO, 256> qXpdo;
    EDS_PARAM edsParam;            // @0x1800121B0[8]
    uint16_t   syncStatus;             // 0x1805332B0[8]: 0x28='(': выполняется, 0=готово
    HANDLE syncThread;             // 0x1805332C0[8]
} CPM_CTX;

static CPM_CTX *CtxCreate(void);
static void     CtxDestroy(CPM_CTX *ctx);

static uint16_t ConfigureFromEDS(CPM_CTX *ctx, uint8_t port);
static DWORD WINAPI EdsThreadProc(LPVOID param);      // [рефакторинг] ctx передаётся через param

// (определения в §7)
uint16_t CheckResponse(CPM_CTX *ctx, uint8_t port, uint16_t cmd, uint16_t id, uint8_t *pStatus, uint32_t *pLen, uint8_t *pData);
uint16_t CancelRequest(CPM_CTX *ctx, uint8_t port, uint16_t cmd, uint16_t id);

//=========================================================================//
// §2. КОНСТАНТЫ ПРОТОКОЛА                                                 //
//=========================================================================//

// Байт-маркер начала кадра (':')
#define FRAME_MARK        0x3A

// Полезная нагрузка кадров служебных операций (после LEN):
#define CANCEL_TAG        0x60   // кадр отмены: {':',3|4,0x60,класс,id}
#define SEG_NEXT_TAG      0x22   // «прислать следующий сегмент»: {':',2,0x22,класс}
#define KEEPALIVE_TAG     0x40   // keep-alive: {':',1,0x40}
#define SHUTDOWN_TAG      0x03   // выключение: {':',1,0x03}

// Статус-символ прошивки «команда принята, выполняется»
#define DEV_PROCESSING    0x28   // '('
#define DEV_EMPTY         0xFF   // запись пуста

// Максимальный размер ответа, принимаемого в оперативный буфер записи
// (REQ_REC.buf). Большие ответы — через .seg-файл (см. OnSdoReadSegment).
#define REC_BUF_MAX       0x400

// Режим ожидания завершения команды — параметр BlockMode всех ожидающих API.
// Значения совпадают с оригиналом; неявно преобразуется из/в BYTE, поэтому
// экспортируемые функции передают свой BlockMode без явных приведений.
//   non-block: функция возвращается сразу — CPM_Wait (40), пока ответ не
//   принят устройством; CPM_Processing (41) — сразу после отправки.
//   block: цикл Sleep(1) внутри функции до доставки/таймаута.
struct WaitMode {
    uint8_t v;
    WaitMode(uint8_t b = 0) : v(b) {}
    operator uint8_t() const { return v; }
};
static const WaitMode WAIT_NONBLOCK(0), WAIT_BLOCK(1);

// Классы команд (первый байт полезной нагрузки). 1..0x2A — node-ориентированные
// (записи в g_pdo, id = node-id мастера), 0x30..0x3A — COB-ID-ориентированные
// (записи в g_sdo, id = COB-ID), 0x40+ — события/ответы slave-режима.
enum CpmCmd : uint8_t {
    CMD_INIT_MASTER          = 0x02,
    CMD_SHUTDOWN             = 0x03,
    CMD_GET_FIRMWARE_VER     = 0x05,
    CMD_SET_MASTER_MODE      = 0x06,
    CMD_GET_MASTER_MODE      = 0x07,
    CMD_SCAN_NODE            = 0x08,
    CMD_GET_NODE_LIST        = 0x09,
    CMD_ADD_NODE             = 0x0A,
    CMD_REMOVE_NODE          = 0x0B,
    CMD_NMT_GUARDING         = 0x0C,
    CMD_NMT_HEARTBEAT        = 0x0D,
    CMD_NMT_CHANGE_STATE     = 0x0E,
    CMD_NMT_GET_STATE        = 0x0F,
    CMD_SDO_READ             = 0x10,
    CMD_SDO_WRITE            = 0x11,
    CMD_SDO_ABORT            = 0x12,
    CMD_INSTALL_PDO          = 0x13,
    CMD_REMOVE_PDO           = 0x14,
    CMD_GET_RX_PDO_ID        = 0x15,
    CMD_GET_TX_PDO_ID        = 0x16,
    CMD_CHANGE_SYNC_ID       = 0x17,
    CMD_CHANGE_EMCY_ID       = 0x18,
    CMD_GET_SYNC_ID          = 0x19,
    CMD_GET_EMCY_ID          = 0x1A,
    CMD_READ_LAST_EMCY       = 0x1B,
    CMD_INSTALL_PDO_LIST     = 0x1C,
    CMD_REMOVE_PDO_LIST      = 0x1D,
    CMD_SET_SYNC_LIST        = 0x1E,
    CMD_SET_EMCY_LIST        = 0x1F,
    CMD_GET_CYCLIC_SYNC      = 0x20,
    CMD_SET_PDO_POLLING      = 0x23,
    CMD_GET_MULTI_PDO        = 0x24,
    CMD_GET_CAN_STATUS       = 0x27,
    CMD_REMOVE_RESET_NODE    = 0x29,
    CMD_DELAY_RESP_TIMEOUT   = 0x2A,
    CMD_PDO_WRITE            = 0x30,
    CMD_PDO_REMOTE           = 0x31,
    CMD_CHANGE_PDO_ID        = 0x32,
    CMD_DYNAMIC_PDO          = 0x33,
    CMD_PDO_USE_ENTRY        = 0x34,
    CMD_PDO_TX_TYPE          = 0x35,
    CMD_PDO_EVENT_TIMER      = 0x36,
    CMD_GET_PDO_MAP_INFO     = 0x37,
    CMD_GET_PDO_LAST_DATA    = 0x38,
    CMD_SEND_SYNC_MSG        = 0x39,
    CMD_PDO_INHIBIT_TIME     = 0x3A,
    CMD_MASTER_EVENT         = 0x40,   // событие-маска (BootUp/EMCY/...)
    CMD_RESP_MASTER_SDO      = 0x41,   // ответ slave-мастера на SDO-чтение
    CMD_RESP_MASTER_PDO      = 0x42,   // ответ slave-мастера на Remote-PDO
    CMD_MASTER_BOOTUP        = 0x49    // посылка boot-up мастера
};

// Диапазоны классов (границы веток CheckResponse / RX-диспетчера)
static inline bool IsPdoClass(uint16_t cmd)   { return (uint16_t)(cmd - 1) < 0x2A; }      // 1..0x2A
static inline bool IsSdoChannel(uint16_t cmd) { return (uint16_t)(cmd - 0x30) < 0x0B; }   // 0x30..0x3A

// Биты маски в кадре события CMD_MASTER_EVENT (байт p[3]). Каждому биту
// соответствуют очередь g_qXxx и ISR-группа; поля события идут с p[4] в
// порядке битов ниже (от 0x40 к 0x01). См. FireEvent / RxThreadProc.
// Полная спецификация с раскладкой полей: docs/protocol.md §5.3.
enum EvtMask : uint8_t {
    EVTM_BOOTUP       = 0x40,   // узел поднялся {Node}                  → g_qBoot / ISR_BOOTUP
    EVTM_EMCY         = 0x20,   // аварийная ситуация {Node, 8 байт}     → g_qEmcy / ISR_EMCY
    EVTM_NMTERR       = 0x10,   // guarding/heartbeat {Node, Mode}       → g_qNmt / ISR_NMTERR
    EVTM_READSDO      = 0x08,   // SDO-чтение к мастеру {pad,idx16,sub}  → g_qRsdo / ISR_READSDO
    EVTM_WRITESDO     = 0x04,   // SDO-запись к мастеру {len, данные}    → g_qWsdo / ISR_WRITESDO
    EVTM_REMOTEPDO    = 0x02,   // Remote-PDO к мастеру {LE16 cobid}     → g_qRpdo / ISR_REMOTEPDO
    EVTM_RXPDO        = 0x01    // Rx-PDO к мастеру {LE16 cobid,len,данные} → g_qXpdo / ISR_RXPDO
};

//=========================================================================//
// §3. НИЗКИЙ УРОВЕНЬ: COM, СЛОТЫ, ПОТОКИ                                  //
//=========================================================================//

static void KillRxThread(CPM_CTX *ctx, uint8_t port);    // [рефакторинг] прототипы для CtxDestroy
static void KillSyncThread(CPM_CTX *ctx, uint8_t port);
static void CloseCom(CPM_CTX *ctx, uint8_t port);

// Инициализация контекста (оригинал FUN_180001010 — глобалы при ATTACH;
// в реконструкции — на каждый CtxCreate).
static void CtxInit(CPM_CTX *ctx)
{
    int i;

    InitializeCriticalSection(&ctx->cs);
    // [оригинал: _DAT_180530578 = 0xFFFFFFFFFFFFFFFF] все слоты «не инициализированы».
    // 0xFF, не 0: иначе после несостоявшего InitMaster (порт открыт, handshake
    // сорвался) CheckMaster считал бы мастер инициализированным — на реальном
    // железе это видно сразу (ScanNode/Shutdown идут в порт вместо отказа 7).
    ctx->nodeId = 0xFF;                // [оригинал: memset 0xFF] слот «не инициализирован».
                                       // 0xFF, не 0: иначе после несостоявшего InitMaster
                                       // CheckMaster считал бы мастер инициализированным.
    memset(ctx->isr, 0, sizeof(ctx->isr));
    memset(ctx->evt, 0, sizeof(ctx->evt));
    // [оригинал 0x180001230] у свободной записи события status = 0xFF, а не 0:
    // иначе CheckResponse для 0x41/0x42 (и для чужой записи evt[9] у BootUp)
    // сразу видит «доставленный» статус 0 — ResponseMasterSDO/PDO не ждали
    // подтверждения, а MasterSendBootupMsg после ошибки записи возвращал 0.
    for (i = 0; i < (int)(sizeof(ctx->evt) / sizeof(ctx->evt[0])); i++)
        ctx->evt[i].status = DEV_EMPTY;
    ctx->funcTimeout = 1000;
    // [рефакторинг] замена цикла по PORT_TABLE[256]: у контекста один порт
    ctx->portNo = 0;
    ctx->hCom = INVALID_HANDLE_VALUE;
    ctx->hRxThread = INVALID_HANDLE_VALUE;
}

static CPM_CTX *CtxCreate(void)
{
    CPM_CTX *ctx = (CPM_CTX *)calloc(1, sizeof(CPM_CTX));
    int c;

    if (ctx == NULL)
        return NULL;
    CtxInit(ctx);
    ctx->pdo = (REQ_REC *)calloc(0x4B * 128, sizeof(REQ_REC)); // плоское пространство — см. CPM_CTX
    ctx->sdo = (REQ_REC *)calloc(11 * 2047, sizeof(REQ_REC));
    if (!ctx->pdo || !ctx->sdo) {
        CtxDestroy(ctx);
        return NULL;
    }
    for (c = 0; c < 0x4B * 128; c++) {
        ctx->pdo[c].flag = 0;
        ctx->pdo[c].status = DEV_EMPTY;
        ctx->pdo[c].buf = NULL;
    }
    for (c = 0; c < 11 * 2047; c++) {
        ctx->sdo[c].flag = 0;
        ctx->sdo[c].status = DEV_EMPTY;
        ctx->sdo[c].buf = NULL;
    }
    return ctx;
}

static void CtxDestroy(CPM_CTX *ctx)
{
    if (ctx == NULL)
        return;
    if (ctx->portNo != 0) {                       // порт привязан — закрыть
        KillRxThread(ctx, ctx->portNo);
        KillSyncThread(ctx, ctx->portNo);
        CloseCom(ctx, ctx->portNo);
    }
    free(ctx->pdo);
    free(ctx->sdo);
    DeleteCriticalSection(&ctx->cs);
    free(ctx);
}

static uint16_t ComWrite(CPM_CTX *ctx, uint8_t port, uint16_t len, const void *buf)
{
    (void)port;                       // порт живёт в ctx (параметр — для единообразия вызовов)
    uint32_t written = 0;
    if (!WriteFile(ctx->hCom, buf, len, (LPDWORD)&written, NULL))
        return CPM_SendCmdErr;                    // 0x27 = 39
    if (written != len)
        return CPM_SendLose;                      // 0x26 = 38
    return 0;
}

static uint16_t ComRead(CPM_CTX *ctx, uint8_t port, uint16_t *len, void *buf)
{
    (void)port;                       // порт живёт в ctx
    uint32_t n = 0;
    *len = 0;
    if (!ReadFile(ctx->hCom, buf, 0x200, (LPDWORD)&n, NULL) || n == 0)
        return CPM_CmdReceErr;                    // 0x0E = 14
    *len = (uint16_t)n;
    return 0;
}

static void CloseCom(CPM_CTX *ctx, uint8_t port)     // оригинал FUN_1800028F0
{
    (void)port;                       // порт живёт в ctx
    CloseHandle(ctx->hCom);
    ctx->portNo = 0;                              // [рефакторинг] отвязать порт (оригинал: slot = 8)
    ctx->hCom = 0;
}

static uint16_t OpenCom(CPM_CTX *ctx, uint8_t port, uint32_t baudRate)   // оригинал FUN_180002940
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

    ctx->portNo = port;                           // [рефакторинг] привязка порта (оригинал: slot = openCount++)
    ctx->hCom = h;
    return 0;
}

static void KillRxThread(CPM_CTX *ctx, uint8_t port)               // оригинал FUN_180001670
{
    (void)port;                       // порт живёт в ctx
    uint32_t code = 0;
    GetExitCodeThread(ctx->hRxThread, (LPDWORD)&code);
    TerminateThread(ctx->hRxThread, code);
    ctx->hRxThread = 0;
}

static void KillSyncThread(CPM_CTX *ctx, uint8_t port)             // оригинал FUN_180002740
{
    (void)port;                       // порт живёт в ctx
    uint32_t code = 0;
    GetExitCodeThread(ctx->syncThread, (LPDWORD)&code);  // [рефакторинг] слот всегда 0
    TerminateThread(ctx->syncThread, code);
    ctx->syncThread = 0;
    ctx->syncStatus = 0;
}

// Проверить, что порт инициализирован; вернуть node-id мастера.
static uint16_t CheckMaster(CPM_CTX *ctx, uint8_t port, uint8_t *pNode)
{
    (void)port;                       // порт живёт в ctx
    if (ctx->nodeId == DEV_EMPTY) {               // [рефакторинг] было: slot >= 8 || nodeId[slot]==0xFF
        if (pNode) *pNode = DEV_EMPTY;
        return CPM_MasterNotInit;                 // 7
    }
    if (pNode) *pNode = ctx->nodeId;
    return CPM_NoError;
}

//=========================================================================//
// §4. ХЕЛПЕРЫ ПОРЯДКА БАЙТОВ И СБОРКИ КАДРОВ                              //
//=========================================================================//

static void  put_le16(uint8_t *p, int off, uint16_t v)  { p[off] = (uint8_t)v; p[off + 1] = (uint8_t)(v >> 8); }
static void  put_le32(uint8_t *p, int off, uint32_t v) { p[off] = (uint8_t)v; p[off + 1] = (uint8_t)(v >> 8);
                                                   p[off + 2] = (uint8_t)(v >> 16); p[off + 3] = (uint8_t)(v >> 24); }
static uint16_t  get_le16(const uint8_t *p, int off)    { return (uint16_t)(p[off] | (p[off + 1] << 8)); }
static uint32_t get_le32(const uint8_t *p, int off)    { return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) |
                                                          ((uint32_t)p[off + 2] << 16) | ((uint32_t)p[off + 3] << 24); }

// Обёртка над полезной нагрузкой принятого кадра (p = payload, len = LEN).
// Назначение — самодокументируемый разбор: смещения полей получают имена
// в точке использования (u8(3) = маска/маркер, u16le(1) = id...), вместо
// «магических» p[off+N] по всему коду. Проверок границ, как и в оригинале,
// нет: короткий кадр читает байты за payload — то же поведение.
struct Frame {
    const uint8_t *p;
    uint16_t len;
    uint8_t        u8(uint16_t off) const  { return p[off]; }
    uint16_t        u16le(uint16_t off) const { return get_le16(p, off); }
    uint32_t       u32le(uint16_t off) const { return get_le32(p, off); }
    const uint8_t *field(uint16_t off) const { return p + off; }   // для memcpy
    uint32_t       rest(uint16_t hdr) const  { return (uint32_t)(len - hdr); } // данные после заголовка hdr (32 бита — как в оригинале)
};

// Собрать кадр {':', LEN, cmd, id[idBytes], params[nParams]}.
// idBytes: 0 — без id, 1 — node-id, 2 — COB-ID (little-endian).
// Возвращает полную длину кадра (LEN + 2).
static uint16_t BuildFrame(uint8_t *tx, uint8_t cmd, uint16_t id, int idBytes,
                       const uint8_t *params, uint16_t nParams)
{
    uint16_t len = (uint16_t)(1 + idBytes + nParams);
    uint16_t k = 3;
    tx[0] = FRAME_MARK;
    tx[1] = (uint8_t)len;
    tx[2] = cmd;
    if (idBytes >= 1) tx[k++] = (uint8_t)id;
    if (idBytes >= 2) tx[k++] = (uint8_t)(id >> 8);
    if (nParams) memcpy(tx + k, params, nParams);
    return (uint16_t)(len + 2);
}

//=========================================================================//
// §5. ЯДРО КОМАНДЫ                                                        //
//=========================================================================//

static void MarkPending(REQ_REC *result)
{
    result->flag = 1;
    result->t0 = GetTickCount();
}

// Индексация массивов записей — плоские формулы оригинала (см. REQ_REC):
//   g_pdo: 8 слотов × 42 класса (1..0x2A, id = node-id мастера) × 128 строк;
//   g_sdo: 8 слотов × 11 каналов (0x30..0x3A, id = COB-ID)    × 2047 строк.
// Границ id нет и в оригинале: id усекается до &0xFFFF, но строк меньше
// (128/2047), поэтому id сверх числа строк попадёт в запись соседнего
// класса — поведение сохранено как есть.
static REQ_REC *PdoRec(CPM_CTX *ctx, uint16_t cmd, uint16_t id)
{
    return &ctx->pdo[(cmd) * 128 + (id & 0xFFFF)];
}

static REQ_REC *SdoRec(CPM_CTX *ctx, uint16_t cmd, uint16_t id)
{
    return &ctx->sdo[(cmd - 0x30) * 2047 + (id & 0xFFFF)];
}

// Стандартный цикл ожидания ответа (семантика всех ожидающих функций).
//   result==0 и status != '(' → доставлено (данные в buf) → 0
//   Processing → CancelRequest, неудача → выход; иначе Sleep(1)
//   Wait       → Sleep(1) если block, иначе выход
//   Timeout и пр. → выход с кодом
static uint16_t WaitResponse(CPM_CTX *ctx, uint8_t port, uint16_t cmd, uint16_t id, WaitMode block,
                         uint8_t *pSt, uint32_t *pLen, uint8_t *buf)
{
    uint8_t stScratch, bufScratch[1100];
    uint32_t lenScratch;
    uint16_t result;

    if (!pSt)  pSt  = &stScratch;
    if (!pLen) pLen = &lenScratch;
    if (!buf)  buf  = bufScratch;

    for (;;) {
        result = CheckResponse(ctx, port, cmd, id, pSt, pLen, buf);
        if (result == CPM_NoError) {
            if (*pSt != DEV_PROCESSING)           // '(' — обработка не завершена
                return CPM_NoError;
        } else if (result == CPM_Processing) {
            // [оригинал] при неудаче отмены пробрасывается РЕЗУЛЬТАТ отмены
            // (напр. CPM_UnknowCmd для классов без кадра отмены)
            uint16_t c = CancelRequest(ctx, port, cmd, id);
            if (c != 0)
                return c;
            if (!block) {                           // [оригинал] non-block: Sleep(1) и 40 без повторного опроса
                Sleep(1);
                return CPM_Wait;
            }
        } else if (result == CPM_Wait) {
            if (!block)
                return result;
        } else {
            return result;
        }
        Sleep(1);
    }
}

// Пометить запись, отправить кадр, послать отмену предыдущего запроса.
// [оригинал] результаты ComWrite и CancelRequest пробрасываются как есть
// (ComWrite: 39/38; CancelRequest: 13 для классов без кадра отмены).
// ignoreWriteErr: true — ошибка записи игнорируется (ScanNode, [оригинал]).
static uint16_t SendMarked(CPM_CTX *ctx, uint8_t port, const uint8_t *frame, uint16_t frameLen,
                       uint16_t cmd, uint16_t recId, REQ_REC *rec, bool ignoreWriteErr)
{
    uint16_t result, c;
    if (rec)
        MarkPending(rec);
    result = ComWrite(ctx, port, frameLen, frame);
    if (result != 0 && !ignoreWriteErr)
        return result;
    c = CancelRequest(ctx, port, cmd, recId);
    if (c != 0)
        return c;
    return CPM_NoError;
}

// «Пустая» команда (без данных в ответе): pre-check → mark/TX/cancel → (block) ждём.
// [оригинал] non-block после успешной отправки возвращает CPM_Processing (41),
// при доставке — байт статуса устройства.
static uint16_t CmdVoid(CPM_CTX *ctx, uint8_t port, uint8_t cmd, uint16_t id, int idBytes,
                    const uint8_t *params, uint16_t nParams,
                    REQ_REC *rec, WaitMode block, bool ignoreWriteErr)
{
    uint8_t tx[1100], status;
    uint16_t n, result;

    if (rec && rec->flag == 1) {                  // запрос уже в полёте — дожидаемся
        result = WaitResponse(ctx, port, cmd, id, block, &status, NULL, NULL);
        if (result != 0)
            return result;
        return status;                                // [оригинал] байт статуса
    }
    n = BuildFrame(tx, cmd, id, idBytes, params, nParams);
    result = SendMarked(ctx, port, tx, n, cmd, id, rec, ignoreWriteErr);
    if (result != 0)
        return result;
    if (!block)
        return CPM_Processing;                    // «принято, выполняется»
    result = WaitResponse(ctx, port, cmd, id, block, &status, NULL, NULL);
    if (result != 0)
        return result;
    return status;
}

// Команда с ответом: при доставке возвращает 0 и заполняет *pSt/*pLen/data.
// [оригинал] для не-block успешной отправки: CPM_Processing (41), *pSt = 0xFF.
static uint16_t CmdData(CPM_CTX *ctx, uint8_t port, uint8_t cmd, uint16_t id, int idBytes,
                    const uint8_t *params, uint16_t nParams,
                    REQ_REC *rec, WaitMode block, bool ignoreWriteErr,
                    uint8_t *data, uint32_t *pLen, uint8_t *pSt)
{
    uint8_t tx[1100];
    uint16_t n, result;

    *pSt = DEV_EMPTY;
    *pLen = 0;
    if (rec && rec->flag == 1)
        return WaitResponse(ctx, port, cmd, id, block, pSt, pLen, data);
    n = BuildFrame(tx, cmd, id, idBytes, params, nParams);
    result = SendMarked(ctx, port, tx, n, cmd, id, rec, ignoreWriteErr);
    if (result != 0)
        return result;
    if (block)
        return WaitResponse(ctx, port, cmd, id, block, pSt, pLen, data);
    return CPM_Processing;
}

// Дождаться подтверждения устройства на ответ slave-мастера (0x41/0x42):
// доставка -> байт статуса подтверждения; '(' -> отмена (при её неудаче —
// код отмены); таймаут -> CPM_Timeout (35). [оригинал 0x18000a9b7 / 0x18000ab55]
static uint16_t WaitAck(CPM_CTX *ctx, uint8_t port, uint16_t cmd)
{
    uint8_t status, data[10] = {0};
    uint32_t len;
    uint16_t result, c;

    for (;;) {
        result = CheckResponse(ctx, port, cmd, 0, &status, &len, data);
        if (result == CPM_NoError)
            return status;
        if (result == CPM_Processing) {
            c = CancelRequest(ctx, port, cmd, 0);
            if (c != 0)
                return c;
        } else if (result != CPM_Wait) {
            return result;
        }
        Sleep(1);
    }
}

//=========================================================================//
// §6. ПРИЁМ: ДИСПЕТЧЕР КАДРОВ И RX-ПОТОК                                  //
//=========================================================================//

static void FireEvent(CPM_CTX *ctx, uint8_t mask, const uint8_t *p)
{
    uint16_t off = 4;                                 // [оригинал] поля после p[3]=маска
    if (mask & EVTM_BOOTUP) {
        QBOOT e; e.node = p[off];
        off += 1;
        ctx->qBoot.push(e);
    }
    if (mask & EVTM_EMCY) {                       // 9 байт как есть (квирк геттера)
        QEMCY e;
        memcpy(e.b, p + off, 9);
        off += 9;
        ctx->qEmcy.push(e);
    }
    if (mask & EVTM_NMTERR) {
        QNMT e;
        memcpy(&e.node, p + off, 2);
        off += 2;
        ctx->qNmt.push(e);
    }
    if (mask & EVTM_READSDO) {
        QRSDO e;
        e.index = get_le16(p, off + 1);   // кадр: [pad][idx16][sub] — pad пропускается
        e.sub = p[off + 3];
        off += 4;
        ctx->qRsdo.push(e);
    }
    if (mask & EVTM_WRITESDO) {
        QWSDO e;
        memcpy(&e.len, p + off, p[off] + 1);
        off = (uint16_t)(off + p[off] + 1);
        ctx->qWsdo.push(e);
    }
    if (mask & EVTM_REMOTEPDO) {
        QRPDO e;
        memcpy(&e.cobid, p + off, 2);
        off += 2;
        ctx->qRpdo.push(e);
    }
    if (mask & EVTM_RXPDO) {
        QXPDO e;
        memcpy(&e.cobid, p + off, 2);
        e.len = p[off + 2];
        memcpy(e.d, p + off + 3, p[off + 2]);
        ctx->qXpdo.push(e);
    }
}

// Сегментированный SDO-чтение: класс 0x10, p[3] = 'A' (первый сегмент) или 0.
// Ответ: [10][node][x]['A'|0][idx_hi][idx_lo][sub][total32][данные...]
// Назначение/механика сегментов: docs/segments.md, формат — protocol.md §5.1.
// [особенность оригинала] временный файл "%d_%d_%02X%02X_%02X.seg" строится
// из (slot, node, il, ih, sub) — SDOReadFile ищет "%d_%d_%04X_%02X.seg"
// от (slot, node, Index, SubIndex) и, как правило, НЕ находит файл: индекс
// записан двумя полями в порядке (il, ih), т.е. байтами наоборот.
static void OnSdoReadSegment(CPM_CTX *ctx, uint8_t port, uint16_t flen, const uint8_t *p, REQ_REC *result)
{
    // Заголовок сегмента: [0x10][node][x][marker][ih][il][sub][total32][данные с 0x0B]
    Frame frame = { p, flen };
    uint8_t  node   = frame.u8(1);
    uint8_t  marker = frame.u8(3);                      // 'A' — первый сегмент, 0 — продолжение
    uint16_t  ih     = frame.u8(4);                      // индекс big-endian: старший байт
    uint16_t  il     = frame.u8(5);                      // младший
    uint8_t  sub    = frame.u8(6);
    uint32_t total  = frame.u32le(7);                   // полный размер ответа
    char name[0x32];
    FILE *f;
    uint8_t tx[4];

    if (marker == 'A') {                          // первый сегмент
        if (result->buf) { free(result->buf); result->buf = NULL; result->len = 0; }
        if (total < REC_BUF_MAX) {
            result->buf = (uint8_t *)malloc(total + 4);
            if (!result->buf) { result->status = CPM_MemAllocErr; return; }
            memcpy(result->buf, frame.field(3), 4);       // заголовок (idx+sub)
            result->len += 4;
        } else {
            // [квирк] имя из il/ih в ПРЯМОМ порядке (не big-endian) — поэтому
            // SDOReadFile, собирающее "%04X" из Index, файл не находит
            sprintf(name, "0_%d_%02X%02X_%02X.seg", node, il, ih, sub);   // [рефакторинг] слот всегда 0
            f = fopen(name, "wb+");               // modeCreate|ReadWrite|Binary
            if (!f) { result->status = CPM_MemAllocErr; return; }
            fclose(f);
            result->len = 0;
        }
    }

    if (total < REC_BUF_MAX) {
        memcpy(result->buf + result->len, frame.field(0x0B), frame.rest(0x0B));
        result->len += frame.rest(0x0B);
    } else {
        sprintf(name, "0_%d_%02X%02X_%02X.seg", node, il, ih, sub);   // [рефакторинг] слот всегда 0
        f = fopen(name, "r+b");
        if (!f) { result->status = CPM_MemAllocErr; return; }
        fseek(f, 0, SEEK_END);
        fwrite(frame.field(0x0B), 1, frame.rest(0x0B), f);
        fclose(f);
        result->len += frame.rest(0x0B);
    }

    if (total < REC_BUF_MAX) {
        if (total < result->len - 4) { result->status = CPM_SegLenErr; return; }
        if (result->len - 4 == total) { result->status = 0; return; }   // приём завершён
    } else {
        if (total < result->len) { result->status = CPM_SegLenErr; return; }
        if (result->len == total)    { result->status = 0; return; }
    }

    // данных мало — запросить следующий сегмент: {':',2,0x22,node}
    tx[0] = FRAME_MARK; tx[1] = 0x02; tx[2] = SEG_NEXT_TAG;
    tx[3] = node;
    result->status = DEV_PROCESSING;                   // '(' = идёт приём
    {
        uint16_t w = ComWrite(ctx, port, 4, tx);                // [оригинал 0x180003286] код записи как есть (39/38)
        if (w != 0)
            result->status = (uint8_t)w;
    }
}

// Обработка одного кадра данных/статуса.
//   flen — значение LEN-байта кадра
//   p    — полезная нагрузка: p[0] = класс, p[1..] = id/данные
static void OnFrame(CPM_CTX *ctx, uint8_t port, uint16_t flen, const uint8_t *p)
{
    uint8_t cls = p[0];
    uint8_t b = cls & 0x7F;
    REQ_REC *result;

    if (b == 0 || flen == 0)                      // [оригинал] класс 0 игнорируется
        return;
    Frame frame = { p, flen };

    if (cls & 0x80) {
        // ---------- кадр-статус ----------
        if (flen == 4) {
            if (b < 0x41) {                       // классы 1..0x2A (g_pdo)
                result = PdoRec(ctx, b, frame.u8(1));
                if (result->flag == 1) {
                    if (frame.u8(3) != DEV_PROCESSING) { // не '(' — сбросить буфер данных
                        result->len = 0;
                        if (result->buf) { free(result->buf); result->buf = NULL; }
                    }
                    result->status = frame.u8(3);
                }
            } else {                              // классы >= 0x41 (записи событий)
                EVT_REC *evt = &ctx->evt[b - 0x40];
                if (evt->flag == 1)
                    evt->status = frame.u8(3);
            }
        } else {                                  // SDO-каналы 0x30..0x3A: статус в p[4]
            result = SdoRec(ctx, b, frame.u16le(1));
            if (result->flag == 1) {
                result->len = 0;
                if (result->buf) { free(result->buf); result->buf = NULL; }
                result->status = frame.u8(4);
            }
        }
        return;
    }

    // ---------- кадр данных ----------
    // SDO-канальные данные: 0x31 PDORemote, 0x37 GetPDOMapInfo, 0x38 GetPDOLastData
    if (b == CMD_PDO_REMOTE ||
        (b >= CMD_GET_PDO_MAP_INFO && b <= CMD_GET_PDO_LAST_DATA)) {
        result = SdoRec(ctx, b, frame.u16le(1));
        if (result->flag == 1) {
            result->len = frame.rest(4);
            if (result->buf) free(result->buf);
            result->buf = (uint8_t *)malloc(result->len);
            if (!result->buf) { result->status = CPM_MemAllocErr; return; }
            memcpy(result->buf, frame.field(4), result->len);
            result->status = 0;
        }
        return;
    }

    if (b == CMD_MASTER_EVENT) {
        // событие: p[3] = маска EvtMask, поля с p[4] в порядке битов маски
        uint8_t mask = frame.u8(3);
        if (mask != 0)
            FireEvent(ctx, mask, p);
        ctx->evt[0].data = mask;              // запись [slot][0x40]
        ctx->evt[0].status = 0;
        return;
    }

    // классы 1..42 (включая 0x10 SDO-чтение и 0x49 BootUp)
    result = PdoRec(ctx, b, frame.u8(1));
    if (result->flag == 1) {
        if (b == CMD_SDO_READ && (frame.u8(3) == 'A' || frame.u8(3) == 0)) {
            // сегментированный SDO-чтение
            OnSdoReadSegment(ctx, port, flen, p, result);
        } else {
            result->len = frame.rest(3);
            if (result->buf) free(result->buf);
            result->buf = (uint8_t *)malloc(result->len);
            if (!result->buf) { result->status = CPM_MemAllocErr; return; }
            memcpy(result->buf, frame.field(3), result->len);
            result->status = 0;
        }
    }
}

// --- RX-поток (оригинал FUN_1800035A0, создаётся FUN_180003940) ---

template <typename T>
static void FireIsr(CPM_CTX *ctx, int group, const Queue<T, 256> &q)
{
    if (!q.isEmpty() && ctx->isr[group] != NULL)
        ctx->isr[group]();
}

static void SendKeepAlive(CPM_CTX *ctx, uint8_t port)              // оригинал FUN_1800034F0
{
    uint8_t ka[3];
    if (ctx->nodeId != DEV_EMPTY) {            // [рефакторинг] слот всегда 0
        ka[0] = FRAME_MARK; ka[1] = 0x01; ka[2] = KEEPALIVE_TAG;
        ComWrite(ctx, port, 3, ka);
    }
}

static DWORD WINAPI RxThreadProc(LPVOID param)      // DWORD обязателен: сигнатура LPTHREAD_START_ROUTINE
{
    CPM_CTX *ctx = (CPM_CTX *)param;              // [рефакторинг] контекст вместо &portNo
    uint8_t port = ctx->portNo;
    uint8_t acc[512], rbuf[512];
    uint16_t accLen = 0;                              // длина накопителя (':' + LEN + часть)
    int  state = 0;                               // 0:скан, 1:есть ':', 2:частичный кадр
    uint16_t i, n;
    int  rdFail = 0, tick5 = 0;

    for (;;) {
        if (ComRead(ctx, port, &n, rbuf) == 0) {
            i = 0;
            while (i < n) {
                if (state == 0) {
                    if (rbuf[i] != FRAME_MARK) { i++; continue; }
                    if (i == n - 1) {             // ':' — последний байт в буфере
                        acc[0] = FRAME_MARK; accLen = 1; state = 1;
                        break;
                    } else {
                        uint8_t lenb = rbuf[i + 1];
                        if ((uint16_t)(n - i - 2) < lenb) {
                            accLen = n - i;
                            memcpy(acc, rbuf + i, accLen);
                            state = 2;
                            break;
                        }
                        OnFrame(ctx, port, lenb, rbuf + i + 2);
                        i = (uint16_t)(i + lenb + 2);
                    }
                }
                else if (state == 1) {
                    if ((uint16_t)(n - 1) < rbuf[0]) {
                        memcpy(acc + 1, rbuf, n);
                        accLen = n + 1; state = 2;
                        break;
                    }
                    memcpy(acc + 1, rbuf, rbuf[0] + 1);
                    OnFrame(ctx, port, rbuf[0], acc + 2);
                    i = (uint16_t)(i + rbuf[0] + 1);
                    state = 0; accLen = 0;
                }
                else { // state == 2
                    uint16_t need = (uint16_t)(acc[1] - accLen + 2);
                    if (need <= (uint16_t)(n - i)) {
                        memcpy(acc + accLen, rbuf + i, need);
                        OnFrame(ctx, port, (uint16_t)(accLen + need - 2), acc + 2);
                        i = (uint16_t)(i + need);
                        state = 0; accLen = 0;
                    } else {
                        memcpy(acc + accLen, rbuf + i, n - i);
                        accLen += n - i;
                        break;
                    }
                }
            }
        } else {
            if (++rdFail == 10) { state = 0; accLen = 0; rdFail = 0; }
        }

        if (tick5 == 0) {
            // диспетчеризация ISR по непустым очередям (порядок оригинала)
            FireIsr(ctx, ISR_BOOTUP,    ctx->qBoot);
            FireIsr(ctx, ISR_EMCY,      ctx->qEmcy);
            FireIsr(ctx, ISR_NMTERR,    ctx->qNmt);
            FireIsr(ctx, ISR_READSDO,   ctx->qRsdo);
            FireIsr(ctx, ISR_WRITESDO,  ctx->qWsdo);
            FireIsr(ctx, ISR_REMOTEPDO, ctx->qRpdo);
            FireIsr(ctx, ISR_RXPDO,     ctx->qXpdo);
            SendKeepAlive(ctx, port);
        }
        if (++tick5 == 5) tick5 = 0;

        Sleep(1);
    }
}

static void StartRxThread(CPM_CTX *ctx, uint8_t port)              // оригинал FUN_180003940
{
    (void)port;                       // порт живёт в ctx
    ctx->hRxThread =
        CreateThread(NULL, 0, RxThreadProc, ctx, 0, NULL);    // [рефакторинг] ctx вместо &portNo
}

//=========================================================================//
// §7. CHECKRESPONSE / CANCELREQUEST                                       //
//=========================================================================//

uint16_t CheckResponse(CPM_CTX *ctx, uint8_t port, uint16_t cmd, uint16_t id,
                   uint8_t *pStatus, uint32_t *pLen, uint8_t *pData)
{
    (void)port;                       // порт живёт в ctx
    REQ_REC *result;
    EVT_REC *evt;
    uint8_t status;
    uint32_t t;

    if (IsPdoClass(cmd)) {                        // классы 1..0x2A
        result = PdoRec(ctx, cmd, id);
        status = result->status;
        if (status == DEV_EMPTY) {
            if (GetTickCount() <= result->t0 + ctx->funcTimeout)
                return CPM_Wait;
        } else if (status == DEV_PROCESSING) {        // '(': устройство обрабатывает
            t = GetTickCount();
            result->status = DEV_EMPTY;
            if (t <= result->t0 + ctx->funcTimeout)
                return CPM_Processing;
            t = GetTickCount();
            if ((uint32_t)(ctx->funcTimeout - t) <= ctx->funcTimeout)
                return CPM_Processing;            // [особенность оригинала]
        } else {
            *pStatus = status;
            *pLen = result->len;
            if (result->len != 0 && result->len < REC_BUF_MAX)
                memcpy(pData, result->buf, result->len);
            if (result->buf) { free(result->buf); result->buf = NULL; }
            result->len = 0; result->status = DEV_EMPTY; result->t0 = 0; result->flag = 0;
            return CPM_NoError;
        }
        if (result->buf) { free(result->buf); result->buf = NULL; }
        result->len = 0; result->status = DEV_EMPTY; result->t0 = 0; result->flag = 0;
        return CPM_Timeout;
    }

    if (IsSdoChannel(cmd)) {                      // SDO-каналы 0x30..0x3A
        result = SdoRec(ctx, cmd, id);
        status = result->status;
        if (status == DEV_EMPTY) {
            if (GetTickCount() <= result->t0 + ctx->funcTimeout)
                return CPM_Wait;
            result->status = DEV_EMPTY;
            result->len = 0;
        } else if (status == DEV_PROCESSING) {
            t = GetTickCount();
            result->status = DEV_EMPTY;
            if (t <= result->t0 + ctx->funcTimeout)
                return CPM_Processing;
            result->len = 0;
        } else {
            *pStatus = status;
            *pLen = result->len;
            if (result->len != 0 && result->len < REC_BUF_MAX)
                memcpy(pData, result->buf, result->len);
            free(result->buf);
            result->buf = NULL;
            result->len = 0; result->status = DEV_EMPTY; result->t0 = 0; result->flag = 0;
            return CPM_NoError;
        }
        result->t0 = 0; result->flag = 0;
        return CPM_Timeout;
    }

    if (cmd >= 0x40) {                            // события 0x40..0x42
        evt = &ctx->evt[cmd - 0x40];
        status = evt->status;
        if (status == DEV_EMPTY) {
            if (GetTickCount() <= evt->t0 + ctx->funcTimeout)
                return CPM_Wait;
            evt->status = DEV_EMPTY;
        } else if (status == DEV_PROCESSING) {
            t = GetTickCount();
            evt->status = DEV_EMPTY;
            if (t <= evt->t0 + ctx->funcTimeout)
                return CPM_Processing;
            evt->data = 0;
        } else {
            *pStatus = status;
            *pLen = 1;
            pData[0] = evt->data;
            evt->t0 = 0; evt->flag = 0; evt->data = 0; evt->status = DEV_EMPTY;
            return CPM_NoError;
        }
        evt->data = 0; evt->t0 = 0; evt->flag = 0;
        return CPM_Timeout;
    }

    return CPM_Timeout;
}

// Отмена незавершённого запроса (оригинал FUN_1800033E0).
// Кадры: классы 1..0x2A и 0x40..0x48 — {':',3,CANCEL_TAG,cmd,id_lo};
// 0x30..0x39 — {':',4,CANCEL_TAG,cmd,id16}. Для классов БЕЗ кадра отмены
// (0x2B..0x2F, 0x3A, 0x3B..0x3F, 0x49+) кадр не шлётся, запись всё равно
// сбрасывается по формуле g_pdo (особенность оригинала), а функция
// возвращает CPM_UnknowCmd (13) — вызывающие пробрасывают этот код.
uint16_t CancelRequest(CPM_CTX *ctx, uint8_t port, uint16_t cmd, uint16_t id)
{
    uint8_t tx[6];
    uint16_t result = CPM_UnknowCmd;
    REQ_REC *rec;

    tx[0] = FRAME_MARK;
    tx[2] = CANCEL_TAG;
    tx[3] = (uint8_t)cmd;

    if (IsPdoClass(cmd) || (uint16_t)(cmd - 0x40) < 9) {
        tx[1] = 3;
        tx[4] = (uint8_t)id;
        result = ComWrite(ctx, port, 5, tx);
        if (result == 0)
            return CPM_NoError;
    } else if ((uint16_t)(cmd - 0x30) < 10) {
        tx[1] = 4;
        tx[4] = (uint8_t)id;
        tx[5] = (uint8_t)(id >> 8);
        result = ComWrite(ctx, port, 6, tx);
        if (result == 0)
            return CPM_NoError;
    }

    rec = PdoRec(ctx, cmd, id);                  // формула g_pdo для любых классов
    if (rec->buf) { free(rec->buf); rec->buf = NULL; }
    rec->len = 0; rec->status = DEV_EMPTY; rec->t0 = 0; rec->flag = 0;
    return result;                                     // 13 или результат ComWrite
}

//=========================================================================//
// §8. ЭКСПОРТИРУЕМЫЕ ФУНКЦИИ                                              //
//=========================================================================//

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetVersion
// Возвращает версию DLL: 0xCC = 204 => 2.04 (FileVersion 2.0.4.0)
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetVersion(void)
{
    return 0xCC;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_SetFunctionTimeout
//*****************************************************************************
void CALLBACK I7565CPM_SetFunctionTimeout(CPM_CTX *ctx, uint8_t ComPort, uint32_t FunTimeout)
{
    if (ctx->portNo != ComPort) return;
    if (ctx->nodeId != DEV_EMPTY)
        ctx->funcTimeout = FunTimeout;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InitMaster
// Команда {':',3,0x02,Node,BaudRate}; COM всегда открывается на 921600 бод,
// выбор скорости (0..7 => 10k..1000k) передаётся устройству.
// Non-block после отправки -> CPM_Processing (41): слот остаётся не
// инициализированным, пока следующий (block) вызов не дождётся ответа.
// Неудача рукопожатия -> CPM_ComPortErr (3).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_InitMaster(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t BaudRate, uint8_t BlockMode)
{
    uint8_t tx[8], status;
    uint32_t rlen;
    uint8_t rdata[1100];
    uint16_t result;
    REQ_REC *rec;

    if (ctx->portNo != 0) {                        // [рефакторинг] порт открыт (оригинал: slot < 8, 8 = закрыт)
        if (ctx->nodeId != DEV_EMPTY)
            return CPM_NoError;                    // уже инициализирован — сразу 0 (0x18000bc62)
        // порт открыт, но мастер ещё не инициализирован (предыдущий вызов был
        // non-block либо не дождался ответа): дождаться висящего запроса, ничего
        // не посылая и не трогая RX-поток (0x18000bc7a..0x18000bd14)
        rec = PdoRec(ctx, CMD_INIT_MASTER, Node);
        if (rec->flag == 1) {
            for (;;) {
                result = CheckResponse(ctx, ComPort, CMD_INIT_MASTER, Node, &status, &rlen, rdata);
                if (result == CPM_NoError) {
                    if (status == 0)
                        ctx->nodeId = Node;
                    return status;
                }
                if (result == CPM_Processing) {
                    uint16_t c = CancelRequest(ctx, ComPort, CMD_INIT_MASTER, Node);
                    if (c != 0)
                        return c;                 // результат отмены как есть
                } else if (result != CPM_Wait) {
                    return result;
                }
                Sleep(1);
                if (!BlockMode)
                    return CPM_Wait;              // 40
            }
        }
    } else {
        result = OpenCom(ctx, ComPort, 0xE1000);            // 921600
        if (result != 0)
            return result;
    }

    if (ctx->hRxThread != 0)
        KillRxThread(ctx, ComPort);

    // ASCII-рукопожатие: "$00M\0" -> ответ должен начинаться с "!007565CPM"
    {
        uint8_t req[5] = { '$', '0', '0', 'M', 0x00 };
        uint8_t rb[512];
        uint16_t rn;
        uint16_t tryN;
        if (ComWrite(ctx, ComPort, 5, req) != 0)
            return CPM_ComPortErr;
        Sleep(10);
        for (tryN = 0; tryN < 10; tryN++) {
            if (ComRead(ctx, ComPort, &rn, rb) == 0 &&
                rb[0] == '!' && rb[1] == '0' && rb[2] == '0' && rb[3] == '7' &&
                rb[4] == '5' && rb[5] == '6' && rb[6] == '5' &&
                rb[7] == 'C' && rb[8] == 'P' && rb[9] == 'M')
                break;
            Sleep(5);
        }
        if (tryN == 10)
            return CPM_ComPortErr;                // [оригинал 0x18000bd61] любая неудача рукопожатия -> 3
    }

    // команда инициализации
    tx[0] = FRAME_MARK;
    tx[1] = 3;
    tx[2] = CMD_INIT_MASTER;
    tx[3] = Node;
    tx[4] = BaudRate;
    MarkPending(PdoRec(ctx, CMD_INIT_MASTER, Node));
    result = ComWrite(ctx, ComPort, 5, tx);
    if (result != 0)
        return result;

    StartRxThread(ctx, ComPort);
    result = CancelRequest(ctx, ComPort, CMD_INIT_MASTER, Node);
    if (result != 0)
        return result;

    if (!BlockMode)
        return CPM_Processing;                    // 41 (0x18000be9c)

    for (;;) {
        result = CheckResponse(ctx, ComPort, CMD_INIT_MASTER, Node, &status, &rlen, rdata);
        if (result == CPM_NoError) {
            if (status == 0) break;
            if (status != DEV_PROCESSING) return status;
        } else if (result == CPM_Processing) {
            uint16_t c = CancelRequest(ctx, ComPort, CMD_INIT_MASTER, Node);
            if (c != 0)
                return c;
            Sleep(1);
            continue;
        } else if (result != CPM_Wait) {
            return result;
        }
        Sleep(1);
    }
    ctx->nodeId = Node;
    return status;                                // 0 (0x18000be97)
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ShutdownMaster
// Команда {':',1,0x03}; при успехе полностью освобождает слот.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ShutdownMaster(CPM_CTX *ctx, uint8_t ComPort)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t tx[3];
    int s, c;
    uint16_t w;
    REQ_REC *result;

    if (CheckMaster(ctx, ComPort, NULL) != 0)
        return CPM_MasterNotInit;

    tx[0] = FRAME_MARK; tx[1] = 0x01; tx[2] = SHUTDOWN_TAG;
    w = ComWrite(ctx, ComPort, 3, tx);
    if (w != 0)
        return w;                                // [оригинал 0x180003bb0] 39 либо 38

    KillRxThread(ctx, ComPort);
    ctx->nodeId = DEV_EMPTY;

    // очистить все записи ожидания слота (граница pdo — см. CPM_CTX)
    for (c = 0; c < 0x4B * 128; c++) {
        result = &ctx->pdo[c];
        result->flag = 0; result->status = DEV_EMPTY; result->len = 0;
        if (result->buf) { free(result->buf); result->buf = NULL; }
    }
    for (c = 0; c < 11 * 2047; c++) {
        result = &ctx->sdo[c];
        result->flag = 0; result->status = DEV_EMPTY; result->len = 0;
        if (result->buf) { free(result->buf); result->buf = NULL; }
    }
    for (s = 0; s < 3; s++) {
        ctx->evt[s].flag = 0;
        ctx->evt[s].status = DEV_EMPTY;
        ctx->evt[s].data = 0;
    }
    // [protocol.md §8 п.3] очереди общие — сбрасываются целиком, кроме счётчиков BootUp
    ctx->qEmcy.clear();
    ctx->qNmt.clear();
    ctx->qRsdo.clear();
    ctx->qWsdo.clear();
    ctx->qRpdo.clear();
    ctx->qXpdo.clear();

    CloseCom(ctx, ComPort);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_MasterSendBootupMsg
// [особенность оригинала] CheckResponse для класса 0x49 ищет ответ в чужой
// записи событий g_evt[slot*3+9] (0x180001592): у неё t0 = 0, поэтому после
// ошибки записи (запись ожидания остаётся помеченной) следующий вызов сразу
// возвращает CPM_Timeout (35), не ожидая таймаута.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_MasterSendBootupMsg(CPM_CTX *ctx, uint8_t ComPort, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    return CmdVoid(ctx, ComPort, CMD_MASTER_BOOTUP, node, 0, NULL, 0,
                   PdoRec(ctx, CMD_MASTER_BOOTUP, node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetCANStatus
// Единственная функция, помечающая запись без предпроверки (перезапускает
// запрос); TX id = 0, но запись адресуется node-id мастера.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetCANStatus(CPM_CTX *ctx, uint8_t ComPort, uint8_t *bStatus)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status;
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;

    {
        uint8_t tx[4];
        uint16_t c;
        tx[0] = FRAME_MARK; tx[1] = 2;
        tx[2] = CMD_GET_CAN_STATUS; tx[3] = 0;
        MarkPending(PdoRec(ctx, CMD_GET_CAN_STATUS, node));
        result = ComWrite(ctx, ComPort, 4, tx);
        if (result != 0)
            return result;
        c = CancelRequest(ctx, ComPort, CMD_GET_CAN_STATUS, node);
        if (c != 0)
            return c;
    }

    for (;;) {
        result = CheckResponse(ctx, ComPort, CMD_GET_CAN_STATUS, node, &status, &rlen, bStatus);
        if (result == CPM_NoError) {
            if (status != DEV_PROCESSING)
                return status;                     // [оригинал 0x180003b0f] байт статуса устройства
        } else if (result == CPM_Processing) {
            uint16_t c = CancelRequest(ctx, ComPort, CMD_GET_CAN_STATUS, node);
            if (c != 0)
                return c;
        } else if (result != CPM_Wait) {
            return result;
        }
        Sleep(1);
    }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetMasterMode
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SetMasterMode(CPM_CTX *ctx, uint8_t ComPort, uint8_t Mode, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    // TX без байта узла: {':',2,0x06,Mode} (запись ожидания — по node)
    return CmdVoid(ctx, ComPort, CMD_SET_MASTER_MODE, node, 0, &Mode, 1,
                   PdoRec(ctx, CMD_SET_MASTER_MODE, node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetMasterMode
// *Mode <- data[0] при статусе 0
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetMasterMode(CPM_CTX *ctx, uint8_t ComPort, uint8_t *Mode, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100];
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    // TX без байта узла: {':',1,0x07}
    result = CmdData(ctx, ComPort, CMD_GET_MASTER_MODE, node, 0, NULL, 0,
                PdoRec(ctx, CMD_GET_MASTER_MODE, node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *Mode = rdata[0];
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetFirmwareVersion
// *Fir_Ver <- LE16(data[0..1]) при статусе 0
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetFirmwareVersion(CPM_CTX *ctx, uint8_t ComPort, uint16_t *Fir_Ver, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100];
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    // TX без байта узла: {':',1,0x05}
    result = CmdData(ctx, ComPort, CMD_GET_FIRMWARE_VER, node, 0, NULL, 0,
                PdoRec(ctx, CMD_GET_FIRMWARE_VER, node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *Fir_Ver = get_le16(rdata, 0);
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_EDS_Load — см. §10
//*****************************************************************************

// очистка всех записей узла Node в таблице g_pdo (после Remove*)
static void ClearNodeRecords(CPM_CTX *ctx, uint8_t node)
{
    int c;
    REQ_REC *result;
    for (c = 0; c < 42; c++) {
        result = PdoRec(ctx, (uint16_t)(c + 1), node);
        result->flag = 0; result->status = DEV_EMPTY; result->len = 0;
        if (result->buf) { free(result->buf); result->buf = NULL; }
    }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_AddNode
// [семантика оригинала, из asm 0x4650] pre-check (flag==1): доставка ->
// возвращается БАЙТ СТАТУСА; Processing -> отмена, при успехе -> CPM_Wait(40);
// Wait+non-block -> 40. Отправка: ComWrite/отмена пробрасываются;
// non-block -> CPM_Processing (41); block-цикл: доставка со статусом '('
// продолжает ожидание, иначе возвращается статус.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_AddNode(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t AddMode,
                               uint16_t DelayTime, uint16_t ResTimeout, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, params[5], rdata[1100];
    uint32_t rlen;
    uint16_t result, c;
    REQ_REC *rec;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    rec = PdoRec(ctx, CMD_ADD_NODE, Node);

    if (rec->flag == 1) {
        for (;;) {
            result = CheckResponse(ctx, ComPort, CMD_ADD_NODE, Node, &status, &rlen, rdata);
            if (result == CPM_NoError)
                return status;                        // доставка -> байт статуса
            if (result == CPM_Processing) {
                c = CancelRequest(ctx, ComPort, CMD_ADD_NODE, Node);
                if (c != 0)
                    return c;
                return CPM_Wait;                  // отмена успешна -> 40
            }
            if (result != CPM_Wait)
                return result;
            if (!BlockMode)
                return CPM_Wait;
            Sleep(1);
        }
    }

    params[0] = AddMode;
    put_le16(params, 1, DelayTime);
    put_le16(params, 3, ResTimeout);
    {
        uint8_t tx[16];
        uint16_t n;
        n = BuildFrame(tx, CMD_ADD_NODE, Node, 1, params, 5);
        MarkPending(rec);
        result = ComWrite(ctx, ComPort, n, tx);
        if (result != 0)
            return result;
        c = CancelRequest(ctx, ComPort, CMD_ADD_NODE, Node);
        if (c != 0)
            return c;
        if (!BlockMode)
            return CPM_Processing;                // 41
    }
    for (;;) {
        result = CheckResponse(ctx, ComPort, CMD_ADD_NODE, Node, &status, &rlen, rdata);
        if (result == CPM_NoError) {
            if (status != DEV_PROCESSING)
                return status;
        } else if (result == CPM_Processing) {
            c = CancelRequest(ctx, ComPort, CMD_ADD_NODE, Node);
            if (c != 0)
                return c;
            Sleep(1);
            continue;
        } else if (result != CPM_Wait) {
            return result;
        }
        Sleep(1);
    }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemoveNode
// При успешном ответе очищает все записи узла в g_pdo.
//*****************************************************************************
static uint16_t RemoveNodeImpl(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t BlockMode, uint8_t cmd)
{
    uint8_t node, status, data[1100];
    uint32_t len;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    result = CmdData(ctx, ComPort, cmd, Node, 1, NULL, 0,
                PdoRec(ctx, cmd, Node),
                BlockMode, false, data, &len, &status);
    if (result == 0) {                           // доставка: очистить записи узла и
        ClearNodeRecords(ctx, Node);
        return status;                           // вернуть байт статуса (0x180004a17 / 0x180004b37)
    }
    return result;
}

uint16_t CALLBACK I7565CPM_RemoveNode(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveNodeImpl(ctx, ComPort, Node, BlockMode, CMD_REMOVE_NODE);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemoveAndResetNode
//*****************************************************************************
uint16_t CALLBACK I7565CPM_RemoveAndResetNode(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveNodeImpl(ctx, ComPort, Node, BlockMode, CMD_REMOVE_RESET_NODE);
}

//*****************************************************************************
// Driver Version: 2.03  Function: I7565CPM_DelayAndResponseTimeout
//*****************************************************************************
uint16_t CALLBACK I7565CPM_DelayAndResponseTimeout(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                               uint16_t DelayTime, uint16_t ResTimeout,
                                               uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[4];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, DelayTime);
    put_le16(params, 2, ResTimeout);
    return CmdVoid(ctx, ComPort, CMD_DELAY_RESP_TIMEOUT, Node, 1, params, 4,
                   PdoRec(ctx, CMD_DELAY_RESP_TIMEOUT, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ScanNode (id записи = 0)
// *NodeList: 16 байт, бит i = узел i+1 присутствует. [оригинал] результат
// ComWrite игнорируется; non-block -> CPM_Processing (41); доставка ->
// байт статуса.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ScanNode(CPM_CTX *ctx, uint8_t ComPort, uint8_t S_Node, uint8_t E_Node,
                                uint8_t *NodeList, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, tx[8], status;
    uint16_t n, result;
    REQ_REC *rec;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    rec = PdoRec(ctx, CMD_SCAN_NODE, 0);

    if (rec->flag == 1) {                         // запрос уже в полёте
        result = WaitResponse(ctx, ComPort, CMD_SCAN_NODE, 0, BlockMode, &status, NULL, NodeList);
        if (result != 0)
            return result;
        return status;
    }

    {
        uint8_t params[2];
        params[0] = S_Node;
        params[1] = E_Node;
        n = BuildFrame(tx, CMD_SCAN_NODE, 0, 0, params, 2);
    }
    result = SendMarked(ctx, ComPort, tx, n, CMD_SCAN_NODE, 0, rec, true);
    if (result != 0)
        return result;
    if (!BlockMode)
        return CPM_Processing;                    // [оригинал] 41
    result = WaitResponse(ctx, ComPort, CMD_SCAN_NODE, 0, BlockMode, &status, NULL, NodeList);
    if (result != 0)
        return result;
    return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetNodeList (id записи = 0)
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetNodeList(CPM_CTX *ctx, uint8_t ComPort, uint8_t *NodeList, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, tx[8], status;
    uint16_t n, result;
    REQ_REC *rec;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    rec = PdoRec(ctx, CMD_GET_NODE_LIST, 0);

    if (rec->flag == 1) {
        result = WaitResponse(ctx, ComPort, CMD_GET_NODE_LIST, 0, BlockMode, &status, NULL, NodeList);
        if (result != 0)
            return result;
        return status;
    }

    n = BuildFrame(tx, CMD_GET_NODE_LIST, 0, 0, NULL, 0);
    result = SendMarked(ctx, ComPort, tx, n, CMD_GET_NODE_LIST, 0, rec, false);
    if (result != 0)
        return result;
    if (!BlockMode)
        return CPM_Processing;
    result = WaitResponse(ctx, ComPort, CMD_GET_NODE_LIST, 0, BlockMode, &status, NULL, NodeList);
    if (result != 0)
        return result;
    return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTChangeState
//*****************************************************************************
uint16_t CALLBACK I7565CPM_NMTChangeState(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t State, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[1];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    params[0] = State;
    return CmdVoid(ctx, ComPort, CMD_NMT_CHANGE_STATE, Node, 1, params, 1,
                   PdoRec(ctx, CMD_NMT_CHANGE_STATE, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTGetState — *State <- data[0]
//*****************************************************************************
uint16_t CALLBACK I7565CPM_NMTGetState(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t *State, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100];
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    result = CmdData(ctx, ComPort, CMD_NMT_GET_STATE, Node, 1, NULL, 0,
                PdoRec(ctx, CMD_NMT_GET_STATE, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *State = rdata[0];
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTGuarding
//*****************************************************************************
uint16_t CALLBACK I7565CPM_NMTGuarding(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t GuardTime,
                                   uint8_t LiftTime, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[3];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, GuardTime);
    params[2] = LiftTime;
    return CmdVoid(ctx, ComPort, CMD_NMT_GUARDING, Node, 1, params, 3,
                   PdoRec(ctx, CMD_NMT_GUARDING, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTHeartbeat
//*****************************************************************************
uint16_t CALLBACK I7565CPM_NMTHeartbeat(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t ProduceTime,
                                    uint16_t ConsumeTime, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[4];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, ProduceTime);
    put_le16(params, 2, ConsumeTime);
    return CmdVoid(ctx, ComPort, CMD_NMT_HEARTBEAT, Node, 1, params, 4,
                   PdoRec(ctx, CMD_NMT_HEARTBEAT, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOReadData
// Ответ: [10][node][x][flag][idx_hi][idx_lo][sub][данные]; flag 0x80 = SDO
// abort (тогда *RDLen = 4, *RData = код abort, возврат CPM_Abort (25)).
// Доставка со статусом != 0 возвращает этот статус. Ответы >1024 байт
// принимаются сегментами (см. OnSdoReadSegment) и читаются через
// I7565CPM_SDOReadFile.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SDOReadData(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Index, uint8_t SubIndex,
                                   uint32_t *RDLen, uint8_t *RData, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, params[3], rdata[1100] = {0};   // [оригинал] буфер обнулён
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Index);                       // little-endian в команде!
    params[2] = SubIndex;
    result = CmdData(ctx, ComPort, CMD_SDO_READ, Node, 1, params, 3,
                PdoRec(ctx, CMD_SDO_READ, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0) {
        if (rdata[0] == 0x80) {                    // SDO abort
            *RDLen = 4;
            memcpy(RData, rdata + 4, 4);
            return CPM_Abort;                     // [оригинал] 25
        } else {
            *RDLen = rlen;
            if (rlen < REC_BUF_MAX) {
                *RDLen = rlen - 4;
                memcpy(RData, rdata + 4, rlen - 4);
            }
        }
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOWriteData
// Запрос: {':',TDLen+7,0x11,Node,LE16(Index),Sub,LE16(TDLen),данные}.
// [оригинал] pre-check (flag==1): доставка -> статус; '(' -> отмена (при её
// неудаче — её код), non-block -> CPM_Wait (40); Wait+non-block -> 40.
// Запись помечается ДО отправки; ComWrite и отмена пробрасываются; non-block
// после отправки -> CPM_Processing (41); разбор при доставке со статусом 0,
// SDO abort -> CPM_Abort (25).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SDOWriteData(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Index, uint8_t SubIndex,
                                    uint32_t TDLen, uint8_t *TData,
                                    uint16_t *RDLen, uint8_t *RData, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100] = {0};        // [оригинал] буфер обнулён (там BYTE rdata[20] = {0})
    uint32_t rlen;
    uint16_t result, c;
    REQ_REC *rec;
    uint8_t *tx;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    rec = PdoRec(ctx, CMD_SDO_WRITE, Node);

    if (rec->flag == 1) {                        // запрос в полёте (0x18000609d)
        for (;;) {
            result = CheckResponse(ctx, ComPort, CMD_SDO_WRITE, Node, &status, &rlen, rdata);
            if (result == CPM_NoError)
                goto parse;
            if (result == CPM_Processing) {
                c = CancelRequest(ctx, ComPort, CMD_SDO_WRITE, Node);
                if (c != 0)
                    return c;
            } else if (result != CPM_Wait) {
                return result;
            }
            Sleep(1);
            if (!BlockMode)
                return CPM_Wait;                 // 40
        }
    }

    tx = (uint8_t *)malloc(TDLen + 9);
    if (!tx)
        return CPM_MemAllocErr;
    tx[0] = FRAME_MARK;
    tx[1] = (uint8_t)(TDLen + 7);
    tx[2] = CMD_SDO_WRITE;
    tx[3] = Node;
    put_le16(tx, 4, Index);
    tx[6] = SubIndex;
    put_le16(tx, 7, (uint16_t)TDLen);
    memcpy(tx + 9, TData, TDLen);

    MarkPending(rec);
    result = ComWrite(ctx, ComPort, (uint16_t)(TDLen + 9), tx);
    free(tx);
    if (result != 0)
        return result;
    c = CancelRequest(ctx, ComPort, CMD_SDO_WRITE, Node);
    if (c != 0)
        return c;

    if (!BlockMode)
        return CPM_Processing;                    // 41 (0x1800062e1)
    for (;;) {
        result = CheckResponse(ctx, ComPort, CMD_SDO_WRITE, Node, &status, &rlen, rdata);
        if (result == CPM_NoError)
            break;
        if (result == CPM_Processing) {
            c = CancelRequest(ctx, ComPort, CMD_SDO_WRITE, Node);
            if (c != 0)
                return c;
            Sleep(1);
            continue;
        }
        if (result != CPM_Wait)
            return result;
        Sleep(1);
    }
parse:
    if (status != 0)
        return status;                            // [оригинал] статус устройства
    if (rdata[0] & 0x80) {                        // SDO abort -> CPM_Abort (0x1800062ac)
        *RDLen = 4;
        memcpy(RData, rdata + 4, 4);
        return CPM_Abort;
    }
    *RDLen = (uint16_t)(rlen - 4);
    memcpy(RData, rdata + 4, rlen - 4);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOAbortTransmit
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SDOAbortTransmit(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Index,
                                        uint8_t SubIndex, uint32_t TData, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[7];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Index);
    params[2] = SubIndex;
    put_le32(params, 3, TData);
    return CmdVoid(ctx, ComPort, CMD_SDO_ABORT, Node, 1, params, 7,
                   PdoRec(ctx, CMD_SDO_ABORT, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOWrite
// Запрос: {':',DLen+6,0x30,LE16(Cobid),Offset,DLen,данные,0}
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOWrite(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t Offset, uint8_t DLen,
                                uint8_t *Data, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[260];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    params[0] = Offset;
    params[1] = DLen;
    memcpy(params + 2, Data, DLen);
    params[2 + DLen] = 0;                             // завершающий байт 0
    return CmdVoid(ctx, ComPort, CMD_PDO_WRITE, Cobid, 2, params, (uint16_t)(DLen + 3),
                   SdoRec(ctx, CMD_PDO_WRITE, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_PDOWrite_Fast
// Порядок байтов как в PDOWrite (свапа Offset/DLen нет), завершающий байт = 1;
// без записи ожидания и отмены, после записи Sleep(1); ошибка записи
// пробрасывается (39/38).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOWrite_Fast(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t Offset,
                                     uint8_t DLen, uint8_t *Data)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, tx[264];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    tx[0] = FRAME_MARK;
    tx[1] = (uint8_t)(DLen + 6);
    tx[2] = CMD_PDO_WRITE;
    put_le16(tx, 3, Cobid);
    tx[5] = Offset;                               // порядок как в PDOWrite (свапа нет)
    tx[6] = DLen;
    memcpy(tx + 7, Data, DLen);
    tx[7 + DLen] = 1;
    result = ComWrite(ctx, ComPort, (uint16_t)(DLen + 8), tx);
    if (result != 0)
        return result;                            // [оригинал 0x180006866] 39/38
    Sleep(1);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDORemote — данные -> RData
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDORemote(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t *DLen,
                                 uint8_t *RData, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, params[1], rdata[1100];
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    params[0] = 0;
    result = CmdData(ctx, ComPort, CMD_PDO_REMOTE, Cobid, 2, params, 1,
                SdoRec(ctx, CMD_PDO_REMOTE, Cobid),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0) {
        *DLen = (uint8_t)rlen;                   // [оригинал] длина доставки — даже у кадра-статуса (0)
        return status;                        // [оригинал] статус устройства
    }
    if (result == 0) {
        *DLen = (uint8_t)rlen;
        memcpy(RData, rdata, rlen);
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_PDORemote_Fast
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDORemote_Fast(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, tx[6];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    tx[0] = FRAME_MARK;
    tx[1] = 4;
    tx[2] = CMD_PDO_REMOTE;
    put_le16(tx, 3, Cobid);
    tx[5] = 1;
    result = ComWrite(ctx, ComPort, 6, tx);
    if (result != 0)
        return result;                            // [оригинал 0x180006b74] 39/38
    Sleep(1);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_SetPDORemotePolling
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SetPDORemotePolling(CPM_CTX *ctx, uint8_t ComPort, uint8_t PDOCnt, uint16_t *Cobid,
                                           uint16_t PollingTime, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[516];
    uint16_t i, result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    params[0] = PDOCnt;
    for (i = 0; i < PDOCnt; i++)
        put_le16(params, 1 + i * 2, Cobid[i]);
    put_le16(params, 1 + PDOCnt * 2, PollingTime);
    return CmdVoid(ctx, ComPort, CMD_SET_PDO_POLLING, 0, 0, params, (uint16_t)(PDOCnt * 2 + 3),
                   PdoRec(ctx, CMD_SET_PDO_POLLING, 0),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetPDOLastData
// Ответ: [флаг (0xFF = нет данных)][данные PDO]. [оригинал] доставка со
// статусом != 0 возвращает статус; флаг 0xFF при статусе 0 -> CPM_DataEmpty.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetPDOLastData(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t *IsNew,
                                      uint8_t *DLen, uint8_t *RData, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100];
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    result = CmdData(ctx, ComPort, CMD_GET_PDO_LAST_DATA, Cobid, 2, NULL, 0,
                SdoRec(ctx, CMD_GET_PDO_LAST_DATA, Cobid),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0) {
        if (rdata[0] == 0xFF)
            return CPM_DataEmpty;                 // [оригинал] 15
        *IsNew = rdata[0];
        *DLen = (uint8_t)(rlen - 1);
        memcpy(RData, rdata + 1, rlen - 1);
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_GetMultiPDOData
// Ответ: [n][IsNew[n]][DLen[n]][данные...]
// [protocol.md §8 п.2] LEN-байт кадра считается из исходного PDOCnt, а
// копируются только min(PDOCnt,25) COB-ID.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetMultiPDOData(CPM_CTX *ctx, uint8_t ComPort, uint8_t PDOCnt, uint16_t *Cobid,
                                       uint8_t *IsNew, uint8_t *DLen, uint8_t *Data,
                                       uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, tx[64], buf[512] = {0};   // [оригинал] буфер обнулён
    uint8_t n = PDOCnt;
    uint32_t rlen;
    uint16_t i, result, c;
    REQ_REC *rec;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    rec = PdoRec(ctx, CMD_GET_MULTI_PDO, 0);

    if (rec->flag == 1) {
        result = WaitResponse(ctx, ComPort, CMD_GET_MULTI_PDO, 0, BlockMode, &status, &rlen, buf);
        if (result == 0 && status != 0)
            return status;                            // [оригинал] статус устройства
        if (result == 0 && status == 0) {
            memcpy(IsNew, buf + 1, buf[0]);
            memcpy(DLen, buf + 1 + buf[0], buf[0]);
            memcpy(Data, buf + 1 + buf[0] * 2, rlen - buf[0] * 2 - 1);
        }
        return result;
    }

    tx[0] = FRAME_MARK;
    tx[1] = (uint8_t)((PDOCnt + 1) * 2);             // [protocol.md §8 п.2] до clamp
    tx[2] = CMD_GET_MULTI_PDO;
    if (n > 0x19) n = 0x19;                       // максимум 25 PDO
    tx[3] = n;
    for (i = 0; i < n; i++)
        put_le16(tx, 4 + i * 2, Cobid[i]);
    MarkPending(rec);
    result = ComWrite(ctx, ComPort, (uint16_t)((n + 2) * 2), tx);
    if (result != 0)
        return result;
    c = CancelRequest(ctx, ComPort, CMD_GET_MULTI_PDO, 0);
    if (c != 0)
        return c;
    if (!BlockMode)
        return CPM_Processing;                    // [оригинал] 41

    for (;;) {
        result = CheckResponse(ctx, ComPort, CMD_GET_MULTI_PDO, 0, &status, &rlen, buf);
        if (result == CPM_NoError) break;
        if (result == CPM_Processing) {
            c = CancelRequest(ctx, ComPort, CMD_GET_MULTI_PDO, 0);
            if (c != 0)
                return c;
            Sleep(1);
            continue;
        }
        if (result != CPM_Wait) return result;
        Sleep(1);
    }
    if (status != 0)
        return status;                                // [оригинал] статус устройства
    if (status == 0) {
        memcpy(IsNew, buf + 1, n);
        memcpy(DLen, buf + 1 + n, n);
        memcpy(Data, buf + 1 + n * 2, rlen - n * 2 - 1);
    }
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetRxPDOID / GetTxPDOID
// *PDO_Cnt = длина/2 (число WORD), Id_List <- данные как есть — разбор при
// доставке при любом статусе: у кадра-статуса len = 0, поэтому *PDO_Cnt = 0,
// а возвращается байт статуса устройства [оригинал 0x1800075a9].
//*****************************************************************************
static uint16_t GetPdoIdList(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t cmd,
                         uint8_t *PDO_Cnt, uint16_t *Id_List, uint8_t BlockMode)
{
    uint8_t node, status, data[1100] = {0};      // [оригинал] буфер обнулён (BYTE data[512] = {0})
    uint32_t len;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    result = CmdData(ctx, ComPort, cmd, Node, 1, NULL, 0,
                PdoRec(ctx, cmd, Node),
                BlockMode, false, data, &len, &status);
    if (result == 0) {
        *PDO_Cnt = (uint8_t)(len >> 1);
        memcpy(Id_List, data, len);
        return status;
    }
    return result;
}

uint16_t CALLBACK I7565CPM_GetRxPDOID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t *PDO_Cnt,
                                  uint16_t *Id_List, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return GetPdoIdList(ctx, ComPort, Node, CMD_GET_RX_PDO_ID, PDO_Cnt, Id_List, BlockMode);
}

uint16_t CALLBACK I7565CPM_GetTxPDOID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t *PDO_Cnt,
                                  uint16_t *Id_List, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return GetPdoIdList(ctx, ComPort, Node, CMD_GET_TX_PDO_ID, PDO_Cnt, Id_List, BlockMode);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InstallPDO
//*****************************************************************************
uint16_t CALLBACK I7565CPM_InstallPDO(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t RxTx,
                                  uint16_t PDO_No, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[6];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    params[2] = RxTx;
    put_le16(params, 3, PDO_No);
    return CmdVoid(ctx, ComPort, CMD_INSTALL_PDO, Node, 1, params, 5,
                   PdoRec(ctx, CMD_INSTALL_PDO, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_DynamicPDO
// TX: {':',10,0x33,Node,LE16(Cobid),RxTx,Entry,LE32(EntryData)} — в кадре
// идёт ПАРАМЕТР Node, запись ожидания и отмена — по Cobid.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_DynamicPDO(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t RxTx,
                                  uint8_t Entry, uint32_t EntryData, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, params[8], tx[12];
    uint16_t n, result, c;
    REQ_REC *rec;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    rec = SdoRec(ctx, CMD_DYNAMIC_PDO, Cobid);

    if (rec->flag == 1) {                         // запрос уже в полёте
        result = WaitResponse(ctx, ComPort, CMD_DYNAMIC_PDO, Cobid, BlockMode, &status, NULL, NULL);
        if (result != 0)
            return result;
        return status;
    }

    put_le16(params, 0, Cobid);
    params[2] = RxTx;
    params[3] = Entry;
    put_le32(params, 4, EntryData);
    n = BuildFrame(tx, CMD_DYNAMIC_PDO, Node, 1, params, 8);
    MarkPending(rec);
    result = ComWrite(ctx, ComPort, n, tx);
    if (result != 0)
        return result;
    c = CancelRequest(ctx, ComPort, CMD_DYNAMIC_PDO, Cobid);
    if (c != 0)
        return c;
    if (!BlockMode)
        return CPM_Processing;
    result = WaitResponse(ctx, ComPort, CMD_DYNAMIC_PDO, Cobid, BlockMode, &status, NULL, NULL);
    if (result != 0)
        return result;
    return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemovePDO
//*****************************************************************************
uint16_t CALLBACK I7565CPM_RemovePDO(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t Entry,
                                 uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[3];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    params[2] = Entry;
    return CmdVoid(ctx, ComPort, CMD_REMOVE_PDO, Node, 1, params, 3,
                   PdoRec(ctx, CMD_REMOVE_PDO, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangePDOID
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ChangePDOID(CPM_CTX *ctx, uint8_t ComPort, uint16_t Old_Cobid, uint16_t New_Cobid,
                                   uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[4];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Old_Cobid);
    put_le16(params, 2, New_Cobid);
    // TX без id-байта: {':',5,0x32,LE16(Old),LE16(New)}; запись — по New
    return CmdVoid(ctx, ComPort, CMD_CHANGE_PDO_ID, New_Cobid, 0, params, 4,
                   SdoRec(ctx, CMD_CHANGE_PDO_ID, New_Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetPDOMapInfo
// Ответ: [LE16(PDONo)][RxTx][TxType][LE16(EventTimer)][EntryCnt][map×LE32].
// Запись одна (mark и wait по одному COB-ID); [оригинал] non-block после
// отправки -> CPM_Processing (41), доставка со статусом != 0 -> статус.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetPDOMapInfo(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint16_t *PDONo, uint8_t *RxTx,
                                     uint8_t *Tx_Type, uint16_t *Event_Timer, uint8_t *Entry_Cnt,
                                     uint32_t *Map_Data, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, tx[5], rdata[1100] = {0};   // [оригинал] буфер обнулён (512 Б)
    uint32_t rlen;
    uint16_t result, c;
    REQ_REC *rec;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    rec = SdoRec(ctx, CMD_GET_PDO_MAP_INFO, Cobid);

    if (rec->flag == 1) {
        result = WaitResponse(ctx, ComPort, CMD_GET_PDO_MAP_INFO, Cobid, BlockMode, &status, &rlen, rdata);
        if (result == 0 && status != 0)
            return status;
        if (result == 0 && status == 0)
            goto parse;
        return result;
    }

    tx[0] = FRAME_MARK; tx[1] = 3;
    tx[2] = CMD_GET_PDO_MAP_INFO;
    put_le16(tx, 3, Cobid);
    MarkPending(rec);
    result = ComWrite(ctx, ComPort, 5, tx);
    if (result != 0)
        return result;
    c = CancelRequest(ctx, ComPort, CMD_GET_PDO_MAP_INFO, Cobid);
    if (c != 0)
        return c;
    if (!BlockMode)
        return CPM_Processing;                    // [оригинал] 41
    result = WaitResponse(ctx, ComPort, CMD_GET_PDO_MAP_INFO, Cobid, BlockMode, &status, &rlen, rdata);
    if (result != 0)
        return result;
    if (status != 0)
        return status;
parse:
    *PDONo = get_le16(rdata, 0);
    *RxTx = rdata[2];
    *Tx_Type = rdata[3];
    *Event_Timer = get_le16(rdata, 4);
    *Entry_Cnt = rdata[6];
    memcpy(Map_Data, rdata + 7, *Entry_Cnt * 4);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InstallPDO_List
//*****************************************************************************
uint16_t CALLBACK I7565CPM_InstallPDO_List(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t RxTx,
                                       uint16_t PDO_No, uint8_t Tx_Type, uint16_t Event_Timer,
                                       uint8_t EntryUse, uint32_t *EntryData, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[1032];
    uint16_t i, result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    params[2] = RxTx;
    put_le16(params, 3, PDO_No);
    params[5] = Tx_Type;
    put_le16(params, 6, Event_Timer);
    params[8] = EntryUse;
    for (i = 0; i < EntryUse; i++)
        put_le32(params, 9 + i * 4, EntryData[i]);
    return CmdVoid(ctx, ComPort, CMD_INSTALL_PDO_LIST, Node, 1, params, (uint16_t)(9 + EntryUse * 4),
                   PdoRec(ctx, CMD_INSTALL_PDO_LIST, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemovePDO_List
//*****************************************************************************
uint16_t CALLBACK I7565CPM_RemovePDO_List(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t Entry,
                                      uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[3];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    params[2] = Entry;
    return CmdVoid(ctx, ComPort, CMD_REMOVE_PDO_LIST, Node, 1, params, 3,
                   PdoRec(ctx, CMD_REMOVE_PDO_LIST, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOUseEntry
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOUseEntry(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t Entry, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[2];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    params[0] = Entry;                                // TX: {':',4,0x34,LE16(Cobid),Entry}
    return CmdVoid(ctx, ComPort, CMD_PDO_USE_ENTRY, Cobid, 2, params, 1,
                   SdoRec(ctx, CMD_PDO_USE_ENTRY, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOTxType
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOTxType(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t Tx_Type, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[2];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    params[0] = Tx_Type;                              // TX: {':',4,0x35,LE16(Cobid),TxType}
    return CmdVoid(ctx, ComPort, CMD_PDO_TX_TYPE, Cobid, 2, params, 1,
                   SdoRec(ctx, CMD_PDO_TX_TYPE, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOEventTimer
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOEventTimer(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint16_t Timer, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[3];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Timer);                       // TX: {':',5,0x36,LE16(Cobid),LE16(Timer)}
    return CmdVoid(ctx, ComPort, CMD_PDO_EVENT_TIMER, Cobid, 2, params, 2,
                   SdoRec(ctx, CMD_PDO_EVENT_TIMER, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.03  Function: I7565CPM_PDOInhibitTime
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOInhibitTime(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint16_t Time, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[3];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Time);                        // TX: {':',5,0x3A,LE16(Cobid),LE16(Time)}
    return CmdVoid(ctx, ComPort, CMD_PDO_INHIBIT_TIME, Cobid, 2, params, 2,
                   SdoRec(ctx, CMD_PDO_INHIBIT_TIME, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangeSYNCID
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ChangeSYNCID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[2];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    return CmdVoid(ctx, ComPort, CMD_CHANGE_SYNC_ID, Node, 1, params, 2,
                   PdoRec(ctx, CMD_CHANGE_SYNC_ID, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetSYNC_List
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SetSYNC_List(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[2];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    return CmdVoid(ctx, ComPort, CMD_SET_SYNC_LIST, Node, 1, params, 2,
                   PdoRec(ctx, CMD_SET_SYNC_LIST, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetSYNCID — *Cobid <- LE16(data)
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetSYNCID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t *Cobid, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100];
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    result = CmdData(ctx, ComPort, CMD_GET_SYNC_ID, Node, 1, NULL, 0,
                PdoRec(ctx, CMD_GET_SYNC_ID, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *Cobid = get_le16(rdata, 0);
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SendSYNCMsg
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SendSYNCMsg(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint16_t Timer,
                                   uint32_t Times, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[8];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    put_le16(params, 2, Timer);
    put_le32(params, 4, Times);
    return CmdVoid(ctx, ComPort, CMD_SEND_SYNC_MSG, Cobid, 0, params, 8,
                   SdoRec(ctx, CMD_SEND_SYNC_MSG, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetCyclicSYNCInfo
// Ответ: 5 записей {LE16(Cobid), LE16(Timer), LE32(Times)}; разбор при
// доставке при любом статусе: всегда 5 записей, у кадра-статуса — нули
// (буфер обнулён, в оригинале BYTE rdata[100] = {0}), возвращается байт
// статуса устройства [оригинал 0x180009d26].
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetCyclicSYNCInfo(CPM_CTX *ctx, uint8_t ComPort, uint16_t *Cobid, uint16_t *Timer,
                                         uint32_t *Times, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100] = {0};
    uint32_t rlen;
    uint16_t i, result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    result = CmdData(ctx, ComPort, CMD_GET_CYCLIC_SYNC, 0, 0, NULL, 0,
                PdoRec(ctx, CMD_GET_CYCLIC_SYNC, 0),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0) {
        for (i = 0; i < 5; i++) {
            Cobid[i] = get_le16(rdata, i * 8 + 0);
            Timer[i] = get_le16(rdata, i * 8 + 2);
            Times[i] = get_le32(rdata, i * 8 + 4);
        }
        return status;
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangeEMCYID
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ChangeEMCYID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[2];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    return CmdVoid(ctx, ComPort, CMD_CHANGE_EMCY_ID, Node, 1, params, 2,
                   PdoRec(ctx, CMD_CHANGE_EMCY_ID, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetEMCY_List
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SetEMCY_List(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, params[2];
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    return CmdVoid(ctx, ComPort, CMD_SET_EMCY_LIST, Node, 1, params, 2,
                   PdoRec(ctx, CMD_SET_EMCY_LIST, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetEMCYID — *Cobid <- LE16(data)
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetEMCYID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t *Cobid, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100];
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    result = CmdData(ctx, ComPort, CMD_GET_EMCY_ID, Node, 1, NULL, 0,
                PdoRec(ctx, CMD_GET_EMCY_ID, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *Cobid = get_le16(rdata, 0);
    return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_ReadLastEMCY
// Ответ: [IsNew][EMCY 8 байт]; IsNew == 0xFF — данных нет -> CPM_DataEmpty (15).
// При установленном EMCY ISR *IsNew принудительно = 0 (поведение оригинала
// FUN_18000A560).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ReadLastEMCY(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t *IsNew,
                                    uint8_t *RData, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, status, rdata[1100] = {0}; // [оригинал] буфер обнулён (BYTE rdata[10] = {0})
    uint32_t rlen;
    uint16_t result;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    result = CmdData(ctx, ComPort, CMD_READ_LAST_EMCY, Node, 1, NULL, 0,
                PdoRec(ctx, CMD_READ_LAST_EMCY, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && rdata[0] == 0xFF)
        return CPM_DataEmpty;                     // [оригинал 0x18000a7fc] EMCY нет — 15
    if (result == 0) {
        *IsNew = rdata[0];
        if (ctx->isr[ISR_EMCY] != NULL)
            *IsNew = 0;
        memcpy(RData, rdata + 1, rlen - 1);
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_EDS_Load — см. §10
//*****************************************************************************

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOReadFile
// Читает данные сегментированного SDO-чтения из временного файла
// "%d_%d_%04X_%02X.seg" (slot, Node, Index, SubIndex) в текущем каталоге.
// Чтение ещё идёт -> CPM_Wait (40); файла нет -> CPM_DataEmpty (15);
// Start >= размер файла -> CPM_SegLenErr (22).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SDOReadFile(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Index, uint8_t SubIndex,
                                   uint32_t Start, uint32_t Len, uint32_t *RDLen, uint8_t *RData)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t slot = 0;
    char name[0x32];
    FILE *f;
    long flen;

    if (CheckMaster(ctx, ComPort, NULL) != 0)
        return CPM_MasterNotInit;

    if (PdoRec(ctx, CMD_SDO_READ, Node)->flag == 1)
        return CPM_Wait;                          // 40 — чтение ещё идёт (0x1800017b3)

    sprintf(name, "%d_%d_%04X_%02X.seg", slot, Node, Index, SubIndex);   // слот, не порт (0x1800017d1)
    f = fopen(name, "rb");
    if (!f)
        return CPM_DataEmpty;
    fseek(f, 0, SEEK_END);
    flen = ftell(f);
    if (Start >= (uint32_t)flen) {
        fclose(f);
        return CPM_SegLenErr;                     // 22 (0x180001839)
    }
    if ((uint32_t)flen < Start + Len)
        *RDLen = (uint32_t)flen - Start;
    else
        *RDLen = Len;
    fseek(f, (long)Start, SEEK_SET);
    fread(RData, 1, *RDLen, f);
    fclose(f);
    return CPM_NoError;
}

//=========================================================================//
// §9. ISR И ОЧЕРЕДИ СОБЫТИЙ                                               //
//=========================================================================//

// Установка/снятие ISR. Slave-ISR (SDO/PDO) требуют Node != 0 (slave-режим).

static uint16_t InstallIsr(CPM_CTX *ctx, uint8_t ComPort, int group, CPM_ISR fn, int slaveOnly)
{
    if (CheckMaster(ctx, ComPort, NULL) != 0)
        return CPM_MasterNotInit;
    if (ctx->isr[group] != NULL)
        return CPM_NoError;                       // слот занят — 0 без проверки Node (0x180001abd)
    if (slaveOnly && ctx->nodeId == 0)
        return CPM_NodeErr;
    ctx->isr[group] = fn;
    return CPM_NoError;
}

static uint16_t RemoveIsr(CPM_CTX *ctx, uint8_t ComPort, int group, int slaveOnly)
{
    if (CheckMaster(ctx, ComPort, NULL) != 0)
        return CPM_MasterNotInit;
    if (slaveOnly && ctx->nodeId == 0)
        return CPM_NodeErr;
    ctx->isr[group] = NULL;
    return CPM_NoError;
}

uint16_t CALLBACK I7565CPM_InstallBootUpISR(CPM_CTX *ctx, uint8_t ComPort, void (*BOOTISR)())
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return InstallIsr(ctx, ComPort, ISR_BOOTUP, BOOTISR, 0);
}
uint16_t CALLBACK I7565CPM_RemoveBootUpISR(CPM_CTX *ctx, uint8_t ComPort)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveIsr(ctx, ComPort, ISR_BOOTUP, 0);
}
uint16_t CALLBACK I7565CPM_InstallEMCYISR(CPM_CTX *ctx, uint8_t ComPort, void (*EMCYISR)())
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return InstallIsr(ctx, ComPort, ISR_EMCY, EMCYISR, 0);
}
uint16_t CALLBACK I7565CPM_RemoveEMCYISR(CPM_CTX *ctx, uint8_t ComPort)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveIsr(ctx, ComPort, ISR_EMCY, 0);
}
uint16_t CALLBACK I7565CPM_InstallNMTErrISR(CPM_CTX *ctx, uint8_t ComPort, void (*NMTERRISR)())
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return InstallIsr(ctx, ComPort, ISR_NMTERR, NMTERRISR, 0);
}
uint16_t CALLBACK I7565CPM_RemoveNMTErrISR(CPM_CTX *ctx, uint8_t ComPort)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveIsr(ctx, ComPort, ISR_NMTERR, 0);
}
uint16_t CALLBACK I7565CPM_InstallReadSDOISR(CPM_CTX *ctx, uint8_t ComPort, void (*RSDOISR)())
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return InstallIsr(ctx, ComPort, ISR_READSDO, RSDOISR, 1);
}
uint16_t CALLBACK I7565CPM_RemoveReadSDOISR(CPM_CTX *ctx, uint8_t ComPort)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveIsr(ctx, ComPort, ISR_READSDO, 1);
}
uint16_t CALLBACK I7565CPM_InstallWriteSDOISR(CPM_CTX *ctx, uint8_t ComPort, void (*WSDOISR)())
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return InstallIsr(ctx, ComPort, ISR_WRITESDO, WSDOISR, 1);
}
uint16_t CALLBACK I7565CPM_RemoveWriteSDOISR(CPM_CTX *ctx, uint8_t ComPort)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveIsr(ctx, ComPort, ISR_WRITESDO, 1);
}
uint16_t CALLBACK I7565CPM_InstallRxPDOISR(CPM_CTX *ctx, uint8_t ComPort, void (*RXPDOISR)())
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return InstallIsr(ctx, ComPort, ISR_RXPDO, RXPDOISR, 1);
}
uint16_t CALLBACK I7565CPM_RemoveRxPDOISR(CPM_CTX *ctx, uint8_t ComPort)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveIsr(ctx, ComPort, ISR_RXPDO, 1);
}
uint16_t CALLBACK I7565CPM_InstallRemotePDOISR(CPM_CTX *ctx, uint8_t ComPort, void (*REMOTEPDOISR)())
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return InstallIsr(ctx, ComPort, ISR_REMOTEPDO, REMOTEPDOISR, 1);
}
uint16_t CALLBACK I7565CPM_RemoveRemotePDOISR(CPM_CTX *ctx, uint8_t ComPort)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    return RemoveIsr(ctx, ComPort, ISR_REMOTEPDO, 1);
}

// События (чтение очередей). При отсутствии данных — CPM_DataEmpty (15).
// Элемент снимается с tail ещё до поиска порта (как в оригинале).

static uint16_t PopEventPort(CPM_CTX *ctx, uint8_t *ComPort)
{
    // [рефакторинг] в оригинале запись события несла слот, и PORT_TABLE
    // сканировалась по нему (если порт того слота уже закрыт — CPM_DataEmpty).
    // У контекста одна очередь и один порт: событие всегда принадлежит
    // текущей привязке, возвращаем portNo напрямую.
    *ComPort = ctx->portNo;
    return CPM_NoError;
}

uint16_t CALLBACK I7565CPM_GetBootUpNodeAfterAdd(CPM_CTX *ctx, uint8_t *ComPort, uint8_t *Node)
{
    if (!ctx->qBoot.isEmpty()) {
        QBOOT e = ctx->qBoot.pop();
        *Node = e.node;
        return PopEventPort(ctx, ComPort);
    }
    return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetEMCYData(CPM_CTX *ctx, uint8_t *ComPort, uint8_t *Node, uint8_t *Data)
{
    // [особенность оригинала] FireEvent копирует 9 байт кадра «как есть»,
    // а геттер трактует b[0] как узел и b[1..8] как данные — реальный
    // порядок полей в кадре: [узел][8 байт EMCY].
    if (!ctx->qEmcy.isEmpty()) {
        QEMCY e = ctx->qEmcy.pop();
        *Node = e.b[0];
        memcpy(Data, &e.b[1], 8);
        return PopEventPort(ctx, ComPort);
    }
    return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetNMTError(CPM_CTX *ctx, uint8_t *ComPort, uint8_t *Node, uint8_t *NMTErrMode)
{
    if (!ctx->qNmt.isEmpty()) {
        QNMT e = ctx->qNmt.pop();
        *Node = e.node;
        *NMTErrMode = e.mode;
        return PopEventPort(ctx, ComPort);
    }
    return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetMasterReadSDOEvent(CPM_CTX *ctx, uint8_t *ComPort, uint16_t *Index, uint8_t *SubIndex)
{
    if (!ctx->qRsdo.isEmpty()) {
        QRSDO e = ctx->qRsdo.pop();
        *Index = e.index;
        *SubIndex = e.sub;
        return PopEventPort(ctx, ComPort);
    }
    return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetMasterWriteSDOEvent(CPM_CTX *ctx, uint8_t *ComPort, uint16_t *Index, uint8_t *SubIndex,
                                              uint8_t *WLen, uint8_t *WData)
{
    // [особенность оригинала] геттер читает индекс/сабиндекс со смещения 1:
    // d[0] пропускается, idx = d[1..2], sub = d[3], данные = d[4..]
    if (!ctx->qWsdo.isEmpty()) {
        QWSDO e = ctx->qWsdo.pop();
        *WLen = (uint8_t)(e.len - 4);
        *Index = get_le16(e.d, 1);
        *SubIndex = e.d[3];
        memcpy(WData, e.d + 4, *WLen);
        return PopEventPort(ctx, ComPort);
    }
    return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetMasterRemotePDOEvent(CPM_CTX *ctx, uint8_t *ComPort, uint16_t *CobId)
{
    if (!ctx->qRpdo.isEmpty()) {
        QRPDO e = ctx->qRpdo.pop();
        *CobId = e.cobid;
        return PopEventPort(ctx, ComPort);
    }
    return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetMasterRxPDOEvent(CPM_CTX *ctx, uint8_t *ComPort, uint16_t *CobId,
                                           uint8_t *WLen, uint8_t *WData)
{
    if (!ctx->qXpdo.isEmpty()) {
        QXPDO e = ctx->qXpdo.pop();
        *CobId = e.cobid;
        *WLen = e.len;
        memcpy(WData, e.d, *WLen);
        return PopEventPort(ctx, ComPort);
    }
    return CPM_DataEmpty;
}

//*****************************************************************************
// Ответы slave-режима мастера (Node > 0). Дождаться подтверждения устройства
// через записи событий 0x41/0x42.
//*****************************************************************************

uint16_t CALLBACK I7565CPM_ResponseMasterSDO(CPM_CTX *ctx, uint8_t ComPort, uint8_t ResType, uint16_t Index,
                                         uint8_t SubIndex, uint8_t Len, uint8_t *Data)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, tx[11];
    EVT_REC *evt;
    uint16_t result, c;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;
    if (ResType == 0 && (Len < 1 || Len > 4))
        return CPM_DataLenErr;                    // [оригинал] 36

    tx[0] = FRAME_MARK; tx[1] = 9; tx[2] = CMD_RESP_MASTER_SDO;
    if (ResType == 0)
        tx[3] = (uint8_t)(0x43 | ((4 - Len) << 2));  // Len 1..4 => 0x4F/0x4B/0x47/0x43
    else
        tx[3] = 0x60;                             // write-response
    put_le16(tx, 4, Index);
    tx[6] = SubIndex;
    memcpy(tx + 7, Data, Len);

    evt = &ctx->evt[1];                     // запись события 0x41
    evt->flag = 1;
    evt->t0 = GetTickCount();
    result = ComWrite(ctx, ComPort, 11, tx);
    if (result != 0)
        return result;
    c = CancelRequest(ctx, ComPort, CMD_RESP_MASTER_SDO, 0);
    if (c != 0)
        return c;
    return WaitAck(ctx, ComPort, CMD_RESP_MASTER_SDO);
}

uint16_t CALLBACK I7565CPM_ResponseMasterPDO(CPM_CTX *ctx, uint8_t ComPort, uint16_t CobId, uint8_t Len, uint8_t *Data)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    uint8_t node, tx[14];
    EVT_REC *evt;
    uint16_t result, c;

    if ((result = CheckMaster(ctx, ComPort, &node)) != 0)
        return result;

    tx[0] = FRAME_MARK;
    tx[1] = (uint8_t)(Len + 4);
    tx[2] = CMD_RESP_MASTER_PDO;
    put_le16(tx, 3, CobId);
    tx[5] = Len;
    memcpy(tx + 6, Data, Len);

    evt = &ctx->evt[2];                     // запись события 0x42
    evt->flag = 1;
    evt->t0 = GetTickCount();
    result = ComWrite(ctx, ComPort, (uint16_t)(Len + 6), tx);
    if (result != 0)
        return result;
    c = CancelRequest(ctx, ComPort, CMD_RESP_MASTER_PDO, 0);
    if (c != 0)
        return c;
    return WaitAck(ctx, ComPort, CMD_RESP_MASTER_PDO);
}

//=========================================================================//
// §10. EDS-КОНФИГУРАТОР                                                   //
//=========================================================================//

// Загружает EDS-файл и в фоне (или в текущем потоке при BlockMode=1)
// настраивает узел: AddNode -> [1005] SYNC -> [1014] EMCY -> RPDO 0x1400+i
// -> TPDO 0x1800+i. Код в g_syncStatus: 0=ok, 0x28=выполняется,
// 0x32=файл не прочитан, 0x33=нет секции [1000].
// BlockMode=0 — как остальные неблокирующие вызовы: запуск потока ->
// CPM_Processing (41), пока выполняется -> CPM_Wait (40), затем итог
// из g_syncStatus (0 либо код ошибки). Утилита CPMUtility опрашивает
// именно эти коды (40/41 -> повтор по таймеру), см. docs/utility_scenarios.md.
uint16_t CALLBACK I7565CPM_EDS_Load(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, char *FilePath,
                                uint16_t DelayTime, uint16_t ResTimeout, uint8_t BlockMode)
{
    if (ctx->portNo != ComPort) return CPM_MasterNotInit;
    EDS_PARAM *edsParam;
    size_t n;

    if (CheckMaster(ctx, ComPort, NULL) != 0)
        return CPM_MasterNotInit;

    edsParam = &ctx->edsParam;
    if (((char *)FilePath)[0] == '\0' || ((char *)FilePath)[1] == '\0') {
        // широкая строка — преобразовать (оригинал wcstombs_s; её результат
        // не проверяется — 0x18000b946: файл просто не найдётся, статус 0x32)
        wcstombs_s(&n, edsParam->path, 0x100, (const wchar_t *)FilePath, _TRUNCATE);
    } else {
        memcpy(edsParam->path, FilePath, strlen(FilePath));   // как в оригинале: без NUL
    }
    edsParam->node = Node;
    edsParam->delay = DelayTime;
    edsParam->timeout = ResTimeout;

    if (!BlockMode) {
        // [asm 0xba31] статус читается ДО KillSyncThread; '(' -> CPM_Wait (40)
        uint16_t saved = ctx->syncStatus;
        if (saved != 0) {
            if (saved == DEV_PROCESSING)
                return CPM_Wait;                  // 40 — уже выполняется (async)
            KillSyncThread(ctx, ComPort);
            return saved;
        }
        if (ctx->syncThread == 0) {
            ctx->syncStatus = DEV_PROCESSING;
            ctx->syncThread = CreateThread(NULL, 0, EdsThreadProc,
                                              ctx, 0, NULL);      // [рефакторинг] ctx вместо &PORT_ENTRY
            return CPM_Processing;                // [asm 0xba77] mov eax,0x29 — запущено
        }
    } else {
        uint16_t saved = ctx->syncStatus;
        if (saved == DEV_PROCESSING) {
            while (ctx->syncStatus == DEV_PROCESSING)
                Sleep(1);
            saved = ctx->syncStatus;           // перечитать итог конфигурации
            KillSyncThread(ctx, ComPort);
            return saved;
        }
        if (saved != 0) {
            // [оригинал] «липкий» статус: 50/51… держится до следующего запуска
            KillSyncThread(ctx, ComPort);
            return saved;
        }
        if (ctx->syncThread == 0) {
            ConfigureFromEDS(ctx, ComPort);
            // [asm 0xba26] block-путь возвращает g_syncStatus после конфигурации
            return ctx->syncStatus;
        }
    }
    KillSyncThread(ctx, ComPort);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_EDS_Load helpers
//*****************************************************************************

typedef struct {
    char   path[0x100];
    char  *data;      // содержимое файла
    uint32_t  size;
    uint32_t  nodeId;    // node-id для подстановки $NODEID
} EDS_FILE;

static void EdsInit(EDS_FILE *evt, const char *path)
{
    memset(evt->path, 0, 0x100);
    strcpy(evt->path, path);                        // оригинал без ограничения длины
    evt->size = 0;
}

static void EdsLoadFile(EDS_FILE *evt)
{
    FILE *f;
    char tmp[1000];
    size_t n;
    uint32_t total = 0;

    evt->data = NULL;
    evt->size = 0;
    if (fopen_s(&f, evt->path, "r") != 0)
        return;
    while (!feof(f)) {
        n = fread(tmp, 1, 1000, f);
        if (ferror(f)) { fclose(f); return; }
        total += (uint32_t)n;
    }
    evt->size = total;
    fseek(f, 0, SEEK_SET);
    evt->data = (char *)malloc(total);
    if (evt->data) {
        fread(evt->data, 1, total, f);
        fclose(f);
    }
}

// Поиск значения ключа в секции EDS. Возвращает длину значения (0 = не найдено).
static uint16_t EdsGetValue(EDS_FILE *evt, const char *section, const char *key, char *out)
{
    char *pSec, *pKey, *pBr, *pEq, *pNl, *p;
    size_t lSec = strlen(section), lKey = strlen(key);
    uint16_t n;

    pSec = strstr(evt->data, section);
    if (!pSec) return 0;
    pBr = strstr(pSec + lSec, "[");
    pKey = strstr(pSec + lSec, key);
    if (!pKey) return 0;
    if (!pBr && pKey) return 0;
    pEq = strstr(pKey + lKey, "=");
    if (!pEq) return 0;
    p = pEq + 1;
    pNl = strstr(p, "\n");
    if (!pNl) return 0;
    while (p < pNl && *p == ' ') p++;
    n = (uint16_t)(pNl - p);
    memcpy(out, p, n);
    out[n] = 0;
    return n;
}

// Разбор значения с поддержкой "$NODEID+0x600" / "$nodeid+600" / "$NodeID +
// 0x200" (регистр каждого символа не важен) / "0x600+$NODEID" (число до '+') /
// "0x1A" / "42".
// Возврат оригинала (FUN_1800024c0): 0 — значение разобрано, *out записано;
// 0x33 — '$' стоит не перед словом NODEID, либо '$NODEID' найден (node != 0),
// а '+' в строке нет — тогда *out не меняется. Не числовая строка ошибкой
// не считается (strtoul даёт 0).
static uint16_t EdsParseValue(EDS_FILE *evt, const char *s, uint32_t *out)
{
    static const char up[6] = { 'N', 'O', 'D', 'E', 'I', 'D' };
    static const char lo[6] = { 'n', 'o', 'd', 'e', 'i', 'd' };
    char buf[32] = {0};
    const char *p = s;
    uint8_t add = 0;
    size_t i, k, from, n = strlen(s);

    for (i = 0; i < n; i++) {
        if (s[i] != '$')
            continue;
        for (k = 0; k < 6; k++) {                 // посимвольно, регистр не важен
            if (s[i + 1 + k] != up[k] && s[i + 1 + k] != lo[k])
                return 0x33;                      // '$' не перед NODEID (0x1800025be)
        }
        add = (uint8_t)evt->nodeId;
        break;
    }
    if (add) {
        p = NULL;
        for (i = 0; i < n; i++) {
            if (s[i] == '+') {
                p = s + i + 1;
                while (*p == ' ') p++;
                break;
            }
        }
        if (!p)
            return 0x33;                          // '$NODEID' без '+' — *out не меняется (0x1800025be)
    }
    if (*p == '$') {                              // "<число>+$NODEID": число стоит до '+'
        from = (s[0] == '0' && s[1] == 'x') ? 2 : 0;
        for (i = from; i < n && s[i] != ' ' && s[i] != '+'; i++)
            ;
        if (i - from >= sizeof(buf))
            return 0x33;
        memcpy(buf, s + from, i - from);
        *out = strtoul(buf, NULL, from ? 16 : 10) + add;
        return 0;
    }
    *out = strtoul((p[0] == '0' && p[1] == 'x') ? p + 2 : p, NULL,
                   (p[0] == '0' && p[1] == 'x') ? 16 : 10) + add;
    return 0;
}

// Установка одного PDO из EDS-секций: параметры связи — [base+i]
// (COB-ID sub1, transmission type sub2, (TPDO) event timer sub5),
// а MAPPING — из ПАРНОЙ секции [base+0x200+i] ([1600+i]/[1A00+i]):
// число записей из её sub0, значения из её sub1..N.
// Возврат: 1 — секции [base+i sub1] нет: список PDO закончился (оригинал
// 0x18000aecc / 0x18000b31e), 0 — PDO установлен либо пропущен.
static int EdsInstallPdo(CPM_CTX *ctx, uint8_t port, uint8_t node, uint16_t baseIdx, uint16_t pdoNo,
                         uint8_t rxTx, EDS_FILE *eds)
{
    char sec[20], valueBuf[100] = {0};        // [оригинал] обнулённый буфер 100 Б
    uint16_t mapIdx = baseIdx + 0x200;
    uint32_t cobid = 0, txType = 0xFF, evTimer = 0, cnt, map[8];
    uint16_t j;

    sprintf(sec, "[%04Xsub1]", baseIdx);
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0)
        return 1;                             // конец списка PDO
    if (EdsParseValue(eds, valueBuf, &cobid) != 0)
        return 0;                             // 0x18000af17: значение не разобрано — PDO пропускается
    memset(map, 0, sizeof(map));
    if (cobid >= 0x800 || cobid == 0)
        return 0;

    sprintf(sec, "[%04Xsub2]", baseIdx);
    txType = 0xFF;
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) != 0)
        if (EdsParseValue(eds, valueBuf, &txType) != 0)
            txType = 0xFF;                     // 0x18000afa1: не разобрано — 0xFF

    evTimer = 0;
    if (rxTx == 1) {                          // TPDO: event timer в sub5
        sprintf(sec, "[%04Xsub5]", baseIdx);
        if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) != 0)
            if (EdsParseValue(eds, valueBuf, &evTimer) != 0)
                evTimer = 0;                  // 0x18000b47b: не разобрано — 0
    }

    sprintf(sec, "[%04Xsub0]", mapIdx);
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0 ||
        EdsParseValue(eds, valueBuf, &cnt) != 0 || cnt == 0 || cnt >= 9) {
        I7565CPM_InstallPDO_List(ctx, port, node, (uint16_t)cobid, rxTx, pdoNo,
                                 (uint8_t)txType, (uint16_t)evTimer, 0, map, 1);
        return 0;
    }
    for (j = 1; j <= cnt; j++) {
        sprintf(sec, "[%04Xsub%d]", mapIdx, j);
        if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0 ||
            EdsParseValue(eds, valueBuf, &map[j - 1]) != 0) {
            I7565CPM_InstallPDO_List(ctx, port, node, (uint16_t)cobid, rxTx, pdoNo,
                                     (uint8_t)txType, (uint16_t)evTimer,
                                     (uint8_t)(j - 1), map, 1);
            return 0;
        }
    }
    I7565CPM_InstallPDO_List(ctx, port, node, (uint16_t)cobid, rxTx, pdoNo,
                             (uint8_t)txType, (uint16_t)evTimer, (uint8_t)cnt, map, 1);
    return 0;
}

// Фоновая настройка по EDS-файлу (оригинал FUN_18000ABE0 / 18000B7A0 / B800)
static uint16_t ConfigureFromEDS(CPM_CTX *ctx, uint8_t port)
{
    EDS_PARAM *edsParam = &ctx->edsParam;
    EDS_FILE eds;
    char valueBuf[100] = {0};                   // [оригинал] обнулённый буфер 100 Б
    uint16_t i;
    uint16_t result;

    memset(&eds, 0, sizeof(eds));
    eds.nodeId = edsParam->node;
    EdsInit(&eds, edsParam->path);
    EdsLoadFile(&eds);
    if (eds.size == 0 || eds.data == NULL) { ctx->syncStatus = 0x32; return 0x32; }

    result = I7565CPM_AddNode(ctx, port, edsParam->node, 2, edsParam->delay, edsParam->timeout, 1);
    if (result != 0) { ctx->syncStatus = (uint16_t)result; return result; }

    if (EdsGetValue(&eds, "[1000]", "DefaultValue", valueBuf) == 0) {
        ctx->syncStatus = 0x33;
        return 0x33;
    }

    I7565CPM_NMTChangeState(ctx, port, edsParam->node, 1, 1);   // запустить узел

    // [1005] SYNC COB-ID — обязательна; значение не разобрано -> 0x33, стоп
    if (EdsGetValue(&eds, "[1005]", "DefaultValue", valueBuf) != 0) {
        uint32_t val = 0;
        if (EdsParseValue(&eds, valueBuf, &val) != 0) { ctx->syncStatus = 0x33; return 0x33; }   // 0x18000ad73
        result = I7565CPM_SetSYNC_List(ctx, port, edsParam->node, (uint16_t)val, 1);
        if (result != 0) { ctx->syncStatus = result; return result; }
    }

    // [1014] EMCY COB-ID — необязательна, значение 1..0x7FF
    if (EdsGetValue(&eds, "[1014]", "DefaultValue", valueBuf) != 0) {
        uint32_t val = 0;
        if (EdsParseValue(&eds, valueBuf, &val) != 0) { ctx->syncStatus = 0x33; return 0x33; }   // 0x18000add9
        if (val <= 0x7FF && val != 0) {
            result = I7565CPM_SetEMCY_List(ctx, port, edsParam->node, (uint16_t)val, 1);
            if (result != 0) { ctx->syncStatus = result; return result; }
        }
    }

    for (i = 0; i < 0x200; i++)                   // RPDO: [1400+i]; первая отсутствующая [sub1] — конец списка
        if (EdsInstallPdo(ctx, port, edsParam->node, 0x1400 + i, (uint16_t)(i + 1), 0, &eds))
            break;
    for (i = 0; i < 0x200; i++)                   // TPDO: [1800+i] — то же
        if (EdsInstallPdo(ctx, port, edsParam->node, 0x1800 + i, (uint16_t)(i + 1), 1, &eds))
            break;

    free(eds.data);                               // (в оригинале утечка — данные не освобождались)
    ctx->syncStatus = 0;
    return CPM_NoError;
}

// поток настройки по EDS (оригинал FUN_18000B7A0)
static DWORD WINAPI EdsThreadProc(LPVOID param)     // DWORD обязателен: сигнатура LPTHREAD_START_ROUTINE
{
    CPM_CTX *ctx = (CPM_CTX *)param;              // [рефакторинг] контекст вместо &PORT_ENTRY
    ConfigureFromEDS(ctx, ctx->portNo);
    return 0;
}

//=========================================================================//
// §11. DLLMAIN                                                            //
//=========================================================================//

// Оригинал: CI7565CPMApp::CI7565CPMApp -> timeBeginPeriod(1) + инициализация
// глобальных структур (FUN_180001010). [рефакторинг] глобальных структур нет:
// состояние живет в контекстах (I7565CPM_CreateContext), DLL остаётся только
// таймер высокого разрешения.
BOOL WINAPI DllMain(HINSTANCE hInstDLL, uint32_t reason, LPVOID reserved)
{
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hInstDLL);
        timeBeginPeriod(1);
        break;
    case DLL_PROCESS_DETACH:
        if (reserved == NULL) {
            timeEndPeriod(1);
        }
        break;
    }
    return TRUE;
}

//*****************************************************************************
// [рефакторинг] Управление контекстами: один контекст = один открытый порт.
//*****************************************************************************

uint16_t CALLBACK I7565CPM_CreateContext(CPM_CTX **Ctx)
{
    if (Ctx == NULL)
        return CPM_ComPortErr;                    // 3 — неверный аргумент
    *Ctx = CtxCreate();
    return (*Ctx != NULL) ? CPM_NoError : CPM_OpenComErr;   // 2 — не хватило памяти
}

uint16_t CALLBACK I7565CPM_DestroyContext(CPM_CTX *Ctx)
{
    CtxDestroy(Ctx);
    return CPM_NoError;
}
