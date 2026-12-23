// harness.cpp — дифференциальный тестовый каркас I7565CPM.dll
//
// 1) Загружает тестируемую DLL (LoadLibrary), строит таблицу экспортов.
// 2) Патчит IAT DLL: CreateFileA/ReadFile/WriteFile/CloseHandle/
//    SetCommState/GetCommState/SetCommTimeouts — COM-порт подменяется
//    виртуальным устройством (мок прошивки I-7565-CPM). Остальные вызовы
//    (файлы .seg, EDS, Sleep, CreateThread...) идут в реальный API.
//    GetTickCount — тоже через IAT: вне TestTickSet прозрачен, внутри —
//    виртуальные тики (сценарии у переполнения uint32-счётчика).
// 3) Мок реализует документированный протокол (см. ../docs/protocol.md):
//    рукопожатие "$00M\0" -> "!007565CPM", кадры ':'/LEN, статус-ответы,
//    ответы-данные, сегментный SDO, события класса 0x40.
// 4) Ведёт два лога: api.log (вызовы/результаты) и dev.log (кадры шины).
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <vector>
#include "harness.h"
#include "ctx_adapter.h"  // [рефакторинг] адаптер старых сигнатур к ctx-API

//=========================================================================//
// Логи
//=========================================================================//

static FILE *g_apiLogF = NULL;
static FILE *g_devLogF = NULL;

void ApiLog(const char *fmt, ...) {
  va_list ap;
  if (!g_apiLogF)
    return;
  va_start(ap, fmt);
  vfprintf(g_apiLogF, fmt, ap);
  va_end(ap);
  fputc('\n', g_apiLogF);
  fflush(g_apiLogF);
}

// Буфер — потоковый: RX-поток DLL логирует свои кадры (keep-alive, запрос
// следующего сегмента) через ту же HexStr параллельно с основным потоком.
// Общий статический буфер давал гонку — в чужих строках лога оказывались
// обрывки «3a 01 40». Внутри одного потока буфер по-прежнему один: второй
// вызов HexStr до использования первого затирает результат.
#ifdef _MSC_VER
#define HARNESS_THREAD_LOCAL __declspec(thread)
#else
#define HARNESS_THREAD_LOCAL __thread
#endif

char *HexStr(const BYTE *p, int n) {
  static HARNESS_THREAD_LOCAL char buf[16384];
  int i, k = 0;
  if (n > 5000)
    n = 5000;  // 5000*3 < размер буфера
  for (i = 0; i < n; i++) {
    k += sprintf(buf + k, "%s%02x", i ? " " : "", p[i]);
  }
  buf[k] = 0;
  return buf;
}

void DummyISR(void) {
}

//=========================================================================//
// Виртуальное устройство
//=========================================================================//

MockCfg g_cfg;
Api g_api;

BYTE g_com = 1;
BYTE g_baud = 3;
BYTE g_node = 0;
bool g_realMode = false;

#define FAKE_HI 0x00005A5AULL  // старшие 32 бита фейкового хэндла

static CRITICAL_SECTION g_devCs;
static HANDLE g_devEv = NULL;     // сигнален, когда есть байты на чтение
static std::vector<BYTE> g_out;   // буфер «устройство -> DLL»
static std::vector<BYTE> g_pend;  // накопитель разбора кадров «DLL -> устройство»
static bool g_comOpen = false;

// состояние мока прошивки
static BYTE g_masterNode = 0;
static std::vector<std::vector<BYTE> > g_events;  // очередь событий к триггеру
static BYTE g_lastReq[256][16];                   // последний запрос по классам
static BYTE g_lastReqLen[256];
static bool g_followup[256];      // после '(' выслать данные
static int g_holdPending = 0;     // запрос holdCls отправлен, ждём его отмену
static int g_releasePending = 0;  // триггер releaseCls отвечен, ждём его отмену
// сегментное SDO-чтение
static bool g_segActive = false;
static DWORD g_segTotal = 0, g_segSent = 0;
static BYTE g_segHdr[5];  // node, ih, il, sub + флаг начала

static void PutByte(BYTE b) {
  g_out.push_back(b);
  SetEvent(g_devEv);
}

// зафиксировать кадр в dev.log и отдать DLL. frame = [3A][len][payload...]
static void DevSendPayload(const BYTE *payload, WORD len) {
  BYTE hdr[2];
  WORD i;
  hdr[0] = 0x3A;
  hdr[1] = (BYTE)len;
  EnterCriticalSection(&g_devCs);
  fprintf(g_devLogF, "< ");
  fprintf(g_devLogF, "%s", HexStr(hdr, 2));
  fprintf(g_devLogF, " %s\n", HexStr(payload, len));
  fflush(g_devLogF);  // [verify] кадр в логе сразу: при падении процесса не теряется
  PutByte(0x3A);
  PutByte((BYTE)len);
  for (i = 0; i < len; i++)
    PutByte(payload[i]);
  LeaveCriticalSection(&g_devCs);
}

// сырой байтовый обмен (рукопожатие)
static void DevSendRaw(const BYTE *data, WORD len) {
  EnterCriticalSection(&g_devCs);
  fprintf(g_devLogF, "< raw %s\n", HexStr(data, len));
  fflush(g_devLogF);
  WORD i;
  for (i = 0; i < len; i++)
    PutByte(data[i]);
  LeaveCriticalSection(&g_devCs);
}

static void DevLogRx(const BYTE *payload, WORD len) {
  BYTE hdr[2];
  hdr[0] = 0x3A;
  hdr[1] = (BYTE)len;
  fprintf(g_devLogF, "> ");
  fprintf(g_devLogF, "%s", HexStr(hdr, 2));
  fprintf(g_devLogF, " %s\n", HexStr(payload, len));
  fflush(g_devLogF);
}

//-------------------------------------------------------------------------//
// Формирование ответов мока
//-------------------------------------------------------------------------//

// статус-кадр PDO-класса (LEN=4): {cls|0x80, id, x, status}
static void SendStatus4(BYTE cls, BYTE id, BYTE status) {
  BYTE p[4];
  p[0] = (BYTE)(cls | 0x80);
  p[1] = id;
  p[2] = 0x00;
  p[3] = status;
  DevSendPayload(p, 4);
}

// статус-кадр SDO-канала (LEN=5): {cls|0x80, cobLo, cobHi, x, status}
static void SendStatus5(BYTE cls, BYTE cobLo, BYTE cobHi, BYTE status) {
  BYTE p[5];
  p[0] = (BYTE)(cls | 0x80);
  p[1] = cobLo;
  p[2] = cobHi;
  p[3] = 0x00;
  p[4] = status;
  DevSendPayload(p, 5);
}

// кадр данных: {cls, id, x, данные...}
static void SendDataV(const BYTE *p, WORD len) {
  DevSendPayload(p, len);
}

static void put_le16(BYTE *p, int off, WORD v) {
  p[off] = (BYTE)v;
  p[off + 1] = (BYTE)(v >> 8);
}
static void put_le32(BYTE *p, int off, DWORD v) {
  p[off] = (BYTE)v;
  p[off + 1] = (BYTE)(v >> 8);
  p[off + 2] = (BYTE)(v >> 16);
  p[off + 3] = (BYTE)(v >> 24);
}

// COB-ID из списка g_cfg.pdoCob — для него GetPDOLastData отдаёт данные
static bool HasPdoData(WORD cob) {
  int i;
  for (i = 0; i < 8 && g_cfg.pdoCob[i]; i++)
    if (g_cfg.pdoCob[i] == cob)
      return true;
  return false;
}

// сегмент 0x10: [10][node][x]['A'|0][ih][il][sub][LE32 total][chunk...]
static void SendSegChunk(BYTE firstMarker) {
  BYTE p[11 + 256];
  DWORD chunk, i;
  chunk = g_segTotal - g_segSent;
  if (chunk > 240)
    chunk = 240;
  p[0] = 0x10;
  p[1] = g_segHdr[0];
  p[2] = 0xFF;
  p[3] = firstMarker;  // 'A' = первый, 0 = последующий
  p[4] = g_segHdr[1];
  p[5] = g_segHdr[2];
  p[6] = g_segHdr[3];
  put_le32(p, 7, g_segTotal);
  for (i = 0; i < chunk; i++)
    p[11 + i] = (BYTE)(7 * (g_segSent + i) + 13);
  DevSendPayload(p, (WORD)(11 + chunk));
  g_segSent += chunk;
  if (g_segSent >= g_segTotal)
    g_segActive = false;
}

// ответы-данные по классам (payload p, длина n)
static void RespondData(BYTE cls, const BYTE *p, WORD n) {
  (void)n;  // форма ответа фиксирована, длина запроса не важна
  BYTE q[520];
  int i, k;
  switch (cls) {
    case 0x02:
      SendStatus4(0x02, p[1], 0x00);
      break;  // InitMaster
    case 0x05:
      q[0] = 0x05;
      q[1] = 0x00;
      q[2] = 0x00;
      q[3] = 0x01;
      q[4] = 0x02;  // fw 2.01 (TX без id)
      SendDataV(q, 5);
      break;
    case 0x06:
      SendStatus4(0x06, 0x00, 0x00);
      break;  // TX без id
    case 0x07:
      q[0] = 0x07;
      q[1] = 0x00;
      q[2] = 0x00;
      q[3] = 0x00;
      SendDataV(q, 4);
      break;
    case 0x08:
    case 0x09:  // битовая карта узлов (5, 10)
      q[0] = cls;
      q[1] = 0x00;
      q[2] = 0x00;
      q[3] = 0x10;
      q[4] = 0x02;
      memset(q + 5, 0, 14);
      SendDataV(q, 19);
      break;
    case 0x0A:
      SendStatus4(0x0A, p[1], 0x00);
      break;
    case 0x0B:
    case 0x0C:
    case 0x0D:
    case 0x0E:
    case 0x12:
    case 0x13:
    case 0x14:
    case 0x17:
    case 0x18:
    case 0x1C:
    case 0x1D:
    case 0x1E:
    case 0x1F:
    case 0x29:
    case 0x2A:
      SendStatus4(cls, p[1], 0x00);
      break;
    case 0x0F:
      q[0] = 0x0F;
      q[1] = p[1];
      q[2] = 0x00;
      q[3] = (BYTE)(p[1] == 99 ? 127 : 5);
      SendDataV(q, 4);
      break;
    case 0x10: {                              // SDO read
      WORD idx = (WORD)(p[2] | (p[3] << 8));  // в команде little-endian
      BYTE node = p[1], ih = p[3], il = p[2], sub = p[4];
      if (idx == 0x2100) {  // сегментированный (3000 Б)
        g_segActive = true;
        g_segTotal = 3000;
        g_segSent = 0;
        g_segHdr[0] = node;
        g_segHdr[1] = ih;
        g_segHdr[2] = il;
        g_segHdr[3] = sub;
        SendSegChunk('A');
      } else if (idx == 0x2000) {  // SDO abort
        q[0] = 0x10;
        q[1] = node;
        q[2] = 0x80;
        q[3] = 0x80;
        q[4] = ih;
        q[5] = il;
        q[6] = sub;
        put_le32(q, 7, 0x06090000);
        SendDataV(q, 11);
      } else {
        BYTE flen = (idx == 0x1017) ? 1 : 4;  // expedited
        q[0] = 0x10;
        q[1] = node;
        q[2] = 0xFF;
        q[3] = (BYTE)(flen == 1 ? 0x4B : 0x43);
        q[4] = ih;
        q[5] = il;
        q[6] = sub;
        if (flen == 1) {
          q[7] = 0x64;
          SendDataV(q, 8);
        } else {
          static const BYTE d4[4] = {0x11, 0x22, 0x33, 0x44};
          memcpy(q + 7, d4, 4);
          SendDataV(q, 11);
        }
      }
      break;
    }
    case 0x11:  // SDO write ack (экспед.)
      q[0] = 0x11;
      q[1] = p[1];
      q[2] = 0xFF;
      q[4] = p[3];
      q[5] = p[2];
      q[6] = p[4];
      // [verify] варианты ответа на SDO-запись (g_cfg.sdoWriteMode)
      switch (g_cfg.sdoWriteMode) {
        default:
        case 0:  // штатный ack: {11,node,FF,60,ih,il,sub} -> rlen = 4
          q[3] = 0x60;
          SendDataV(q, 7);
          break;
        case 1:  // ack + 4 байта данных -> rlen = 8
          q[3] = 0x60;
          memcpy(q + 7, "\xD0\xD1\xD2\xD3", 4);
          SendDataV(q, 11);
          break;
        case 2:  // SDO abort: флаг 0x80 + код
          q[3] = 0x80;
          memcpy(q + 7, "\x02\x00\x09\x06", 4);
          SendDataV(q, 11);
          break;
        case 3:  // флаг 0x81 (бит 7)
          q[3] = 0x81;
          memcpy(q + 7, "\x11\x22\x33\x44", 4);
          SendDataV(q, 11);
          break;
        case 4:  // флаг 0xFF (бит 7)
          q[3] = 0xFF;
          memcpy(q + 7, "\x55\x66\x77\x88", 4);
          SendDataV(q, 11);
          break;
        case 5:  // флаг 0x7F (бита 7 нет) + 4 байта данных
          q[3] = 0x7F;
          memcpy(q + 7, "\x99\xAA\xBB\xCC", 4);
          SendDataV(q, 11);
          break;
        case 6:  // кадр-статус с кодом 0x05
          SendStatus4(0x11, p[1], 0x05);
          break;
        case 7:  // кадр-статус с кодом 0 -> rlen = 0
          SendStatus4(0x11, p[1], 0x00);
          break;
        case 8:  // {11,node,FF}         -> rlen = 0 (путь кадра-данных)
          SendDataV(q, 3);
          break;
        case 9:  // rlen = 1
          q[3] = 0x60;
          SendDataV(q, 4);
          break;
        case 10:  // rlen = 2
          q[3] = 0x60;
          q[4] = p[3];
          SendDataV(q, 5);
          break;
        case 11:  // rlen = 3
          q[3] = 0x60;
          SendDataV(q, 6);
          break;
        case 12:  // длинный ответ: LEN=100 -> rlen = 97
        case 13:  // максимально длинный: LEN=255 -> rlen = 252
        {
          WORD n = (g_cfg.sdoWriteMode == 12) ? 100 : 255;
          for (i = 3; i < (int)n; i++)
            q[i] = (BYTE)(i * 5 + 1);
          SendDataV(q, n);
          break;
        }
        case 14:  // ответ на чужой узел — записи не соответствует
          q[3] = 0x60;
          q[1] = (BYTE)(p[1] + 1);
          SendDataV(q, 7);
          break;
      }
      break;
    case 0x15:
      q[0] = 0x15;
      q[1] = p[1];
      q[2] = 0x00;  // 3 COB-ID
      put_le16(q, 3, 0x185);
      put_le16(q, 5, 0x285);
      put_le16(q, 7, 0x385);
      SendDataV(q, 9);
      break;
    case 0x16:
      q[0] = 0x16;
      q[1] = p[1];
      q[2] = 0x00;  // 2 COB-ID
      put_le16(q, 3, 0x1C5);
      put_le16(q, 5, 0x2C5);
      SendDataV(q, 7);
      break;
    case 0x19:
      q[0] = 0x19;
      q[1] = p[1];
      q[2] = 0x00;
      put_le16(q, 3, 0x80);
      SendDataV(q, 5);
      break;
    case 0x1A:
      q[0] = 0x1A;
      q[1] = p[1];
      q[2] = 0x00;
      put_le16(q, 3, 0x91);
      SendDataV(q, 5);
      break;
    case 0x1B:
      q[0] = 0x1B;
      q[1] = p[1];
      q[2] = 0x00;
      q[3] = 0x01;  // EMCY: isNew + 8 Б
      for (i = 0; i < 8; i++)
        q[4 + i] = (BYTE)(i + 1);
      SendDataV(q, 12);
      break;
    case 0x23:
      SendStatus4(0x23, 0x00, 0x00);
      break;    // запись [23][0]
    case 0x20:  // 5 записей SYNC
      q[0] = 0x20;
      q[1] = 0x00;
      q[2] = 0x00;
      k = 3;
      for (i = 0; i < 5; i++) {
        WORD cob = (i == 0) ? 0x80 : (i == 1) ? 0x81 : 0;
        WORD tmo = (i == 0) ? 100 : (i == 1) ? 200 : 0;
        DWORD tm = (i == 0) ? 5 : 0;
        put_le16(q, k, cob);
        put_le16(q, k + 2, tmo);
        put_le32(q, k + 4, tm);
        k += 8;
      }
      SendDataV(q, (WORD)k);
      break;
    case 0x24: {  // multi-PDO
      BYTE cnt = p[1];
      q[0] = 0x24;
      q[1] = 0x00;
      q[2] = 0x00;
      q[3] = cnt;
      k = 4;
      for (i = 0; i < cnt; i++)
        q[k++] = (BYTE)(i & 1);  // isNew
      for (i = 0; i < cnt; i++)
        q[k++] = (BYTE)(4 + i);    // dlen
      for (i = 0; i < cnt; i++) {  // данные
        int j, L = 4 + i;
        for (j = 0; j < L; j++)
          q[k++] = (BYTE)(i * 16 + j);
      }
      SendDataV(q, (WORD)k);
      break;
    }
    case 0x27:  // CAN status
      q[0] = 0x27;
      q[1] = g_masterNode;
      q[2] = 0x00;
      q[3] = 0x07;
      q[4] = 0x00;
      SendDataV(q, 5);
      break;
    case 0x30:
      SendStatus5(0x30, p[1], p[2], 0x00);
      break;
    case 0x31:
      q[0] = 0x31;
      q[1] = p[1];
      q[2] = p[2];
      q[3] = 0x00;  // PDO-данные 6 Б
      for (i = 0; i < 6; i++)
        q[4 + i] = (BYTE)(0xA1 + i);
      SendDataV(q, 10);
      break;
    case 0x32:
      SendStatus5(0x32, p[3], p[4], 0x00);
      break;  // эхо НОВОГО cob
    case 0x33:
      SendStatus5(0x33, p[2], p[3], 0x00);
      break;  // эхо cob (после node)
    case 0x34:
    case 0x35:
    case 0x36:
    case 0x39:
    case 0x3A:
      SendStatus5(cls, p[1], p[2], 0x00);
      break;
    case 0x37:  // PDO map info
      q[0] = 0x37;
      q[1] = p[1];
      q[2] = p[2];
      q[3] = 0x00;
      put_le16(q, 4, 1);   // PDONo
      q[6] = 0x00;         // RxTx
      q[7] = 0xFE;         // TxType
      put_le16(q, 8, 50);  // EventTimer
      q[10] = 0x02;        // EntryCnt
      put_le32(q, 11, 0x60000101);
      put_le32(q, 15, 0x60000201);
      SendDataV(q, 19);
      break;
    case 0x38: {  // GetPDOLastData
      WORD cob = (WORD)(p[1] | (p[2] << 8));
      q[0] = 0x38;
      q[1] = p[1];
      q[2] = p[2];
      q[3] = 0x00;
      if (cob == 0x185 || HasPdoData(cob)) {
        q[4] = 0x01;
        for (i = 0; i < 6; i++)
          q[5 + i] = (BYTE)(0xA1 + i);
        SendDataV(q, 11);
      } else {  // данных нет
        q[4] = 0xFF;
        SendDataV(q, 5);
      }
      break;
    }
    case 0x41:
      SendStatus4(0x41, 0x00, 0x00);
      break;
    case 0x42:
      SendStatus4(0x42, 0x00, 0x00);
      break;
    case 0x49:
      SendStatus4(0x49, 0x00, 0x00);
      break;  // ack, TX без id (DLL теряет [№5])
    default:  // прочие — просто ack
      if (cls >= 0x30 && cls <= 0x3A)
        SendStatus5(cls, p[1], p[2], 0x00);
      else
        SendStatus4(cls, p[1], 0x00);
      break;
  }
}

// событие перед ответом триггерного класса
static void FlushEvents() {
  size_t i;
  for (i = 0; i < g_events.size(); i++)
    DevSendPayload(&g_events[i][0], (WORD)g_events[i].size());
  g_events.clear();
  g_cfg.remainingEvents = 0;
}

// обработка полного кадра «DLL -> устройство»
static void MockOnFrame(const BYTE *p, WORD n) {
  BYTE cls = p[0];

  DevLogRx(p, n);

  if (cls == 0x60) {  // отмена запроса
    if (n > 1) {
      if (g_holdPending && p[1] == (BYTE)g_cfg.holdCls) {
        g_holdPending = 0;     // запрос и его отмена ушли: вызывающий
        g_cfg.heldActive = 1;  // поток заблокирован в ожидании внутри DLL
      }
      if (g_releasePending && p[1] == (BYTE)g_cfg.releaseCls) {
        int held = g_cfg.holdCls;  // триггер и его отмена ушли — отпускаем
        g_releasePending = 0;
        g_cfg.holdCls = g_cfg.releaseCls = -1;  // замороженный запрос (одноразово)
        g_cfg.heldActive = 0;
        RespondData((BYTE)held, g_lastReq[held], g_lastReqLen[held]);
      }
    }
    if (g_followup[p[1]] && !g_cfg.parenDefer) {  // после '(' — дослать данные
      g_followup[p[1]] = false;
      RespondData(p[1], g_lastReq[p[1]], g_lastReqLen[p[1]]);
    }
    return;
  }
  if (cls == 0x22) {  // «дай следующий сегмент»
    if (g_segActive)
      SendSegChunk(0x00);
    return;
  }
  if (cls == 0x40 && n == 1)
    return;  // keep-alive
  if (cls == 0x03 && n == 1)
    return;  // shutdown

  // запомнить запрос для followup
  if (n <= sizeof(g_lastReq[0])) {
    memcpy(g_lastReq[cls], p, n);
    g_lastReqLen[cls] = (BYTE)n;
  }

  if ((int)cls == g_cfg.triggerCls && !g_events.empty())
    FlushEvents();

  if (g_cfg.silent[cls])
    return;
  if ((int)cls == g_cfg.holdCls) {  // заморожен до кадра releaseCls
    g_holdPending = 1;
    return;
  }
  if (g_cfg.processing[cls]) {  // '(' и дослать данные после cancel
    g_cfg.processing[cls] = false;
    g_followup[cls] = true;
    // [verify] у «глобальных» запросов (0x24 GetMultiPDOData) на месте байта id
    // стоит PDOCnt — запись ожидания DLL адресована id=0, '(' должен идти туда же
    SendStatus4(cls, cls == 0x24 ? 0 : p[1], 0x28);
    return;
  }
  if (cls == 0x0A && g_cfg.addNodeProcessing) {
    g_cfg.addNodeProcessing = false;
    SendStatus4(0x0A, p[1], 0x28);  // '(' без завершения [№8]
    return;
  }

  RespondData(cls, p, n);

  // триггер ответен; замороженный запрос будет отпущен по кадру отмены триггера —
  // так следующий кадр ждущего потока всегда позже кадров потока-триггера
  if ((int)cls == g_cfg.releaseCls && g_cfg.heldActive)
    g_releasePending = 1;
}

// потоковый разбор входных байтов
static void DeviceFeed(const BYTE *data, DWORD n) {
  DWORD i = 0;

  if (!g_pend.empty()) {  // продолжение частичного кадра
    DWORD j;
    for (j = 0; j < n; j++)
      g_pend.push_back(data[j]);
    goto drain;
  }
  while (i < n) {
    if (data[i] == '$') {  // рукопожатие
      static const BYTE hs[5] = {'$', '0', '0', 'M', 0x00};
      BYTE resp[12] = {'!', '0', '0', '7', '5', '6', '5', 'C', 'P', 'M', 0x0D, 0x0A};
      BYTE hsl[5];
      WORD k;
      for (k = 0; k < 5 && i + k < n; k++)
        hsl[k] = data[i + k];
      fprintf(g_devLogF, "> raw %s\n", HexStr(hsl, k));
      if (k == 5 && memcmp(hsl, hs, 5) == 0)
        DevSendRaw(resp, 12);
      i += k;
      continue;
    }
    if (data[i] == 0x3A) {
      if (i + 1 >= n) {
        g_pend.push_back(data[i]);
        i++;
        continue;
      }
      BYTE len = data[i + 1];
      if (n - i - 2 < len) {  // кадр частично — в накопитель
        DWORD j;
        for (j = i; j < n; j++)
          g_pend.push_back(data[j]);
        i = n;
        continue;
      }
      MockOnFrame(data + i + 2, len);
      i += 2 + len;
      continue;
    }
    i++;  // мусор — пропустить
  }
  // добор частичного кадра из накопителя
drain:
  while (!g_pend.empty()) {
    if (g_pend[0] != 0x3A) {
      g_pend.erase(g_pend.begin());
      continue;
    }
    if (g_pend.size() < 2)
      break;
    BYTE len = g_pend[1];
    if (g_pend.size() - 2 < len)
      break;
    MockOnFrame(&g_pend[2], len);
    g_pend.erase(g_pend.begin(), g_pend.begin() + 2 + len);
  }
}

void DeviceInit() {
  InitializeCriticalSection(&g_devCs);
  g_devEv = CreateEventA(NULL, TRUE, FALSE, NULL);
  g_out.clear();
  g_pend.clear();
  g_comOpen = false;
  g_masterNode = 0;
  g_events.clear();
  memset(g_lastReqLen, 0, sizeof(g_lastReqLen));
  memset(g_followup, 0, sizeof(g_followup));
  memset(g_cfg.silent, 0, sizeof(g_cfg.silent));
  memset(g_cfg.processing, 0, sizeof(g_cfg.processing));
  g_cfg.addNodeProcessing = false;
  g_cfg.triggerCls = -1;
  g_cfg.SetPdoData(0x185);  // данные только у 0x185 (как раньше)
  g_cfg.holdCls = g_cfg.releaseCls = -1;
  g_cfg.heldActive = 0;
  g_holdPending = 0;
  g_releasePending = 0;
  g_segActive = false;
  g_cfg.sdoWriteMode = 0;
  memset(g_cfg.failWrite, 0, sizeof(g_cfg.failWrite));
  memset(g_cfg.failWriteAfter, 0, sizeof(g_cfg.failWriteAfter));
  g_cfg.partialWrite = false;
  g_cfg.parenDefer = false;
}

// Положить событие в очередь мока (device пошлёт его перед ответом
// на триггерный класс — детерминированная привязка к потоку команд).
void TestQueueEvent(const BYTE *p, int n) {
  std::vector<BYTE> ev(p, p + n);
  EnterCriticalSection(&g_devCs);
  g_events.push_back(ev);
  LeaveCriticalSection(&g_devCs);
}

// [verify] отложенный ответ-данные после '(' (parenDefer)
void TestFollowupNow(int cls) {
  EnterCriticalSection(&g_devCs);
  if (g_followup[cls]) {
    g_followup[cls] = false;
    RespondData((BYTE)cls, g_lastReq[cls], g_lastReqLen[cls]);
  }
  LeaveCriticalSection(&g_devCs);
}

// [verify] фрагментация входящих данных: состояние режима чтения
static int g_fragBytes = 0;      // максимум байт за чтение; 0 = режим выключен
static int g_fragIdleBefore = 0; // пустых чтений до первой порции данных
static int g_fragGap = 0;        // настройка: пустых чтений между порциями
static int g_fragGapLeft = 0;    // пустых чтений до следующей порции
static bool g_fragPersist = false; // режим не снимается по опустошению буфера

void TestFragPersist(int fragBytes, int gapIdle) {
  TestFrag(0, fragBytes, gapIdle);
  g_fragPersist = true;  // после TestFrag: она снимает флаг
}

void TestFrag(int idleBefore, int fragBytes, int gapIdle) {
  g_fragPersist = false;
  g_fragBytes = fragBytes > 0 ? fragBytes : 1;
  g_fragIdleBefore = idleBefore;
  g_fragGap = gapIdle;
  g_fragGapLeft = gapIdle;
}

//=========================================================================//
// IAT-хуки
//=========================================================================//

typedef HANDLE(WINAPI *T_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL(WINAPI *T_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL(WINAPI *T_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL(WINAPI *T_CloseHandle)(HANDLE);
typedef BOOL(WINAPI *T_SetCommState)(HANDLE, LPDCB);
typedef BOOL(WINAPI *T_GetCommState)(HANDLE, LPDCB);
typedef BOOL(WINAPI *T_SetCommTimeouts)(HANDLE, LPCOMMTIMEOUTS);
typedef DWORD(WINAPI *T_GetTickCount)(void);

static T_CreateFileA Real_CreateFileA;
static T_ReadFile Real_ReadFile;
static T_WriteFile Real_WriteFile;
static T_CloseHandle Real_CloseHandle;
static T_SetCommState Real_SetCommState;
static T_GetCommState Real_GetCommState;
static T_SetCommTimeouts Real_SetCommTimeouts;
static T_GetTickCount Real_GetTickCount;

// Виртуальные тики: пока включены, GetTickCount библиотеки возвращает g_tickNow
// (сценарий ведёт счётчик к переполнению явно; protocol.md §8 п.15).
static volatile LONG g_tickArmed = 0;
static volatile DWORD g_tickNow = 0;

void TestTickSet(DWORD now) {
  g_tickNow = now;
  InterlockedExchange(&g_tickArmed, 1);
}

void TestTickReal(void) {
  InterlockedExchange(&g_tickArmed, 0);
}

static DWORD WINAPI Hook_GetTickCount(void) {
  if (g_tickArmed)
    return g_tickNow;
  return Real_GetTickCount();
}

static bool IsFake(HANDLE h) {
  return ((ULONG_PTR)h >> 32) == FAKE_HI;
}

static HANDLE WINAPI Hook_CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD creat, DWORD flags, HANDLE tmpl) {
  int port = 0;
  if (name && sscanf(name, "\\\\.\\COM%d", &port) == 1 && port >= 1 && port <= 255) {
    g_comOpen = true;
    return (HANDLE)((FAKE_HI << 32) | (ULONG_PTR)(DWORD)port);
  }
  return Real_CreateFileA(name, access, share, sa, creat, flags, tmpl);
}

static BOOL WINAPI Hook_WriteFile(HANDLE h, LPCVOID buf, DWORD toWrite, LPDWORD written, LPOVERLAPPED ov) {
  if (!IsFake(h))
    return Real_WriteFile(h, buf, toWrite, written, ov);
  // [verify] инъекция ошибки записи по классу кадра {':',LEN,CLASS,...}
  if (toWrite >= 3 && ((const BYTE *)buf)[0] == 0x3A) {
    BYTE cls = ((const BYTE *)buf)[2];
    if (g_cfg.failWriteAfter[cls] > 0)
      g_cfg.failWriteAfter[cls]--;
    else if (g_cfg.failWrite[cls] > 0) {
      g_cfg.failWrite[cls]--;
      if (g_cfg.partialWrite) {  // записано не всё: CPM_SendLose (38)
        *written = toWrite - 1;
        return TRUE;
      }
      *written = 0;  // WriteFile = FALSE: CPM_SendCmdErr (39)
      SetLastError(ERROR_WRITE_FAULT);
      return FALSE;
    }
  }
  EnterCriticalSection(&g_devCs);
  DeviceFeed((const BYTE *)buf, toWrite);
  LeaveCriticalSection(&g_devCs);
  *written = toWrite;
  return TRUE;
}

static BOOL WINAPI Hook_ReadFile(HANDLE h, LPVOID buf, DWORD toRead, LPDWORD got, LPOVERLAPPED ov) {
  if (!IsFake(h))
    return Real_ReadFile(h, buf, toRead, got, ov);
  *got = 0;
  if (WaitForSingleObject(g_devEv, 40) != WAIT_OBJECT_0) {
    if (g_fragBytes > 0) {
      printf("[harness] read: 0 bytes (idle 40ms)\n");
      fflush(stdout);
    }
    return TRUE;
  }
  EnterCriticalSection(&g_devCs);
  // [verify] режим фрагментации: данные есть, но чтение идёт по сценарию —
  // пустые чтения (0 байт = ошибка 14 для DLL) и порции не длиннее g_fragBytes
  if (g_fragBytes > 0 && !g_out.empty()) {
    if (g_fragIdleBefore > 0) {
      g_fragIdleBefore--;
      LeaveCriticalSection(&g_devCs);
      return TRUE;
    }
    if (g_fragGapLeft > 0) {
      g_fragGapLeft--;
      LeaveCriticalSection(&g_devCs);
      printf("[harness] read: 0 bytes (gap)\n");
      fflush(stdout);
      return TRUE;
    }
    {
      DWORD n = (DWORD)g_out.size();
      if (n > (DWORD)g_fragBytes)
        n = (DWORD)g_fragBytes;
      if (n > toRead)
        n = toRead;
      memcpy(buf, &g_out[0], n);
      g_out.erase(g_out.begin(), g_out.begin() + n);
      *got = n;
      printf("[harness] read: %lu bytes, %lu left\n", (unsigned long)n, (unsigned long)g_out.size());
      fflush(stdout);
    }
    if (g_out.empty()) {
      if (!g_fragPersist)
        g_fragBytes = 0;  // данные отданы целиком — режим снят
      ResetEvent(g_devEv);
    } else {
      g_fragGapLeft = g_fragGap;
    }
    LeaveCriticalSection(&g_devCs);
    return TRUE;
  }
  if (!g_out.empty()) {
    DWORD n = (DWORD)g_out.size();
    if (n > toRead)
      n = toRead;
    memcpy(buf, &g_out[0], n);
    g_out.erase(g_out.begin(), g_out.begin() + n);
    *got = n;
  }
  if (g_out.empty())
    ResetEvent(g_devEv);
  else
    SetEvent(g_devEv);
  LeaveCriticalSection(&g_devCs);
  return TRUE;
}

static BOOL WINAPI Hook_CloseHandle(HANDLE h) {
  if (!IsFake(h))
    return Real_CloseHandle(h);
  g_comOpen = false;
  return TRUE;
}

static BOOL WINAPI Hook_SetCommState(HANDLE h, LPDCB dcb) {
  if (IsFake(h))
    return TRUE;
  return Real_SetCommState(h, dcb);
}
static BOOL WINAPI Hook_GetCommState(HANDLE h, LPDCB dcb) {
  if (IsFake(h)) {
    memset(dcb, 0, sizeof(DCB));
    dcb->DCBlength = sizeof(DCB);
    return TRUE;
  }
  return Real_GetCommState(h, dcb);
}
static BOOL WINAPI Hook_SetCommTimeouts(HANDLE h, LPCOMMTIMEOUTS t) {
  if (IsFake(h))
    return TRUE;
  return Real_SetCommTimeouts(h, t);
}

struct HookEntry {
  const char *name;
  void *fn;
};
static const HookEntry g_hooks[] = {
    {"CreateFileA", (void *)Hook_CreateFileA},         {"ReadFile", (void *)Hook_ReadFile},         {"WriteFile", (void *)Hook_WriteFile},
    {"CloseHandle", (void *)Hook_CloseHandle},         {"SetCommState", (void *)Hook_SetCommState}, {"GetCommState", (void *)Hook_GetCommState},
    {"SetCommTimeouts", (void *)Hook_SetCommTimeouts},
    {"GetTickCount", (void *)Hook_GetTickCount},
};

static void *FindHook(const char *name) {
  int i;
  for (i = 0; i < (int)(sizeof(g_hooks) / sizeof(g_hooks[0])); i++)
    if (strcmp(g_hooks[i].name, name) == 0)
      return g_hooks[i].fn;
  return NULL;
}

// Патч таблицы импортов загруженного модуля (только KERNEL32)
static void InstallIatHooks(HMODULE hMod) {
  PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hMod;
  PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE *)hMod + dos->e_lfanew);
  DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
  PIMAGE_IMPORT_DESCRIPTOR imp;
  if (!rva)
    return;
  imp = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE *)hMod + rva);
  for (; imp->Name; imp++) {
    const char *dllName = (const char *)hMod + imp->Name;
    PIMAGE_THUNK_DATA olt, iat;
    if (_stricmp(dllName, "KERNEL32.dll") != 0)
      continue;
    olt = (PIMAGE_THUNK_DATA)((BYTE *)hMod + imp->OriginalFirstThunk);
    iat = (PIMAGE_THUNK_DATA)((BYTE *)hMod + imp->FirstThunk);
    for (; olt->u1.AddressOfData; olt++, iat++) {
      PIMAGE_IMPORT_BY_NAME byname;
      const char *name;
      void *hook;
      DWORD oldProt;
      if (IMAGE_SNAP_BY_ORDINAL(olt->u1.Ordinal))
        continue;
      byname = (PIMAGE_IMPORT_BY_NAME)((BYTE *)hMod + olt->u1.AddressOfData);
      name = (const char *)byname->Name;
      hook = FindHook(name);
      if (!hook)
        continue;
      VirtualProtect(&iat->u1.Function, sizeof(void *), PAGE_READWRITE, &oldProt);
      iat->u1.Function = (ULONG_PTR)hook;
      VirtualProtect(&iat->u1.Function, sizeof(void *), oldProt, &oldProt);
    }
  }
}

static void LoadRealApis() {
  HMODULE k32 = GetModuleHandleA("kernel32.dll");
  Real_CreateFileA = (T_CreateFileA)(void *)GetProcAddress(k32, "CreateFileA");
  Real_ReadFile = (T_ReadFile)(void *)GetProcAddress(k32, "ReadFile");
  Real_WriteFile = (T_WriteFile)(void *)GetProcAddress(k32, "WriteFile");
  Real_CloseHandle = (T_CloseHandle)(void *)GetProcAddress(k32, "CloseHandle");
  Real_SetCommState = (T_SetCommState)(void *)GetProcAddress(k32, "SetCommState");
  Real_GetCommState = (T_GetCommState)(void *)GetProcAddress(k32, "GetCommState");
  Real_SetCommTimeouts = (T_SetCommTimeouts)(void *)GetProcAddress(k32, "SetCommTimeouts");
  Real_GetTickCount = (T_GetTickCount)(void *)GetProcAddress(k32, "GetTickCount");
}

//=========================================================================//
// Загрузка таблицы экспортов
//=========================================================================//

static bool LoadApiTable(HMODULE h) {
  // [рефакторинг] если загружена реконструкция с ctx-API — заполняем g_api
  // обёртками адаптера (старые сигнатуры сценариев -> CPM_CTX* первым
  // аргументом). Для оригинальной DLL BindCtxApi вернёт false.
  if (BindCtxApi(h))
    return true;

#define LOAD(f)                                             \
  *(FARPROC *)&g_api.f = GetProcAddress(h, "I7565CPM_" #f); \
  if (!g_api.f) {                                           \
    printf("export not found: I7565CPM_%s\n", #f);          \
    return false;                                           \
  }
  LOAD(GetVersion)
  LOAD(SetFunctionTimeout)
  LOAD(InitMaster) LOAD(ShutdownMaster) LOAD(MasterSendBootupMsg) LOAD(GetCANStatus) LOAD(SetMasterMode) LOAD(GetMasterMode) LOAD(GetFirmwareVersion)
      LOAD(EDS_Load) LOAD(AddNode) LOAD(RemoveNode) LOAD(RemoveAndResetNode) LOAD(DelayAndResponseTimeout) LOAD(ScanNode) LOAD(GetNodeList)
          LOAD(NMTChangeState) LOAD(NMTGetState) LOAD(NMTGuarding) LOAD(NMTHeartbeat) LOAD(SDOReadData) LOAD(SDOReadFile) LOAD(SDOWriteData)
              LOAD(SDOAbortTransmit) LOAD(PDOWrite) LOAD(PDOWrite_Fast) LOAD(PDORemote) LOAD(PDORemote_Fast) LOAD(SetPDORemotePolling)
                  LOAD(GetPDOLastData) LOAD(GetMultiPDOData) LOAD(GetRxPDOID) LOAD(GetTxPDOID) LOAD(InstallPDO) LOAD(DynamicPDO) LOAD(RemovePDO)
                      LOAD(ChangePDOID) LOAD(GetPDOMapInfo) LOAD(InstallPDO_List) LOAD(RemovePDO_List) LOAD(PDOUseEntry) LOAD(PDOTxType)
                          LOAD(PDOEventTimer) LOAD(PDOInhibitTime) LOAD(ChangeSYNCID) LOAD(SetSYNC_List) LOAD(GetSYNCID) LOAD(SendSYNCMsg)
                              LOAD(GetCyclicSYNCInfo) LOAD(ChangeEMCYID) LOAD(SetEMCY_List) LOAD(GetEMCYID) LOAD(ReadLastEMCY)
                                  LOAD(GetBootUpNodeAfterAdd) LOAD(InstallBootUpISR) LOAD(RemoveBootUpISR) LOAD(InstallEMCYISR) LOAD(RemoveEMCYISR)
                                      LOAD(InstallNMTErrISR) LOAD(RemoveNMTErrISR) LOAD(InstallReadSDOISR) LOAD(RemoveReadSDOISR)
                                          LOAD(InstallWriteSDOISR) LOAD(RemoveWriteSDOISR) LOAD(InstallRxPDOISR) LOAD(RemoveRxPDOISR)
                                              LOAD(InstallRemotePDOISR) LOAD(RemoveRemotePDOISR) LOAD(GetEMCYData) LOAD(GetNMTError)
                                                  LOAD(GetMasterReadSDOEvent) LOAD(GetMasterWriteSDOEvent) LOAD(GetMasterRemotePDOEvent)
                                                      LOAD(GetMasterRxPDOEvent) LOAD(ResponseMasterSDO) LOAD(ResponseMasterPDO)
#undef LOAD
                                                          return true;
}

//=========================================================================//
// main
//=========================================================================//

int main(int argc, char **argv) {
  const char *dllPath, *scenName, *prefix;
  char path[MAX_PATH];
  HMODULE h;
  int i, scen = -1;

  if (argc < 4) {
    printf("usage: testharness.exe <dll> <scenario> <logprefix> [--real COM [--baud B] [--node N]]\n");
    printf("mock scenarios:");
    for (i = 0; i < g_scenarioCount; i++)
      printf(" %s", g_scenarios[i].name);
    printf("\nreal scenarios:");
    for (i = 0; i < g_realScenarioCount; i++)
      printf(" %s", g_realScenarios[i].name);
    printf("\n");
    return 2;
  }
  dllPath = argv[1];
  scenName = argv[2];
  prefix = argv[3];

  /* [--real COM [--baud B] [--node N]] — реальное железо вместо мока */
  {
    int a = 4;
    if (a < argc && strcmp(argv[a], "--real") == 0) {
      g_realMode = true;
      if (a + 1 >= argc) {
        printf("--real requires COM port number\n");
        return 2;
      }
      g_com = (BYTE)atoi(argv[a + 1]);
      a += 2;
      while (a + 1 < argc) {
        if (strcmp(argv[a], "--baud") == 0) {
          g_baud = (BYTE)atoi(argv[a + 1]);
          a += 2;
        } else if (strcmp(argv[a], "--node") == 0) {
          g_node = (BYTE)atoi(argv[a + 1]);
          a += 2;
        } else
          break;
      }
    }
  }

  if (g_realMode) {
    for (i = 0; i < g_realScenarioCount; i++)
      if (strcmp(g_realScenarios[i].name, scenName) == 0) {
        scen = i;
        break;
      }
    if (scen < 0) {
      printf("unknown real scenario: %s\n", scenName);
      return 2;
    }
  } else {
    for (i = 0; i < g_scenarioCount; i++)
      if (strcmp(g_scenarios[i].name, scenName) == 0) {
        scen = i;
        break;
      }
    if (scen < 0) {
      printf("unknown scenario: %s\n", scenName);
      return 2;
    }
  }

  sprintf(path, "%s.api.log", prefix);
  g_apiLogF = fopen(path, "w");
  sprintf(path, "%s.dev.log", prefix);
  g_devLogF = fopen(path, "w");
  if (!g_apiLogF || !g_devLogF) {
    printf("cannot open logs\n");
    return 2;
  }

  if (!g_realMode) {
    DeviceInit();
    LoadRealApis();
  }

  h = LoadLibraryExA(dllPath, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (!h) {
    printf("LoadLibrary(%s) failed: %lu\n", dllPath, (unsigned long)GetLastError());
    return 2;
  }
  if (!LoadApiTable(h))
    return 2;
  if (!g_realMode)
    InstallIatHooks(h);

  ApiLog("== dll: %s", dllPath);
  ApiLog("== scenario: %s", scenName);
  if (g_realMode)
    ApiLog("== real: COM%d baud=%d node=%d", g_com, g_baud, g_node);
  if (g_realMode)
    g_realScenarios[scen].fn();
  else
    g_scenarios[scen].fn();
  ApiLog("== done");

  fclose(g_apiLogF);
  fclose(g_devLogF);
  return 0;
}
