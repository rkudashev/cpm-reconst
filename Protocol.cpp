//=========================================================================//
// ПРОТОКОЛ PC <-> УСТРОЙСТВО (реализация)                                  //
//=========================================================================//
// Реализация class Protocol из Protocol.hpp. Контракты (карта класса,
// состояние фреймера) — в заголовке; здесь три уровня кода:
//   ReqTable (ReqTable.hpp) — таблицы записей ожидания REQ_REC;
//   EventHub (EventHub.hpp) — события, ISR-колбэки, 7 очередей;
//   class Protocol — кодек + приём + ядро команды.
//
// Оглавление:
//   §К.1  кадры .................... Frame, buildFrame/Data, markPending
//   §К.2  конструктор и RX-поток ... ctor / startRx / stopRx / runRx / resetRx / rxFailed
//   §К.3  приём .................... assembleFrames / tick / onFrame / onSdoReadSegment
//   §К.4  ядро команды ............. checkResponse / cancelRequest / waitResponse /
//                                    sendMarked / cmdVoid / cmdVoidTx / cmdData / waitAck
//
// Транспорт не выбирается: класс получает ComPort& и не знает, как байты
// ходят по проводу. Поток приёма — тоже здесь (ориг. FUN_1800035A0 был
// потоком целиком): runRx читает link и питает фреймер. EDS-поток —
// снаружи (EdsRunner, Eds.hpp). Время — через Sys.hpp (Sys::TickMs/Sys::MsSleep).
//
// Партнёр файла в оригинале: FUN_180001010..FUN_1800035A0 (ядро протокола).
// Особенности/баги оригинала сохранены намеренно; места помечены
// «[особенность оригинала]» или «[protocol.md §8 п.N]» — расшифровка там же.
//*****************************************************************************

#include "Protocol.hpp"

#include <stdint.h>
#include <stdio.h>   // FILE: сегментированный приём в .seg-файл
#include <stdlib.h>  // malloc/free
#include <string.h>  // memcpy
#include "Sys.hpp"   // Sys::TickMs/Sys::MsSleep

//=========================================================================//
// §К.1 КАДРЫ                                                               //
//=========================================================================//

// Обёртка над полезной нагрузкой принятого кадра (p = payload, len = LEN).
// Назначение — самодокументируемый разбор: смещения полей получают имена
// в точке использования (u8(3) = маска/маркер, u16le(1) = id...), вместо
// «магических» p[off+N] по всему коду. Проверок границ, как и в оригинале,
// нет: короткий кадр читает байты за payload — то же поведение.
struct Frame {
  const uint8_t *p;
  uint16_t len;
  uint8_t u8(uint16_t off) const {
    return p[off];
  }
  uint16_t u16le(uint16_t off) const {
    return get_le16(p, off);
  }
  uint32_t u32le(uint16_t off) const {
    return get_le32(p, off);
  }
  const uint8_t *field(uint16_t off) const {
    return p + off;
  }  // для memcpy
  uint32_t rest(uint16_t hdr) const {
    return (uint32_t)(len - hdr);
  }  // данные после заголовка hdr (32 бита — как в оригинале)
};

// Собрать кадр {':', LEN, cmd, id[idBytes], params[nParams], data[dataLen]}.
// idBytes: 0 — без id, 1 — node-id, 2 — COB-ID (little-endian). Хвост data —
// данные переменной длины одним memcpy (SDO-запись, ответы slave-режима).
// LEN = 1 + idBytes + nParams + dataLen; возвращает полную длину кадра (LEN + 2).
uint16_t buildFrameData(uint8_t *tx, uint8_t cmd, uint16_t id, int idBytes, const uint8_t *params, uint16_t nParams,
                        const uint8_t *data, uint16_t dataLen) {
  uint16_t len = (uint16_t)(1 + idBytes + nParams + dataLen);
  uint16_t k = 3;
  tx[0] = FRAME_MARK;
  tx[1] = (uint8_t)len;
  tx[2] = cmd;
  if (idBytes >= 1)
    tx[k++] = (uint8_t)id;
  if (idBytes >= 2)
    tx[k++] = (uint8_t)(id >> 8);
  if (nParams) {
    memcpy(tx + k, params, nParams);
    k = (uint16_t)(k + nParams);
  }
  if (dataLen)
    memcpy(tx + k, data, dataLen);
  return (uint16_t)(len + 2);
}

// Кадр без хвостовых данных — вырожденный случай buildFrameData.
uint16_t buildFrame(uint8_t *tx, uint8_t cmd, uint16_t id, int idBytes, const uint8_t *params, uint16_t nParams) {
  return buildFrameData(tx, cmd, id, idBytes, params, nParams, NULL, 0);
}

// Пометить запись как «запрос в полёте».
void markPending(RequestRecord *result) {
  result->flag = REC_PENDING;
  result->t0 = Sys::TickMs();
}

//=========================================================================//
// §К.2 КОНСТРУКТОР И RX-ПОТОК ПРИЁМА                                       //
//=========================================================================//

Protocol::Protocol(ComPort &link_)
    : nodeId(0xFF), funcTimeout(1000), link(link_), accLen(0), state(FRAMER_SCAN), rdFail(0), tick5(0) {
  // acc читается только после записи соответствующих байтов, но нулевой
  // старт дешевле, чем «неинициализированное поле» в статанализе (и в
  // оригинале буфер жил в нулях BSS/стека до первого использования).
  memset(acc, 0, sizeof(acc));
  // nodeId = 0xFF — «не инициализирован» (оригинал CtxInit). 0xFF, не 0:
  // иначе после несостоявшего InitMaster (порт открыт, handshake сорвался)
  // CheckMaster считал бы мастер инициализированным — на реальном железе
  // это видно сразу (ScanNode/Shutdown идут в порт вместо отказа 7).
}

// Сброс фреймера: при каждом старте RX-потока (в оригинале состояние было
// локальными переменными потока и умирало вместе с ним).
void Protocol::resetRx(void) {
  accLen = 0;
  state = FRAMER_SCAN;
  rdFail = 0;
  tick5 = 0;
}

void Protocol::rxFailed(void)  // неудачное чтение порта
{
  if (++rdFail == 10) {
    state = FRAMER_SCAN;
    accLen = 0;
    rdFail = 0;
  }
}

//-------------------------------------------------------------------------//
// RX-поток приёма: старт/стоп/тело.
// В оригинале это была одна функция FUN_1800035A0 — тело RX-потока вместе
// с фреймером; при реконструкции фреймер вынесен в класс, теперь и тело
// цикла живёт здесь.
//-------------------------------------------------------------------------//

// Запуск (оригинал FUN_180003940): фреймер сбрасывается при каждом старте —
// в оригинале его состояние было локальными переменными потока и умирало
// вместе с ним.
void Protocol::startRx(void) {
  resetRx();
  rx.start(rxEntry, this);
}

// Остановка (оригинал FUN_180001670). [отступление от оригинала]
// Кооперативная: тело само выходит по флагу, Thread::kill дожидается выхода
// (до ~1 мс: шаг цикла ограничен Sys::MsSleep(1) внизу runRx); оригинал
// делал GetExitCodeThread+TerminateThread в произвольной точке — поток мог
// писать в очереди параллельно со сбросом состояния вызывающего.
void Protocol::stopRx(void) {
  rx.kill();
}

bool Protocol::rxActive(void) const {
  return !rx.idle();
}

uint32_t Protocol::rxEntry(void *p)  // трамплин под контракт ThreadFn (void*)
{
  static_cast<Protocol *>(p)->runRx();
  return 0;
}

// Тело потока приёма: байты из порта -> фреймер (assembleFrames), неудачное
// чтение -> rxFailed (сброс накопителя за 10 неудач), каждый тик —
// диспетчеризация ISR и keepalive (tick, каждое 5-е обращение).
void Protocol::runRx(void) {
  uint8_t rbuf[512];
  uint16_t n;

  for (;;) {
    // [отступление от оригинала] кооперативная остановка — см. stopRx().
    if (rx.stopRequested()) {
      return;
    }
    
    if (link.read(&n, rbuf) == 0) {  // считали байты из com
      assembleFrames(rbuf, n);     // собираем фреймы из массива байт
      rdFail = 0;
    }
    else {
      rxFailed();
    }

    tick();

    Sys::MsSleep(1);
  }
}

//=========================================================================//
// §К.3 ПРИЁМ: ФРЕЙМЕР И ДИСПЕТЧЕР КАДРОВ                                   //
//=========================================================================//

// Автомат сборки кадров из байтового потока (оригинал — тело RX-потока
// FUN_1800035A0). Кадр: ':' + LEN + payload[LEN]; частичные кадры копятся
// в acc, мусор до ':' пропускается. Полный кадр — в onFrame.
void Protocol::assembleFrames(const uint8_t *rbuf, uint16_t n) {
  uint16_t i = 0;
  bool need_more = false;  // буфер кончился внутри незавершённого кадра — ждём следующее чтение
  while (i < n && !need_more) {
    switch (state) {
      case FRAMER_SCAN:
        if (rbuf[i] != FRAME_MARK) {
          i++;
          break;
        }  // мусор до ':' — пропустить

        if (i == n - 1) {  // ':' — последний байт в буфере
          acc[0] = FRAME_MARK;
          accLen = 1;
          state = FRAMER_GOT_MARK;
          need_more = true;
          break;
        }
        {
          uint8_t lenb = rbuf[i + 1];
          if ((uint16_t)(n - i - 2) < lenb) {  // целого кадра в буфере нет — копим
            accLen = n - i;
            memcpy(acc, rbuf + i, accLen);
            state = FRAMER_PARTIAL;
            need_more = true;
            break;
          }
          onFrame(lenb, rbuf + i + 2);
          i = (uint16_t)(i + lenb + 2);
        }
        break;
      case FRAMER_GOT_MARK:
        if ((uint16_t)(n - 1) < rbuf[0]) {  // LEN не доехал целиком
          memcpy(acc + 1, rbuf, n);
          accLen = n + 1;
          state = FRAMER_PARTIAL;
          need_more = true;
          break;
        }
        memcpy(acc + 1, rbuf, rbuf[0] + 1);
        onFrame(rbuf[0], acc + 2);
        i = (uint16_t)(i + rbuf[0] + 1);
        state = FRAMER_SCAN;
        accLen = 0;
        break;
      default:  // FRAMER_PARTIAL
        uint16_t need = (uint16_t)(acc[1] - accLen + 2);
        if (need <= (uint16_t)(n - i)) {  // довозит недостающее — кадр собран
          memcpy(acc + accLen, rbuf + i, need);
          onFrame((uint16_t)(accLen + need - 2), acc + 2);
          i = (uint16_t)(i + need);
          state = FRAMER_SCAN;
          accLen = 0;
        } else {  // и этого мало — ждём следующее чтение
          memcpy(acc + accLen, rbuf + i, n - i);
          accLen += n - i;
          need_more = true;
        }
        break;
    }
  }
}

// Диспетчеризация ISR по непустым очередям (порядок оригинала) + keepalive —
// каждое 5-е обращение (оригинал: счётчик tick5 RX-потока).
void Protocol::tick(void) {
  tick5++;

  if (tick5 >= 5) {
    hub.fireIsr(ISR_BOOTUP, hub.qBoot);
    hub.fireIsr(ISR_EMCY, hub.qEmcy);
    hub.fireIsr(ISR_NMTERR, hub.qNmt);
    hub.fireIsr(ISR_READSDO, hub.qRsdo);
    hub.fireIsr(ISR_WRITESDO, hub.qWsdo);
    hub.fireIsr(ISR_REMOTEPDO, hub.qRpdo);
    hub.fireIsr(ISR_RXPDO, hub.qXpdo);

    sendKeepAlive();

    tick5 = 0;
  }
}

void Protocol::sendKeepAlive(void)  // оригинал FUN_1800034F0
{
  uint8_t ka[3];
  if (nodeId != DEV_EMPTY) {
    ka[0] = FRAME_MARK;
    ka[1] = 0x01;
    ka[2] = KEEPALIVE_TAG;
    link.write(3, ka);
  }
}

// Сегментированный SDO-чтение: класс 0x10, p[3] = 'A' (первый сегмент) или 0.
// Ответ: [10][node][x]['A'|0][idx_hi][idx_lo][sub][total32][данные...]
// Назначение/механика сегментов: docs/segments.md, формат — protocol.md §5.1.
// [особенность оригинала] временный файл "%d_%d_%02X%02X_%02X.seg" строится
// из (slot, node, il, ih, sub) — SDOReadFile ищет "%d_%d_%04X_%02X.seg"
// от (slot, node, Index, SubIndex) и, как правило, НЕ находит файл: индекс
// записан двумя полями в порядке (il, ih), т.е. байтами наоборот.
void Protocol::onSdoReadSegment(uint16_t flen, const uint8_t *p, RequestRecord *result) {
  // Заголовок сегмента: [0x10][node][x][marker][ih][il][sub][total32][данные с 0x0B]
  Frame frame = {p, flen};
  uint8_t node = frame.u8(1);
  uint8_t marker = frame.u8(3);  // 'A' — первый сегмент, 0 — продолжение
  uint16_t ih = frame.u8(4);     // индекс big-endian: старший байт
  uint16_t il = frame.u8(5);     // младший
  uint8_t sub = frame.u8(6);
  uint32_t total = frame.u32le(7);  // полный размер ответа
  char name[0x32];
  FILE *f;
  uint8_t tx[4];

  if (marker == 'A') {  // первый сегмент
    if (result->buf) {
      free(result->buf);
      result->buf = NULL;
      result->len = 0;
    }
    if (total < REC_BUF_MAX) {
      result->buf = (uint8_t *)malloc(total + 4);
      if (!result->buf) {
        result->status = CPM_MemAllocErr;
        return;
      }
      memcpy(result->buf, frame.field(3), 4);  // заголовок (idx+sub)
      result->len += 4;
    } else {
      // [квирк] имя из il/ih в ПРЯМОМ порядке (не big-endian) — поэтому
      // SDOReadFile, собирающее "%04X" из Index, файл не находит
      sprintf(name, "0_%d_%02X%02X_%02X.seg", node, il, ih, sub);  // [рефакторинг] слот всегда 0
      f = fopen(name, "wb+");                                      // modeCreate|ReadWrite|Binary
      if (!f) {
        result->status = CPM_MemAllocErr;
        return;
      }
      fclose(f);
      result->len = 0;
    }
  }

  if (total < REC_BUF_MAX) {
    memcpy(result->buf + result->len, frame.field(0x0B), frame.rest(0x0B));
    result->len += frame.rest(0x0B);
  } else {
    sprintf(name, "0_%d_%02X%02X_%02X.seg", node, il, ih, sub);  // [рефакторинг] слот всегда 0
    f = fopen(name, "r+b");
    if (!f) {
      result->status = CPM_MemAllocErr;
      return;
    }
    fseek(f, 0, SEEK_END);
    fwrite(frame.field(0x0B), 1, frame.rest(0x0B), f);
    fclose(f);
    result->len += frame.rest(0x0B);
  }

  if (total < REC_BUF_MAX) {
    if (total < result->len - 4) {
      result->status = CPM_SegLenErr;
      return;
    }
    if (result->len - 4 == total) {
      result->status = DEV_OK;
      return;
    }  // приём завершён
  } else {
    if (total < result->len) {
      result->status = CPM_SegLenErr;
      return;
    }
    if (result->len == total) {
      result->status = DEV_OK;
      return;
    }
  }

  // данных мало — запросить следующий сегмент: {':',2,0x22,node}
  tx[0] = FRAME_MARK;
  tx[1] = 0x02;
  tx[2] = SEG_NEXT_TAG;
  tx[3] = node;
  result->status = DEV_PROCESSING;  // '(' = идёт приём
  {
    uint16_t w = link.write(4, tx);  // [оригинал 0x180003286] код записи как есть (39/38)
    if (w != 0)
      result->status = (uint8_t)w;
  }
}

// Обработка одного кадра данных/статуса.
//   flen — значение LEN-байта кадра
//   p    — полезная нагрузка: p[0] = класс, p[1..] = id/данные
void Protocol::onFrame(uint16_t flen, const uint8_t *p) {
  uint8_t cls = p[0];
  uint8_t b = cls & 0x7F;
  RequestRecord *result;

  if (b == 0 || flen == 0)  // [оригинал] класс 0 игнорируется
    return;
  Frame frame = {p, flen};

  if (cls & 0x80) {
    // ---------- кадр-статус ----------
    if (flen == 4) {
      if (b < 0x41) {  // классы 1..0x2A (req.pdo)
        result = req.pdo(b, frame.u8(1));
        if (result->flag == REC_PENDING) {
          if (frame.u8(3) != DEV_PROCESSING) {  // не '(' — сбросить буфер данных
            result->len = 0;
            if (result->buf) {
              free(result->buf);
              result->buf = NULL;
            }
          }
          result->status = frame.u8(3);
        }
      } else {  // классы >= 0x41 (записи событий)
        EVT_REC *evt = &hub.evt[b - 0x40];
        if (evt->flag == REC_PENDING)
          evt->status = frame.u8(3);
      }
    } else {  // SDO-каналы 0x30..0x3A: статус в p[4]
      result = req.sdo(b, frame.u16le(1));
      if (result->flag == REC_PENDING) {
        result->len = 0;
        if (result->buf) {
          free(result->buf);
          result->buf = NULL;
        }
        result->status = frame.u8(4);
      }
    }
    return;
  }

  // ---------- кадр данных ----------
  // SDO-канальные данные: 0x31 PDORemote, 0x37 GetPDOMapInfo, 0x38 GetPDOLastData
  if (b == CMD_PDO_REMOTE || (b >= CMD_GET_PDO_MAP_INFO && b <= CMD_GET_PDO_LAST_DATA)) {
    result = req.sdo(b, frame.u16le(1));
    if (result->flag == REC_PENDING) {
      result->len = frame.rest(4);
      if (result->buf)
        free(result->buf);
      result->buf = (uint8_t *)malloc(result->len);
      if (!result->buf) {
        result->status = CPM_MemAllocErr;
        return;
      }
      memcpy(result->buf, frame.field(4), result->len);
      result->status = DEV_OK;
    }
    return;
  }

  if (b == CMD_MASTER_EVENT) {
    // событие: p[3] = маска EvtMask, поля с p[4] в порядке битов маски
    uint8_t mask = frame.u8(3);
    if (mask != 0)
      hub.fire(mask, p);
    hub.evt[0].data = mask;  // запись [slot][0x40]
    hub.evt[0].status = DEV_OK;
    return;
  }

  // классы 1..42 (включая 0x10 SDO-чтение и 0x49 BootUp)
  result = req.pdo(b, frame.u8(1));
  if (result->flag == REC_PENDING) {
    if (b == CMD_SDO_READ && (frame.u8(3) == 'A' || frame.u8(3) == 0)) {
      // сегментированный SDO-чтение
      onSdoReadSegment(flen, p, result);
    } else {
      result->len = frame.rest(3);
      if (result->buf)
        free(result->buf);
      result->buf = (uint8_t *)malloc(result->len);
      if (!result->buf) {
        result->status = CPM_MemAllocErr;
        return;
      }
      memcpy(result->buf, frame.field(3), result->len);
      result->status = DEV_OK;
    }
  }
}

//=========================================================================//
// §К.4 ЯДРО КОМАНДЫ                                                        //
//=========================================================================//

// Освободить buf записи и сбросить её в «свободна»
// (бывшие 4 копии эпилога в checkResponse/cancelRequest).
void Protocol::clearRec(RequestRecord *r) {
  if (r->buf) {
    free(r->buf);
    r->buf = NULL;
  }
  r->len = 0;
  r->status = DEV_EMPTY;
  r->t0 = 0;
  r->flag = REC_FREE;
}

// Отмена незавершённого запроса (оригинал FUN_1800033E0).
// Кадры: классы 1..0x2A и 0x40..0x48 — {':',3,CANCEL_TAG,cmd,id_lo};
// 0x30..0x39 — {':',4,CANCEL_TAG,cmd,id16}. Для классов БЕЗ кадра отмены
// (0x2B..0x2F, 0x3A, 0x3B..0x3F, 0x49+) кадр не шлётся, запись всё равно
// сбрасывается по формуле pdo (особенность оригинала), а функция
// возвращает CPM_UnknowCmd (13) — вызывающие пробрасывают этот код.
uint16_t Protocol::cancelRequest(uint16_t cmd, uint16_t id) {
  uint8_t tx[6];
  uint16_t result = CPM_UnknowCmd;

  tx[0] = FRAME_MARK;
  tx[2] = CANCEL_TAG;
  tx[3] = (uint8_t)cmd;

  if (isPdoClass(cmd) || (uint16_t)(cmd - 0x40) < 9) {
    tx[1] = 3;
    tx[4] = (uint8_t)id;
    result = link.write(5, tx);
    if (result == 0)
      return CPM_NoError;
  } else if ((uint16_t)(cmd - 0x30) < 10) {
    tx[1] = 4;
    tx[4] = (uint8_t)id;
    tx[5] = (uint8_t)(id >> 8);
    result = link.write(6, tx);
    if (result == 0)
      return CPM_NoError;
  }

  clearRec(req.pdo(cmd, id));  // формула pdo для любых классов
  return result;               // 13 или результат ComWrite
}

// Опрос записи: один вызов = один шаг (бывш. CheckResponse).
//   CPM_Wait — ответа ещё нет; CPM_Processing — '(' (устройство занято);
//   CPM_NoError — доставлено (данные скопированы в pData, запись сброшена);
//   CPM_Timeout — таймаут funcTimeout.
uint16_t Protocol::checkResponse(uint16_t cmd, uint16_t id, uint8_t *pStatus, uint32_t *pLen, uint8_t *pData) {
  RequestRecord *result;
  EVT_REC *evt;
  uint8_t status;
  uint32_t t;

  if (isPdoClass(cmd)) {  // классы 1..0x2A
    result = req.pdo(cmd, id);
    status = result->status;
    if (status == DEV_EMPTY) {
      if (Sys::TickMs() <= result->t0 + funcTimeout)
        return CPM_Wait;
    } else if (status == DEV_PROCESSING) {  // '(': устройство обрабатывает
      // [protocol.md §8 п.15] status сбрасывается, только пока окно таймаута
      // активно (ориг. 0x1800012f9..0x18000130f)
      t = Sys::TickMs();
      if (t <= result->t0 + funcTimeout) {
        result->status = DEV_EMPTY;
        return CPM_Processing;
      }
      // окно истекло — вторая выборка времени: счётчик в последних funcTimeout
      // мс перед переполнением (ориг. 0x180001311..0x180001323) → ещё
      // Processing, причём '(' в записи остаётся
      t = Sys::TickMs();
      if (0xFFFFFFFFu - t <= funcTimeout)
        return CPM_Processing;  // [особенность оригинала]
    } else {
      *pStatus = status;
      *pLen = result->len;
      if (result->len != 0 && result->len < REC_BUF_MAX)
        memcpy(pData, result->buf, result->len);
      clearRec(result);
      return CPM_NoError;
    }
    clearRec(result);
    return CPM_Timeout;
  }

  if (isSdoChannel(cmd)) {  // SDO-каналы 0x30..0x3A
    result = req.sdo(cmd, id);
    status = result->status;
    if (status == DEV_EMPTY) {
      if (Sys::TickMs() <= result->t0 + funcTimeout)
        return CPM_Wait;
      result->status = DEV_EMPTY;
      result->len = 0;
    } else if (status == DEV_PROCESSING) {
      t = Sys::TickMs();
      result->status = DEV_EMPTY;
      if (t <= result->t0 + funcTimeout)
        return CPM_Processing;
      result->len = 0;
    } else {
      *pStatus = status;
      *pLen = result->len;
      if (result->len != 0 && result->len < REC_BUF_MAX)
        memcpy(pData, result->buf, result->len);
      clearRec(result);  // [оригинал] free был без проверки на NULL — эквивалентно
      return CPM_NoError;
    }
    result->t0 = 0;
    result->flag = REC_FREE;  // [особенность оригинала] buf не освобождается
    return CPM_Timeout;
  }

  if (cmd >= 0x40) {  // события 0x40..0x42
    evt = &hub.evt[cmd - 0x40];
    status = evt->status;
    if (status == DEV_EMPTY) {
      if (Sys::TickMs() <= evt->t0 + funcTimeout)
        return CPM_Wait;
      evt->status = DEV_EMPTY;
    } else if (status == DEV_PROCESSING) {
      t = Sys::TickMs();
      evt->status = DEV_EMPTY;
      if (t <= evt->t0 + funcTimeout)
        return CPM_Processing;
      evt->data = 0;
    } else {
      *pStatus = status;
      *pLen = 1;
      pData[0] = evt->data;
      evt->t0 = 0;
      evt->flag = REC_FREE;
      evt->data = 0;
      evt->status = DEV_EMPTY;
      return CPM_NoError;
    }
    evt->data = 0;
    evt->t0 = 0;
    evt->flag = REC_FREE;
    return CPM_Timeout;
  }

  return CPM_Timeout;
}

// Стандартный цикл ожидания ответа (семантика всех ожидающих функций).
//   result==0 и status != '(' → доставлено (данные в buf) → 0
//   Processing → cancelRequest, неудача → выход; иначе Sleep(1)
//   Wait       → Sleep(1) если block, иначе выход
//   Timeout и пр. → выход с кодом
uint16_t Protocol::waitResponse(uint16_t cmd, uint16_t id, WaitMode block, uint8_t *pSt, uint32_t *pLen, uint8_t *buf) {
  uint8_t stScratch, bufScratch[1100];
  uint32_t lenScratch;
  uint16_t result;

  if (!pSt)
    pSt = &stScratch;
  if (!pLen)
    pLen = &lenScratch;
  if (!buf)
    buf = bufScratch;

  for (;;) {
    result = checkResponse(cmd, id, pSt, pLen, buf);
    if (result == CPM_NoError) {
      if (*pSt != DEV_PROCESSING)  // '(' — обработка не завершена
        return CPM_NoError;
    } else if (result == CPM_Processing) {
      // [оригинал] при неудаче отмены пробрасывается РЕЗУЛЬТАТ отмены
      // (напр. CPM_UnknowCmd для классов без кадра отмены)
      uint16_t c = cancelRequest(cmd, id);
      if (c != 0)
        return c;
      if (!block) {  // [оригинал] non-block: Sleep(1) и 40 без повторного опроса
        Sys::MsSleep(1);
        return CPM_Wait;
      }
    } else if (result == CPM_Wait) {
      if (!block)
        return result;
    } else {
      return result;
    }
    Sys::MsSleep(1);
  }
}

// Пометить запись, отправить кадр, послать отмену предыдущего запроса.
// [оригинал] результаты ComWrite и CancelRequest пробрасываются как есть
// (ComWrite: 39/38; CancelRequest: 13 для классов без кадра отмены).
// ignoreWriteErr: true — ошибка записи игнорируется (ScanNode, [оригинал]).
uint16_t Protocol::sendMarked(const uint8_t *frame, uint16_t frameLen, uint16_t cmd, uint16_t recId, RequestRecord *rec,
                              bool ignoreWriteErr) {
  uint16_t result, c;
  if (rec)
    markPending(rec);
  result = link.write(frameLen, frame);
  if (result != 0 && !ignoreWriteErr)
    return result;
  c = cancelRequest(cmd, recId);
  if (c != 0)
    return c;
  return CPM_NoError;
}

// «Пустая» команда (без данных в ответе): pre-check → mark/TX/cancel → (block) ждём.
// [оригинал] non-block после успешной отправки возвращает CPM_Processing (41),
// при доставке — байт статуса устройства.
uint16_t Protocol::cmdVoid(uint8_t cmd, uint16_t id, int idBytes, const uint8_t *params, uint16_t nParams, RequestRecord *rec,
                           WaitMode block, bool ignoreWriteErr, uint8_t *data) {
  return cmdVoidTx(cmd, id, id, idBytes, params, nParams, rec, block, ignoreWriteErr, data);
}

// То же с раздельными id: кадр строится с txId, запись/отмена/ожидание — по recId
// (динамический PDO: в кадре идёт параметр Node, запись адресуется COB-ID).
uint16_t Protocol::cmdVoidTx(uint8_t cmd, uint16_t recId, uint16_t txId, int idBytes, const uint8_t *params,
                             uint16_t nParams, RequestRecord *rec, WaitMode block, bool ignoreWriteErr, uint8_t *data) {
  uint8_t tx[1100], status;
  uint16_t n, result;

  if (rec && rec->flag == REC_PENDING) {  // запрос уже в полёте — дожидаемся
    result = waitResponse(cmd, recId, block, &status, NULL, data);
    if (result != 0)
      return result;
    return status;  // [оригинал] байт статуса
  }
  n = buildFrame(tx, cmd, txId, idBytes, params, nParams);
  result = sendMarked(tx, n, cmd, recId, rec, ignoreWriteErr);
  if (result != 0)
    return result;
  if (!block)
    return CPM_Processing;  // «принято, выполняется»
  result = waitResponse(cmd, recId, block, &status, NULL, data);
  if (result != 0)
    return result;
  return status;
}

// Команда с ответом: при доставке возвращает 0 и заполняет *pSt/*pLen/data.
// [оригинал] для не-block успешной отправки: CPM_Processing (41), *pSt = 0xFF.
uint16_t Protocol::cmdData(uint8_t cmd, uint16_t id, int idBytes, const uint8_t *params, uint16_t nParams, RequestRecord *rec,
                           WaitMode block, bool ignoreWriteErr, uint8_t *data, uint32_t *pLen, uint8_t *pSt) {
  uint8_t tx[1100];
  uint16_t n, result;

  *pSt = DEV_EMPTY;
  *pLen = 0;
  if (rec && rec->flag == REC_PENDING)
    return waitResponse(cmd, id, block, pSt, pLen, data);
  n = buildFrame(tx, cmd, id, idBytes, params, nParams);
  result = sendMarked(tx, n, cmd, id, rec, ignoreWriteErr);
  if (result != 0)
    return result;
  if (block)
    return waitResponse(cmd, id, block, pSt, pLen, data);
  return CPM_Processing;
}

// Дождаться подтверждения устройства на ответ slave-мастера (0x41/0x42):
// доставка -> байт статуса подтверждения; '(' -> отмена (при её неудаче —
// код отмены); таймаут -> CPM_Timeout (35). [оригинал 0x18000a9b7 / 0x18000ab55]
uint16_t Protocol::waitAck(uint16_t cmd) {
  uint8_t status, data[10] = {0};
  uint32_t len;
  uint16_t result, c;

  for (;;) {
    result = checkResponse(cmd, 0, &status, &len, data);
    if (result == CPM_NoError)
      return status;
    if (result == CPM_Processing) {
      c = cancelRequest(cmd, 0);
      if (c != 0)
        return c;
    } else if (result != CPM_Wait) {
      return result;
    }
    Sys::MsSleep(1);
  }
}
