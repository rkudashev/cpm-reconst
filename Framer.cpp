//=========================================================================//
// СБОРЩИК КАДРОВ (реализация)                                              //
//=========================================================================//

#include "Framer.hpp"

#include <string.h>          // memset/memcpy
#include "ProtocolDefs.hpp"  // FRAME_MARK

Framer::Framer(FrameSink sink_, void *ctx) : sink(sink_), sinkCtx(ctx), accLen(0), state(SCAN), rdFail(0) {
  // acc читается только после записи соответствующих байтов, но нулевой
  // старт дешевле, чем «неинициализированное поле» в статанализе (и в
  // оригинале буфер жил в нулях BSS/стека до первого использования).
  memset(acc, 0, sizeof(acc));
}

void Framer::reset(void) {
  accLen = 0;
  state = SCAN;
  rdFail = 0;
}

void Framer::readFailed(void) {
  if (++rdFail == 10) {
    state = SCAN;
    accLen = 0;
    rdFail = 0;
  }
}

void Framer::feed(const uint8_t *rbuf, uint16_t n) {
  uint16_t i = 0;
  bool need_more = false;  // буфер кончился внутри незавершённого кадра — ждём следующее чтение
  while (i < n && !need_more) {
    switch (state) {
      case SCAN:
        if (rbuf[i] != FRAME_MARK) {
          i++;
          break;
        }  // мусор до ':' — пропустить

        if (i == n - 1) {  // ':' — последний байт в буфере
          acc[0] = FRAME_MARK;
          accLen = 1;
          state = GOT_MARK;
          need_more = true;
          break;
        }
        {
          uint8_t lenb = rbuf[i + 1];
          if ((uint16_t)(n - i - 2) < lenb) {  // целого кадра в буфере нет — копим
            accLen = n - i;
            memcpy(acc, rbuf + i, accLen);
            state = PARTIAL;
            need_more = true;
            break;
          }
          sink(sinkCtx, lenb, rbuf + i + 2);
          i = (uint16_t)(i + lenb + 2);
        }
        break;
      case GOT_MARK:
        if ((uint16_t)(n - 1) < rbuf[0]) {  // LEN не доехал целиком
          memcpy(acc + 1, rbuf, n);
          accLen = n + 1;
          state = PARTIAL;
          need_more = true;
          break;
        }
        memcpy(acc + 1, rbuf, rbuf[0] + 1);
        sink(sinkCtx, rbuf[0], acc + 2);
        i = (uint16_t)(i + rbuf[0] + 1);
        state = SCAN;
        accLen = 0;
        break;
      default:  // PARTIAL
        uint16_t need = (uint16_t)(acc[1] - accLen + 2);
        if (need <= (uint16_t)(n - i)) {  // довозит недостающее — кадр собран
          memcpy(acc + accLen, rbuf + i, need);
          sink(sinkCtx, (uint16_t)(accLen + need - 2), acc + 2);
          i = (uint16_t)(i + need);
          state = SCAN;
          accLen = 0;
        } else {  // и этого мало — ждём следующее чтение
          memcpy(acc + accLen, rbuf + i, n - i);
          accLen += n - i;
          need_more = true;
        }
        break;
    }
  }
  rdFail = 0;
}
