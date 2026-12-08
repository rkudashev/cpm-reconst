// CpmContext.cs — «нормальный» класс над контекстом DLL.
// Один экземпляр = один CPM_CTX = один привязанный COM-порт (см. ComPort.hpp).
// Создание: CpmContext.Create() / CpmContext.Connect(port, node).
// Удаление: Dispose() (или using) -> I7565CPM_DestroyContext; финализатор
// подстрахует, если Dispose забыли. Порт запоминается при InitMaster и
// подставляется во все последующие вызовы автоматически.
using System;

namespace I7565Cpm
{
    public sealed class CpmContext : IDisposable
    {
        private readonly SafeCpmCtx _h;
        private byte _port;                 // привязанный порт; 0 = не привязан

        /// Сырой хэндл для прямых вызовов низкоуровневого слоя (CpmRaw.*).
        public SafeCpmCtx Handle { get { return _h; } }

        private CpmContext(IntPtr raw)
        {
            _h = new SafeCpmCtx(raw);
        }

        /// Просто создать контекст (без привязки порта).
        public static CpmContext Create()
        {
            IntPtr raw;
            ushort r = CpmRaw.CreateContext(out raw);
            if (r != Err.NoError)
                throw new CpmException("CreateContext", r);
            return new CpmContext(raw);
        }

        /// Создать контекст и сразу привязать порт (InitMaster).
        public static CpmContext Connect(byte comPort, byte node, byte baudRate = 3)
        {
            var c = Create();
            try
            {
                c.InitMaster(comPort, node, baudRate);
                return c;
            }
            catch
            {
                c.Dispose();
                throw;
            }
        }

        /// Привязать COM-порт к контексту (первый вызов — привязка, см. ComPort.hpp).
        public void InitMaster(byte comPort, byte node, byte baudRate = 3, bool block = true)
        {
            ushort r = CpmRaw.InitMaster(_h, comPort, node, baudRate, (byte)(block ? 1 : 0));
            if (r != Err.NoError)
                throw new CpmException("InitMaster", r);
            _port = comPort;               // DLL запомнила привязку — используем дальше
        }

        /// Версия DLL (не зависит от контекста).
        public static ushort DllVersion()
        {
            return CpmRaw.GetVersion();
        }

        public void SetFunctionTimeout(uint ms)
        {
            RequirePort();
            CpmRaw.SetFunctionTimeout(_h, _port, ms);
        }

        /// Отвязать порт и очистить состояние контекста (очереди и записи — да,
        /// BootUp-счётчики — нет, особенность оригинала).
        public void Shutdown()
        {
            RequirePort();
            ushort r = CpmRaw.ShutdownMaster(_h, _port);
            if (r != Err.NoError)
                throw new CpmException("ShutdownMaster", r);
        }

        public ushort GetFirmwareVersion(out ushort firVer, bool block = true)
        {
            RequirePort();
            return CpmRaw.GetFirmwareVersion(_h, _port, out firVer, (byte)(block ? 1 : 0));
        }

        /// SDO-чтение: буфер предоставляет вызывающий; возвращает фактическую длину.
        public uint ReadSdo(byte node, ushort index, byte subIndex, byte[] buffer, bool block = true)
        {
            RequirePort();
            uint len;
            ushort r = CpmRaw.SDOReadData(_h, _port, node, index, subIndex,
                                          out len, buffer, (byte)(block ? 1 : 0));
            if (r != Err.NoError)
                throw new CpmException("SDOReadData", r);
            return len;
        }

        /// SDO-запись: возвращает длину ответа устройства.
        public ushort WriteSdo(byte node, ushort index, byte subIndex, byte[] tData, byte[] rBuffer, bool block = true)
        {
            RequirePort();
            ushort rdLen;
            ushort r = CpmRaw.SDOWriteData(_h, _port, node, index, subIndex,
                                           (uint)tData.Length, tData, out rdLen, rBuffer,
                                           (byte)(block ? 1 : 0));
            if (r != Err.NoError)
                throw new CpmException("SDOWriteData", r);
            return rdLen;
        }

        /// Загрузить конфигурацию узла из EDS-файла (async/block — семантика SDK).
        public ushort EdsLoad(string filePath, byte node, ushort delayTime = 0, ushort resTimeout = 1000,
                              bool block = true)
        {
            RequirePort();
            return CpmRaw.EdsLoad(_h, _port, node, filePath, delayTime, resTimeout,
                                  (byte)(block ? 1 : 0));
        }

        /// BootUp-событие после AddNode: false — очередь пуста (CPM_DataEmpty).
        public bool TryGetBootUp(out byte comPort, out byte node)
        {
            ushort r = CpmRaw.GetBootUpNodeAfterAdd(_h, out comPort, out node);
            if (r == Err.NoError) return true;
            if (r == Err.DataEmpty) return false;
            throw new CpmException("GetBootUpNodeAfterAdd", r);
        }

        private void RequirePort()
        {
            if (_port == 0)
                throw new InvalidOperationException(
                    "Порт не привязан: сначала InitMaster/Connect (в DLL это вернуло бы MasterNotInit)");
        }

        // --- жизненный цикл -------------------------------------------------

        public void Dispose()
        {
            _h.Dispose();                  // SafeHandle вызовет DestroyContext ровно один раз
            GC.SuppressFinalize(this);
        }

        ~CpmContext()
        {
            Dispose();
        }
    }
}
