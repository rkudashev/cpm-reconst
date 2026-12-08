// I7565Cpm.cs — низкоуровневый P/Invoke-слой над I7565CPM_rebuilt.dll.
// Соответствие типов с I7565CPM.h:
//   uint8_t -> byte, uint16_t -> ushort, uint32_t -> uint,
//   CPM_CTX* -> SafeCpmCtx (SafeHandle: marshaler держит хэндл живым на время
//   нативного вызова и освобождает его в финализаторе, если забыли Dispose),
//   char* -> LPStr, массивы -> byte[].
// Для повседневной работы используй CpmContext (см. CpmContext.cs) —
// этот слой нужен, только если нужен «сырой» ushort-код вместо исключений.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace I7565Cpm
{
    /// Коды ошибок SDK (из I7565CPM.h).
    public static class Err
    {
        public const ushort NoError       = 0;
        public const ushort OpenComErr    = 2;
        public const ushort ComPortErr    = 3;
        public const ushort MasterFull    = 4;
        public const ushort MasterInitErr = 6;
        public const ushort MasterNotInit = 7;
        public const ushort NodeErr       = 9;
        public const ushort NodeExist     = 10;
        public const ushort TxBusy        = 12;
        public const ushort UnknowCmd     = 13;
        public const ushort CmdReceErr    = 14;
        public const ushort DataEmpty     = 15;
        public const ushort MemAllocErr   = 16;
        public const ushort Timeout       = 35;
        public const ushort Wait          = 40;
        public const ushort Processing    = 41;

        public static string Name(ushort code)
        {
            switch (code)
            {
                case NoError:       return "NoError";
                case OpenComErr:    return "OpenComErr";
                case ComPortErr:    return "ComPortErr";
                case MasterFull:    return "MasterFull";
                case MasterInitErr: return "MasterInitErr";
                case MasterNotInit: return "MasterNotInit";
                case NodeErr:       return "NodeErr";
                case NodeExist:     return "NodeExist";
                case TxBusy:        return "TxBusy";
                case UnknowCmd:     return "UnknowCmd";
                case CmdReceErr:    return "CmdReceErr";
                case DataEmpty:     return "DataEmpty";
                case MemAllocErr:   return "MemAllocErr";
                case Timeout:       return "Timeout";
                case Wait:          return "Wait";
                case Processing:    return "Processing";
                default:            return "?";
            }
        }
    }

    /// SafeHandle вокруг CPM_CTX: освобождение — I7565CPM_DestroyContext.
    /// (прямой наследник SafeHandle: у in-box csc нет SafeHandleZeroOrMinusOneIsInvalid)
    public sealed class SafeCpmCtx : SafeHandle
    {
        public SafeCpmCtx() : base(IntPtr.Zero, true) {}
        public SafeCpmCtx(IntPtr preexisting) : base(IntPtr.Zero, true) { SetHandle(preexisting); }

        public override bool IsInvalid
        {
            get { return handle == IntPtr.Zero; }   // нулевой = не освобождать (наш «пустой»)
        }

        protected override bool ReleaseHandle()
        {
            try { return CpmRaw.DestroyContext(handle) == Err.NoError; }
            catch { return false; }   // финализатор при выгруженной DLL — не бросать
        }
    }

    /// Низкоуровневые импорты. Коды ошибок возвращаются как есть.
    public static class CpmRaw
    {
        public const string DllName = "I7565CPM_rebuilt.dll";
        const string Dll = DllName;
        const CallingConvention CC_ = System.Runtime.InteropServices.CallingConvention.StdCall;

        [DllImport(Dll, EntryPoint = "I7565CPM_GetVersion", CallingConvention = CC_)]
        public static extern ushort GetVersion();

        [DllImport(Dll, EntryPoint = "I7565CPM_CreateContext", CallingConvention = CC_)]
        public static extern ushort CreateContext(out IntPtr ctx);

        [DllImport(Dll, EntryPoint = "I7565CPM_DestroyContext", CallingConvention = CC_)]
        public static extern ushort DestroyContext(IntPtr ctx);

        [DllImport(Dll, EntryPoint = "I7565CPM_SetFunctionTimeout", CallingConvention = CC_)]
        public static extern void SetFunctionTimeout(SafeCpmCtx ctx, byte comPort, uint funTimeout);

        [DllImport(Dll, EntryPoint = "I7565CPM_InitMaster", CallingConvention = CC_)]
        public static extern ushort InitMaster(SafeCpmCtx ctx, byte comPort, byte node,
                                               byte baudRate, byte blockMode);

        [DllImport(Dll, EntryPoint = "I7565CPM_ShutdownMaster", CallingConvention = CC_)]
        public static extern ushort ShutdownMaster(SafeCpmCtx ctx, byte comPort);

        [DllImport(Dll, EntryPoint = "I7565CPM_GetFirmwareVersion", CallingConvention = CC_)]
        public static extern ushort GetFirmwareVersion(SafeCpmCtx ctx, byte comPort,
                                                       out ushort firVer, byte blockMode);

        [DllImport(Dll, EntryPoint = "I7565CPM_SDOReadData", CallingConvention = CC_)]
        public static extern ushort SDOReadData(SafeCpmCtx ctx, byte comPort, byte node, ushort index,
                                                byte subIndex, out uint rdLen, byte[] rData, byte blockMode);

        // У SDO-записи RDLen — uint16_t (в чтении uint32_t — асимметрия SDK).
        [DllImport(Dll, EntryPoint = "I7565CPM_SDOWriteData", CallingConvention = CC_)]
        public static extern ushort SDOWriteData(SafeCpmCtx ctx, byte comPort, byte node, ushort index,
                                                 byte subIndex, uint tdLen, byte[] tData,
                                                 out ushort rdLen, byte[] rData, byte blockMode);

        [DllImport(Dll, EntryPoint = "I7565CPM_EDS_Load", CallingConvention = CC_, CharSet = CharSet.Ansi)]
        public static extern ushort EdsLoad(SafeCpmCtx ctx, byte comPort, byte node, string filePath,
                                            ushort delayTime, ushort resTimeout, byte blockMode);

        [DllImport(Dll, EntryPoint = "I7565CPM_GetBootUpNodeAfterAdd", CallingConvention = CC_)]
        public static extern ushort GetBootUpNodeAfterAdd(SafeCpmCtx ctx, out byte comPort, out byte node);
    }

    /// Ошибка SDK как исключение: код + человекочитаемое имя.
    public class CpmException : Exception
    {
        public ushort Code { get; private set; }
        public string Operation { get; private set; }
        public string ErrorName { get { return Err.Name(Code); } }

        public CpmException(string operation, ushort code)
            : base(string.Format("{0} -> {1} ({2})", operation, code, Err.Name(code)))
        {
            Operation = operation;
            Code = code;
        }
    }
}
