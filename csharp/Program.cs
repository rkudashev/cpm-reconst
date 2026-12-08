// Program.cs — мини-демо класс CpmContext над I7565CPM_rebuilt.dll.
//
// Запуск:
//   CpmDemo.exe                     — демо без железа: версия, два независимых
//                                     контекста, коды ошибок на несуществующем порте
//   CpmDemo.exe <ComPort> [Node]    — с адаптером: полный цикл
//                                     (InitMaster -> прошивка -> SDO -> Shutdown)
//   CpmDemo.exe --dll <папка DLL> <ComPort> [Node]
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using I7565Cpm;

class Program
{
    const ushort DemoSdoIndex = 0x1000;   // объект для примера SDO-чтения
    const byte   DemoSdoSub   = 0;
    const int    RDataSize    = 1100;    // буфер ответа, как в каркасе

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetDllDirectory(string lpPathName);

    static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        // отделить --dll от остальных аргументов
        var rest = new System.Collections.Generic.List<string>(args);
        string dllDir = null;
        for (int i = 0; i < rest.Count - 1; i++)
            if (rest[i] == "--dll") { dllDir = Path.GetFullPath(rest[i + 1]); rest.RemoveRange(i, 2); break; }
        if (dllDir == null) dllDir = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
        SetDllDirectory(dllDir);
        Console.WriteLine("DLL: " + Path.Combine(dllDir, CpmRaw.DllName));

        byte comPort = rest.Count >= 1 ? byte.Parse(rest[0]) : (byte)0;
        byte node    = rest.Count >= 2 ? byte.Parse(rest[1]) : (byte)5;

        Console.WriteLine("GetVersion -> {0}", CpmContext.DllVersion());

        // --- два независимых контекста: создаём и удаляем как обычные объекты ---
        using (var a = CpmContext.Create())
        using (var b = CpmContext.Create())
        {
            Console.WriteLine("два контекста созданы (CreateContext -> 0, экземпляры независимы)");

            // ошибки SDK — исключения с кодом и именем
            try
            {
                a.InitMaster(99, node);       // COM99 не существует
            }
            catch (CpmException ex)
            {
                Console.WriteLine("InitMaster(COM99) -> код {0} ({1})  [ожидается 2 = OpenComErr]",
                                  ex.Code, ex.ErrorName);
            }

            // чужой порт на живом контексте — тоже ошибка SDK (7 = MasterNotInit)
            Console.WriteLine("ShutdownMaster(COM99) -> {0}",
                              Err.Name(CpmRaw.ShutdownMaster(a.Handle, 99)));
        }   // Dispose -> DestroyContext для обоих
        Console.WriteLine("оба контекста уничтожены (Dispose -> DestroyContext)");

        if (comPort == 0)
        {
            Console.WriteLine("(для работы с адаптером: CpmDemo.exe <ComPort> [Node])");
            return 0;
        }

        // --- с адаптером: полный цикл через Connect ---
        try
        {
            using (var c = CpmContext.Connect(comPort, node))
            {
                Console.WriteLine("InitMaster(COM{0}, node={1}) -> 0", comPort, node);

                ushort ver;
                ushort r = c.GetFirmwareVersion(out ver);
                Console.WriteLine("GetFirmwareVersion -> {0}, прошивка узла 0x{1:X4}", r, ver);

                var buf = new byte[RDataSize];
                uint len = c.ReadSdo(node, DemoSdoIndex, DemoSdoSub, buf);
                Console.Write("SDOReadData(0x{0:X4}:{1}) -> 0, len={2} data=[",
                              DemoSdoIndex, DemoSdoSub, len);
                for (uint i = 0; i < len && i < (uint)buf.Length; i++)
                    Console.Write("{0:X2} ", buf[i]);
                Console.WriteLine("]");

                c.Shutdown();
                Console.WriteLine("Shutdown -> 0");
            }
        }
        catch (CpmException ex)
        {
            Console.WriteLine("ошибка SDK: {0} -> {1} ({2})", ex.Operation, ex.Code, ex.ErrorName);
            return 2;
        }
        return 0;
    }
}
