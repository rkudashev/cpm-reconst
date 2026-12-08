@echo off
rem Сборка мини-демо CpmDemo.exe (нужен только .NET Framework 4 — csc входит в состав Windows).
rem Запуск после сборки:  CpmDemo.exe [<ComPort> [Node]]   или   CpmDemo.exe --dll <путь к папке DLL>
"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" -nologo -warn:4 -codepage:65001 -optimize+ -out:CpmDemo.exe -t:exe I7565Cpm.cs CpmContext.cs Program.cs
