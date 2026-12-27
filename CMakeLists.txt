# CMake-сборка реконструкции I7565CPM: DLL/.so + дифференциальный харнесс.
# ЧЕТЫРЕ конфигурации — CMakePresets.json:
#   win64   — Windows x64 (mingw-w64, кросс): I7565CPM_rebuilt.dll + testharness.exe
#   win32   — Windows x86 (mingw-w64, кросс): build/win32/I7565CPM_rebuilt.dll
#   linux64 — Linux x64 (хостовый g++):       build/linux64/libI7565CPM_rebuilt.so
#   linux32 — Linux x86 (g++ -m32, multilib): build/linux32/libI7565CPM_rebuilt.so
# Каталоги сборки — свои для каждой конфигурации, внутри проекта: build/<пресет>.
#
# Инструменты в образе cpm-dev (см. re_scripts/Dockerfile.cpm-dev); тулчейны —
# re_scripts/*.toolchain.cmake; удобная обёртка — re_scripts/build_cmake.sh:
#   sh re_scripts/build_cmake.sh                 # win64: DLL + testharness.exe
#   sh re_scripts/build_cmake.sh win32           # win32: только DLL
#   sh re_scripts/build_cmake.sh linux64         # linux64: .so
#   sh re_scripts/build_cmake.sh win64 cppcheck  # статанализ
#
# Артефакт win64 кладётся туда, где его ждут дифференциальные тесты:
#   I7565CPM_reconstructed/I7565CPM_rebuilt.dll   (NEW_DLL в test/run_all.py)
#   I7565CPM_reconstructed/test/testharness.exe   (HARNESS   в test/run_all.py)
# Прочие конфигурации пишут артефакты в свой build-каталог (не мешают win64).
# Покрытие: отдельный каталог build/cov (перезаписывает те же артефакты, что и
# win64 — после него пересобрать win64 с --clean-first).
# Тест прогоняется на Windows-хосте (run_all.py); Linux-сборки — ядро протокола
# для статанализа (valgrind) и будущих портов, харнесс на них не собирается
# (test/ целиком на windows.h).
cmake_minimum_required(VERSION 3.16)
project(I7565CPM LANGUAGES CXX)

# ---------------------------------------------------------------- выбор платформы
# Платформенные реализации (транспорт, системные примитивы, точка входа) —
# по одной папке на ОС, без #ifdef: platform/win/*.cpp | platform/linux/*.cpp.
# Ядро (Protocol/ReqTable/EventHub/Eds/Thread/I7565CPM) — платформенно-нейтральное.
if(WIN32)  # CMAKE_SYSTEM_NAME=Windows (native или mingw-кросс)
  set(PLATFORM_DIR platform/win)
else()
  set(PLATFORM_DIR platform/linux)
endif()

# ---------------------------------------------------------------- библиотека (ординалы 1..78)
set(LIB_SOURCES
    I7565CPM.cpp          # экспортируемые функции C-API
    CpmCtx.cpp            # сеанс мастера: CPM_CTX (CpmCtx.hpp)
    Protocol.cpp          # ядро протокола (Protocol.hpp)
    ProtocolDefs.cpp      # словарь: диапазоны классов, le-хелперы (ProtocolDefs.hpp)
    ReqTable.cpp          # таблицы записей ожидания (ReqTable.hpp)
    EventHub.cpp          # события/ISR/очереди (EventHub.hpp)
    Framer.cpp            # сборщик кадров потока приёма (Framer.hpp)
    EdsConfig.cpp         # сценарий конфигурирования узла по EDS (EdsLoad)
    Eds.cpp               # парсер EDS + EdsRunner (Eds.hpp)
    Thread.cpp            # обёртка потоков: std::thread (Thread.hpp)
    ${PLATFORM_DIR}/ComPort.cpp  # транспорт: COM-порт (ComPort.hpp)
    ${PLATFORM_DIR}/Sys.cpp      # MsSleep/TickMs/CRT-шимы (Sys.hpp)
)
if(WIN32)
  list(APPEND LIB_SOURCES
      ${PLATFORM_DIR}/WinDll.cpp  # DllMain + timeBeginPeriod
      I7565CPM.def                # mingw-ld принимает .def прямо на линковке
  )
else()
  list(APPEND LIB_SOURCES
      ${PLATFORM_DIR}/LinuxSo.cpp  # constructor/destructor .so
  )
endif()

add_library(I7565CPM_rebuilt SHARED ${LIB_SOURCES})
target_compile_features(I7565CPM_rebuilt PRIVATE cxx_std_17)
target_compile_options(I7565CPM_rebuilt PRIVATE -O1 -Wall -Wextra -Werror)
# quoted-инклюдам из platform/win|linux нужен корень проекта в путях поиска
target_include_directories(I7565CPM_rebuilt PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

if(WIN32)
  set_target_properties(I7565CPM_rebuilt PROPERTIES PREFIX "")   # имя: I7565CPM_rebuilt.dll
  target_compile_definitions(I7565CPM_rebuilt PRIVATE I7565CPM_API_EXPORTS)
  # -static вшивает libgcc/libstdc++/libwinpthread (std::thread из Thread.cpp);
  # -Wl,-Bstatic,-lwinpthread,-Bdynamic не годится: LINK_FLAGS обрабатываются
  # раньше объектов, а неявный динамический -lwinpthread gcc добавляет в конце.
  target_link_options(I7565CPM_rebuilt PRIVATE -static)
  target_link_libraries(I7565CPM_rebuilt PRIVATE winmm)   # timeBeginPeriod в WinDll.cpp
  if(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
    # Только win64: артефакты — там, где их ждут дифференциальные тесты.
    set_target_properties(I7565CPM_rebuilt PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")

    # ---------------------------------------------------------------- тестовый харнесс
    # (test/ целиком на windows.h — на Linux и win32 не собирается)
    add_executable(testharness
        test/harness.cpp
        test/scenarios.cpp
        test/scenarios_real.cpp)
    target_compile_features(testharness PRIVATE cxx_std_14)
    target_compile_options(testharness PRIVATE -O1 -Wall -Wextra -Werror)
    target_link_options(testharness PRIVATE -static-libgcc -static-libstdc++)
    set_target_properties(testharness PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/test")
  endif()
else()
  # Linux: .so в build-каталоге; наружу — только I7565CPM_* (visibility в шапке
  # I7565CPM.h), внутренние классы ядра не экспортируются.
  target_compile_options(I7565CPM_rebuilt PRIVATE -fvisibility=hidden)
endif()

# ---------------------------------------------------------------- статанализ: cppcheck (профиль C++)
# cppcheck 2.17 из cpm-dev (/usr/local/bin): Debian-овский 2.10 не имеет --report-type.
# --report-type проверок не добавляет — подписывает находки ядра номерами правил и
# классификацией (Required/Advisory) по встроенной таблице соответствия.
# Стандарт выбирается кэш-переменной CPPCHECK_REPORT_TYPE; MISRA C:2012 (аддон для C)
# сознательно не используется. Прогон: cmake --build build/win64 --target cppcheck
find_program(CPPCHECK_EXECUTABLE cppcheck)
if(NOT CPPCHECK_EXECUTABLE)
    message(FATAL_ERROR "cppcheck не найден (в образе cpm-dev: /usr/local/bin/cppcheck 2.17)")
endif()
set(CPPCHECK_REPORT_TYPE "autosar" CACHE STRING
    "Стандарт для подписывания находок cppcheck: autosar | misra-cpp-2023 | misra-cpp-2008 | cert-cpp-2016 | normal")
set_property(CACHE CPPCHECK_REPORT_TYPE PROPERTY STRINGS
    autosar misra-cpp-2023 misra-cpp-2008 cert-cpp-2016 normal)
# Анализируется платформа ТЕКУЩЕЙ сборки (чужая папка platform/* исключается:
# cppcheck гоняется с --platform=win64,.termios-файлы другой ОС дают шум).
if(WIN32)
  set(CPPCHECK_EXCLUDE -i ${CMAKE_CURRENT_SOURCE_DIR}/platform/linux)
else()
  set(CPPCHECK_EXCLUDE -i ${CMAKE_CURRENT_SOURCE_DIR}/platform/win)
endif()
# Каталоги сборки лежат внутри проекта — из анализа они исключаются (иначе
# cppcheck уйдёт в CMakeFiles и собственный кэш). Отсутствующий build/ не мешает.
list(APPEND CPPCHECK_EXCLUDE -i ${CMAKE_CURRENT_SOURCE_DIR}/build)
add_custom_target(cppcheck
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/cppcheck-bdd"
    COMMAND ${CPPCHECK_EXECUTABLE}
        --enable=warning,style,performance,portability
        --report-type=${CPPCHECK_REPORT_TYPE}
        --std=c++17 --platform=win64 --inline-suppr --quiet
        --cppcheck-build-dir=${CMAKE_BINARY_DIR}/cppcheck-bdd
        -I ${CMAKE_CURRENT_SOURCE_DIR}
        ${CPPCHECK_EXCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "cppcheck: профиль C++, report-type=${CPPCHECK_REPORT_TYPE}"
    VERBATIM)
