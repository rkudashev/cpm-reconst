# CMake-сборка реконструкции I7565CPM: DLL + дифференциальный харнесс.
# Инструменты в образе cpm-dev (см. re_scripts/Dockerfile.cpm-dev); toolchain —
# re_scripts/mingw.toolchain.cmake; удобная обёртка — re_scripts/build_cmake.sh.
#
# Артефакты кладутся туда, где их ждут дифференциальные тесты:
#   I7565CPM_reconstructed/I7565CPM_rebuilt.dll   (NEW_DLL в test/run_all.py)
#   I7565CPM_reconstructed/test/testharness.exe   (HARNESS   в test/run_all.py)
# Тест прогоняется на хосте (run_all.py), поэтому сборке wine не нужен.
cmake_minimum_required(VERSION 3.16)
project(I7565CPM LANGUAGES CXX)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")

# ---------------------------------------------------------------- DLL (ординалы 1..78)
# Реализации ядра вынесены в .cpp; *.hpp — только контракты (кроме шаблона Queue).
add_library(I7565CPM_rebuilt SHARED
    I7565CPM.cpp
    WinDll.cpp
    Protocol.cpp        # ядро протокола (Protocol.hpp)
    ProtocolDefs.cpp    # словарь: диапазоны классов, le-хелперы (ProtocolDefs.hpp)
    ReqTable.cpp        # таблицы записей ожидания (ReqTable.hpp)
    EventHub.cpp        # события/ISR/очереди (EventHub.hpp)
    ComPort.cpp         # транспорт: COM-порт (ComPort.hpp)
    Eds.cpp             # парсер EDS + EdsRunner (Eds.hpp)
    Thread.cpp          # обёртка потоков (Thread.hpp)
    Sys.cpp             # MsSleep/TickMs (Sys.hpp)
    I7565CPM.def            # mingw-ld принимает .def прямо на линковке
)
target_compile_features(I7565CPM_rebuilt PRIVATE cxx_std_17)
set_target_properties(I7565CPM_rebuilt PROPERTIES PREFIX "")   # имя: I7565CPM_rebuilt.dll, без lib-
target_compile_definitions(I7565CPM_rebuilt PRIVATE I7565CPM_API_EXPORTS)
target_compile_options(I7565CPM_rebuilt PRIVATE -O1 -Wall -Wextra -Werror)
# std::thread (Thread.cpp) тянет winpthreads; -static втащивает libgcc/
# libstdc++/libwinpthread статически (msvcrt.dll остаётся обычным импортом).
# -Wl,-Bstatic,-lwinpthread,-Bdynamic здесь не годится: LINK_FLAGS попадают
# раньше объектов, архив обрабатывается до появления неразрешённых
# pthread-символов, а неявный динамический -lwinpthread gcc добавляет в конце.
target_link_options(I7565CPM_rebuilt PRIVATE -static)
target_link_libraries(I7565CPM_rebuilt PRIVATE winmm)   # timeBeginPeriod в WinDll.cpp

# ---------------------------------------------------------------- тестовый харнесс
add_executable(testharness
    test/harness.cpp
    test/scenarios.cpp
    test/scenarios_real.cpp)
target_compile_features(testharness PRIVATE cxx_std_14)
target_compile_options(testharness PRIVATE -O1 -Wall -Wextra -Werror)
target_link_options(testharness PRIVATE -static-libgcc -static-libstdc++)
set_target_properties(testharness PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/test")

# ---------------------------------------------------------------- статанализ: cppcheck (профиль C++)
# cppcheck 2.17 из cpm-dev (/usr/local/bin): Debian-овский 2.10 не имеет --report-type.
# --report-type проверок не добавляет — подписывает находки ядра номерами правил и
# классификацией (Required/Advisory) по встроенной таблице соответствия.
# Стандарт выбирается кэш-переменной CPPCHECK_REPORT_TYPE; MISRA C:2012 (аддон для C)
# сознательно не используется. Прогон: cmake --build build-mingw --target cppcheck
find_program(CPPCHECK_EXECUTABLE cppcheck)
if(NOT CPPCHECK_EXECUTABLE)
    message(FATAL_ERROR "cppcheck не найден (в образе cpm-dev: /usr/local/bin/cppcheck 2.17)")
endif()
set(CPPCHECK_REPORT_TYPE "autosar" CACHE STRING
    "Стандарт для подписывания находок cppcheck: autosar | misra-cpp-2023 | misra-cpp-2008 | cert-cpp-2016 | normal")
set_property(CACHE CPPCHECK_REPORT_TYPE PROPERTY STRINGS
    autosar misra-cpp-2023 misra-cpp-2008 cert-cpp-2016 normal)
add_custom_target(cppcheck
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/cppcheck-bdd"
    COMMAND ${CPPCHECK_EXECUTABLE}
        --enable=warning,style,performance,portability
        --report-type=${CPPCHECK_REPORT_TYPE}
        --std=c++17 --platform=win64 --inline-suppr --quiet
        --cppcheck-build-dir=${CMAKE_BINARY_DIR}/cppcheck-bdd
        -I ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "cppcheck: профиль C++, report-type=${CPPCHECK_REPORT_TYPE}"
    VERBATIM)
