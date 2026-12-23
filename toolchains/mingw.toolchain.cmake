# Кросс-компиляция PE x64 через mingw-w64 — toolchain для cmake-сборок проекта.
# Использование: cmake -DCMAKE_TOOLCHAIN_FILE=<путь>/mingw.toolchain.cmake ...
# Компилятор — linux-хостовый (порождает PE), поэтому cmake-проверки работают
# без wine; wine нужен только для запуска собранного (покрытие и т.п.).
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

set(CMAKE_C_COMPILER   x86_64-w64-mingw32-gcc)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++)
set(CMAKE_AR           x86_64-w64-mingw32-ar)
set(CMAKE_RANLIB       x86_64-w64-mingw32-ranlib)
set(CMAKE_STRIP        x86_64-w64-mingw32-strip)
set(CMAKE_RC_COMPILER  x86_64-w64-mingw32-windres)
