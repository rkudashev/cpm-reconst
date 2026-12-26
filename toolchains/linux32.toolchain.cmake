# Linux 32 бита: хостовый gcc + -m32 (нужны gcc/g++-multilib — есть в cpm-dev).
# Пресет linux32 (CMakePresets.json) / build_cmake.sh linux32.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR i686)

set(CMAKE_C_COMPILER   gcc)
set(CMAKE_CXX_COMPILER g++)

set(CMAKE_C_FLAGS_INIT    "-m32")
set(CMAKE_CXX_FLAGS_INIT  "-m32")
set(CMAKE_EXE_LINKER_FLAGS_INIT    "-m32")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-m32")
