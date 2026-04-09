cmake_minimum_required(VERSION 3.20)
project(GameBoosterFailSafe LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Library target (link this into your Game Booster exe) ──────────────────────
add_library(GameBoosterFailSafe STATIC
    GameBoosterFailSafe.cpp
    GameBoosterFailSafe.h
)

target_compile_options(GameBoosterFailSafe PRIVATE
    /W4         # Warning level 4
    /WX         # Warnings as errors
    /EHsc       # C++ exception handling
    /utf-8      # Source and output UTF-8
)

target_link_libraries(GameBoosterFailSafe
    ole32
    oleaut32
    wbemuuid
    advapi32
    shell32
    comsuppw
)

target_compile_definitions(GameBoosterFailSafe PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    UNICODE
    _UNICODE
)

# ── Demo executable (remove in production) ─────────────────────────────────────
add_executable(FailSafeDemo GameBoosterFailSafe.cpp)
target_compile_definitions(FailSafeDemo PRIVATE
    GAMEBOOSTER_FAILSAFE_EXAMPLE
    WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE
)
target_link_libraries(FailSafeDemo
    ole32 oleaut32 wbemuuid advapi32 shell32 comsuppw
)
target_compile_options(FailSafeDemo PRIVATE /W4 /EHsc /utf-8)
