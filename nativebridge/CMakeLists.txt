# Only the provider is loaded by ART. Its ELF32 client runs on the existing CPU engine.
find_package(Python3 REQUIRED COMPONENTS Interpreter)
get_filename_component(A32_TOOLCHAIN_BIN "${CMAKE_C_COMPILER}" DIRECTORY)
set(A32_APP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../experiments/app32")
set(A32_GFX_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../experiments/graphics32/guest")
set(A32_TOOLS "${CMAKE_CURRENT_SOURCE_DIR}/../../tools")
file(GLOB NB_GUEST_HEADERS CONFIGURE_DEPENDS "${A32_GFX_DIR}/*.h" "${CMAKE_CURRENT_SOURCE_DIR}/../graphics/*.h")
add_custom_command(OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/nb_payload.h"
    COMMAND "${Python3_EXECUTABLE}" "${A32_TOOLS}/native_bridge_payload.py"
            --bin "${A32_TOOLCHAIN_BIN}" --out "${CMAKE_CURRENT_BINARY_DIR}"
    DEPENDS agent.c pocket_guest.h protocol.h ${NB_GUEST_HEADERS} "${A32_TOOLS}/native_bridge_payload.py"
            "${A32_TOOLS}/build_graphics_probe.py" "${A32_GFX_DIR}/ld.config.txt"
            "${A32_GFX_DIR}/dispatch.S" "${A32_GFX_DIR}/android_log.c"
            "${A32_GFX_DIR}/assets.c" "${A32_GFX_DIR}/looper.c" "${A32_GFX_DIR}/procedures.c"
            ../audio/open_sl_guest.cpp ../audio/open_sl_protocol.h
    VERBATIM)
add_library(a32bridge_runtime SHARED ../audio/open_sl.cpp bridge.cpp runtime.cpp pocket.cpp launch_diagnostics.cpp stop_report.cpp ui.cpp "${CMAKE_CURRENT_BINARY_DIR}/nb_payload.h"
    "${A32_APP_DIR}/android_process.cpp" "${A32_APP_DIR}/sdl_callbacks.cpp")
target_include_directories(a32bridge_runtime PRIVATE "${A32_APP_DIR}" "${CMAKE_CURRENT_BINARY_DIR}"
    ../../experiments/nativebridge42/upstream)
target_link_libraries(a32bridge_runtime PRIVATE a32_graphics a32_guest_jni android log OpenSLES)
target_compile_options(a32bridge_runtime PRIVATE -Wall -Wextra -Wpedantic -Werror -fvisibility=hidden)
target_link_options(a32bridge_runtime PRIVATE -Wl,-z,now -Wl,-z,relro -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/runtime.map")
set_property(TARGET a32bridge_runtime APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/runtime.map")

# The Zygote-side DSO must not depend on Dynarmic, C++ exception handling,
# the app adapter or the graphics stack.
add_library(a32bridge SHARED loader.cpp)
target_include_directories(a32bridge PRIVATE ../../experiments/nativebridge42/upstream)
target_compile_options(a32bridge PRIVATE -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti -fvisibility=hidden)
target_link_libraries(a32bridge PRIVATE dl log)
target_link_options(a32bridge PRIVATE -nostdlib++ -Wl,-z,now -Wl,-z,relro -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map")
set_property(TARGET a32bridge APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/exports.map")
add_dependencies(a32bridge a32bridge_runtime)
