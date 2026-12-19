[<kbd>Русский</kbd>](DEVELOPMENT.ru.md)

# Developing a32bridge

a32bridge runs native ARM32 code inside an Android app process. ART continues to run the app's Java and Kotlin code. This repository contains the translation core and Native Bridge sources. Running an app requires the full workspace with its build system and external components.

---

### Source layout

| Directory | Responsibility |
| --- | --- |
| [memory](memory) | Guest address space, page permissions, and file mappings |
| [loader](loader) | ELF32 and interpreter loading, initial stack setup, and relocation handling in the separate shared-object loader |
| [cpu32](cpu32) | Dynarmic JIT, ARM and Thumb execution, block caching, and the guest page table |
| [linux_abi](linux_abi) | ARM EABI system calls, virtual files and descriptors, threads, signals, and timers |
| [jni](jni) | Guest JNI tables, AAPCS32 argument handling, and reference lifetimes |
| [graphics](graphics) | EGL and OpenGL ES adapters, vertex data, buffers, and shaders |
| [audio](audio) | Guest OpenSL ES interfaces and PCM queues |
| [nativebridge](nativebridge) | Android Native Bridge entry points, guest startup, JNI calls, and NativeActivity events |
| [diagnostic](diagnostic) | ELF header inspection and a standalone host check |

---

### Loading a native library

ART opens a small loader. The loader checks the process profile, then opens the provider that creates the translation runtime in the app process. The package and library rules live in [profile.h](nativebridge/profile.h). The entry point that ART calls lives in [loader.cpp](nativebridge/loader.cpp).

The provider loads the ARM32 agent and system ELF interpreter into guest memory. Android's 32-bit linker handles dynamic linking, library initializers, and TLS. The provider sends requests to the agent to open libraries or call entry points. See [runtime.cpp](nativebridge/runtime.cpp), [agent.c](nativebridge/agent.c), and [protocol.h](nativebridge/protocol.h).

```mermaid
sequenceDiagram
    accTitle: Loading a native library through Native Bridge
    accDescr: ART calls the provider. The agent opens the library through the guest linker and returns the result.
    participant ART
    participant NB as Native Bridge provider
    participant Agent as ARM32 agent
    participant Linker as Guest linker
    ART->>NB: loadLibrary
    NB->>Agent: NB_OPEN
    Agent->>Linker: dlopen
    Linker-->>Agent: Guest handle
    Agent-->>NB: NB_RETURN
    NB-->>ART: Bridge handle
```

For a native method, the provider checks the symbol and the JNI shorty, then returns a matching ARM64 entry point. That entry point calls into the same guest session. NativeActivity sends window, input, and lifecycle events to the thread that owns the session. See [bridge.cpp](nativebridge/bridge.cpp) and [pocket.cpp](nativebridge/pocket.cpp).

---

### Execution and memory

[GuestMemory](memory/guest_memory.h) tracks guest pages and their permissions. The runtime looks up an ARM32 address in that address space. In `Checked` mode, [CpuEngine](cpu32/engine.h) validates each memory access through callbacks. In `Optimized` mode, the engine uses a pointer table for eligible pages and falls back to the same checks for other accesses. The engine invalidates affected cache entries when page permissions, mappings, or executable bytes change.

[ElfSession](cpu32/engine.h) keeps guest state between requests from Android. Guest threads take turns on one executor. When a thread waits for a descriptor, a timer, or another thread, the scheduler can run work that is ready. See [threads.cpp](linux_abi/threads.cpp) and [ipc.cpp](linux_abi/ipc.cpp).

For a regular `SVC`, the dispatcher reads the system call number from `r7` and invokes the ARM EABI handler. Calls return negative Linux errno values on failure and `ENOSYS` for unimplemented numbers. The virtual filesystem owns guest descriptors. Time values, file metadata, and other structures use the ARM32 layout. See [arm_eabi.cpp](linux_abi/arm_eabi.cpp), [arm_wire.h](linux_abi/arm_wire.h), and [file_descriptors.cpp](linux_abi/file_descriptors.cpp).

---

### Android calls

Guest calls into the adapters use separate `SVC` numbers. Each adapter handles its own set of operations, reads arguments through the guest memory interface, and checks buffer lengths before calling the host. JNI uses numeric object references and calls ART through the JavaVM in the current process. Preserve local and global reference lifetimes when adding a call. See [aapcs32.cpp](jni/aapcs32.cpp) and [reference_ledger.cpp](jni/reference_ledger.h).

The graphics adapter keeps EGL state and converts pointers, arrays, numeric arguments, and opaque GLES objects. A pointer used as a GPU buffer offset refers to the buffer currently bound for that operation. For guest arrays, validate the range that the draw call actually needs. The entry points are listed in [entries.inc](graphics/entries.inc).

OpenSL ES objects travel as identifiers. The audio adapter manages the PCM queue and delivers notifications to the guest. See [open_sl.cpp](audio/open_sl.cpp) and [open_sl_guest.cpp](audio/open_sl_guest.cpp).

---

### Building

The repository root corresponds to the source directory in the full workspace. The Native Bridge build file is kept in [nativebridge/CMakeLists.txt](nativebridge/CMakeLists.txt). The parent build defines the `a32_graphics` and `a32_guest_jni` targets and provides the Java and SDL adapters, guest shim libraries, and the agent build script. CMake builds the ARM32 agent and embeds it in the generated `nb_payload.h` header.

| Component | Full build requirements |
| --- | --- |
| Core | C++20 compiler, CMake 3.22 or later, and Ninja |
| JIT | Dynarmic 6.7.0 at [a41c380](https://github.com/lioncash/dynarmic/commit/a41c380246d3d9f9874f0f792d234dc0cc17c180) with [dynarmic.patch](cpu32/dynarmic.patch) applied, plus Boost 1.83.0 headers |
| Android | NDK r26b (26.1.10909125), with `arm64-v8a` at API 34 for the provider and `armeabi-v7a` for the agent |
| Native Bridge | AOSP Native Bridge header, Python 3 to generate the embedded ELF32 image, and Android EGL, GLES, and OpenSL ES |
| Test APK | Android SDK Platform 36, Build Tools 36.1.0, and a JDK |

Build the standalone diagnostic on Linux from the repository root.

```bash
c++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror diagnostic/a32diag.cpp diagnostic/elf_header.cpp -o /tmp/a32bridge-diag
```

```bash
/tmp/a32bridge-diag --help
```

The diagnostic reads system ELF headers and checks the transition from writable to executable memory on AArch64. Run tests that execute guest code from the full workspace.

---

### Testing changes

1. For a core change, use a small ARM32 program that exercises the instruction or ABI operation. Compare its exit status, registers, and memory results in `Checked` and `Optimized` modes.
2. For a system call, compare with native Linux where the semantics match. Cover invalid addresses, partial I/O, structure boundaries, and what happens when a thread has to wait.
3. For JNI, check the method name, signature, argument types, declaring class, and reference lifetimes. Verify that exceptions reach the waiting Java caller.
4. For graphics, run the same case through the bridge and directly on the host. Compare pixels and GLES errors. When testing an app, use a visible window to verify what it actually draws.
5. For storage, verify that writes survive a restart and can be read back. For NativeActivity, exercise pausing, resuming, and destroying the window.

---

### Reading a guest stop report

On Android, the bridge logs under the `A32NativeBridge` tag. A stop report records the reason, thread, frame, instruction address, and caller. If an adapter rejects a call, start with `fn`, `method`, and `why`. If a signal handler exited the process, check `lastFault` for the original fault address. The `at` field may point to the exit in the system linker. [Stop report code](nativebridge/stop_report.cpp)

Keep the exact library from the failing run. Resolve an address such as `libname.so+0xOFFSET` against the ELF load mapping before looking up the function. For performance comparisons, use the same scene, render mode, and frame settings. Read frame times alongside the JIT, system call, and draw counters.

---

### Compatibility

Native Bridge profiles select supported entry points and libraries. Support for a new app depends on the instructions, ABI calls, JNI signatures, and graphics extensions it uses. Individual Linux and GLES operations cover only part of those interfaces. If a complex path fails, isolate the first failing call and reproduce it in a small test.

I publish the project code under Apache License 2.0. Third-party components retain their own licenses. The [Dynarmic patch](cpu32/dynarmic.patch) preserves upstream copyright and license notices. [Project license](LICENSE)
