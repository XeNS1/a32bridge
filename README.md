[<kbd>Русский</kbd>](README.ru.md)

# a32bridge

Dynamic ARM32-to-ARM64 translation for Android.

[![Apache 2.0 license](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

I'm building a32bridge to run apps with older 32-bit native libraries on 64-bit Android. The bridge loads ARM32 code into guest memory and translates instructions to ARM64 as they run. It implements the Linux behavior those programs expect from system calls and routes JNI, graphics, and audio calls through Android adapters.

---

### How it works

```mermaid
graph TB
    accTitle: How a32bridge runs ARM32 code
    accDescr: Android loads the bridge. The bridge executes ELF32 code through the JIT and handles guest calls to the system.
    ART["Android app"] --> NB["Native Bridge"]
    NB --> JIT["ELF32 and JIT"]
    JIT --> ABI["Linux ARM EABI"]
    JIT --> API["JNI, Android graphics and audio"]
```

Compatibility depends on the app profiles and ABI calls implemented so far. I keep the core sources here. Building the full runtime requires a separate workspace with the adapters, dependencies, and build tools.

---

### Documentation

| Document | What it covers |
| --- | --- |
| [Developer guide](DEVELOPMENT.md) | Runtime internals, Android integration, builds, and diagnostics |
| [License](LICENSE) | Apache License 2.0 |
