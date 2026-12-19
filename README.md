[<kbd>Русский</kbd>](README.ru.md)

# a32bridge

**Run legacy 32-bit Android apps on ARM64 using the original APK.**

[![Apache 2.0 license](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

I started a32bridge to keep older Android games playable on devices that dropped 32-bit app support.

---

### What works today

In device tests, I've run ARM32 games on 64-bit Android with graphics, audio, and touch controls working in gameplay. I tested loading saved progress as well as creating and reopening a world in the same session.

Compatibility is app-specific. This repository contains the core source code. The [developer guide](DEVELOPMENT.md#building) covers the full build requirements and a standalone diagnostic you can build from this checkout.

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

The JIT translates ARM32 instructions into ARM64. The runtime implements the guest's Linux system calls and routes JNI, graphics, and audio through Android adapters.

---

### Documentation

| Document | What it covers |
| --- | --- |
| [Developer guide](DEVELOPMENT.md) | Runtime internals, Android integration, builds, and diagnostics |
| [License](LICENSE) | Apache License 2.0 |
