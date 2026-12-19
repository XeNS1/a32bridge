#pragma once
// Internal marker in the ARM eglSwapBuffers veneer. Not an EGL symbol.
// No argument, flag or result register may be changed here.
#define A32_SWAP_READY 0xa31f
