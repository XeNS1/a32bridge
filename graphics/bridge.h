#pragma once
#include "engine.h"
#include <functional>
#include <map>
#include <memory>
#include <string_view>

namespace a32bridge::graphics {
// Optional contract for an engine that binds a counted vec4 buffer but
// subsequently passes the shader's maximum capacity to glUniform4fv.
struct UniformArraySource {
    GuestBufferSource binding;
    std::string name;
    std::uint32_t capacity,rows_per_element;
};
struct UniformFault {
    std::uint64_t total=0, frame=0;
    std::string_view call;
    std::uint32_t address=0, bytes=0, available=0;
};
struct Report {
    std::uint64_t calls=0, draws=0, swaps=0, compiled_shaders=0, linked_programs=0;
    std::uint64_t gl_errors=0, shader_checks=0, shader_failures=0, link_checks=0, link_failures=0;
    std::uint64_t uploaded_bytes=0, readback_bytes=0, thread_releases=0;
    std::uint64_t lastSwapUs=0;
    UniformFault uniform_fault;
    std::uint64_t bounded_uniforms=0,uniform_bytes_saved=0,uniform_page_crossings=0;
    std::string renderer, version, shading_language, error;
    // All symbol names have static storage in the dispatch table.
    std::string_view last_call;
    std::map<std::string_view,std::uint64_t> functions,procedure_hits;
    std::map<std::string,std::uint64_t> procedure_misses;
    std::uint64_t unrecorded_misses=0;
};

// One instance per ELF process, on a dedicated rendering thread. Each EGL
// window surface pins its native window independently of guest references.
class Bridge final : public GuestProcessBridge {
public:
    Bridge();
    ~Bridge() override;
    bool dispatch(std::uint32_t tag,std::uint32_t tid,std::array<std::uint32_t,16>& registers,
                  GuestMemory& memory) override;
    void threadExited(std::uint32_t tid) override;
    const Report& report() const;
    // The enclosing process owns the source for the lifetime of this bridge.
    void useUniformSource(UniformArraySource& source);
    GuestBufferSource* bufferSource() noexcept override;
    std::uint64_t presentedFrames() const noexcept override { return report().swaps; }
    std::uint32_t registerWindow(std::shared_ptr<void> window);
    void* window(std::uint32_t token) const;
    void acquireWindow(std::uint32_t token);
    void releaseWindow(std::uint32_t token);
    std::size_t liveWindows() const;
    // The enclosing ELF process owns the pacer and outlives this bridge.
    void paceWindows(FramePacer& pacer);
    // A probe can inspect the queued buffer before the guest disconnects EGL.
    void onPresented(std::function<void()> callback);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
