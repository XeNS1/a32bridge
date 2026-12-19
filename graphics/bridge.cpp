#include "internal.h"
#include "swap_boundary.h"

namespace a32bridge::graphics {
namespace {
// Use the same SVC id for both the host dispatch and the guest procedure
// vector. Only the guest linker ever supplies the final function pointer.
Word lookup(const Arguments& a,Report& stats) {
    using Entry=std::pair<std::string_view,Word>;
    static constexpr auto sorted=[] {
        auto table=std::to_array<Entry>({
#define A32_EGL(id,name) {#name,id},
#define A32_SCALAR A32_EGL
#define A32_GLES A32_EGL
#define A32_GL1 A32_EGL
#define A32_ANDROID(id,name)
#include "entries.inc"
#undef A32_EGL
#undef A32_SCALAR
#undef A32_GLES
#undef A32_GL1
#undef A32_ANDROID
        });
        std::sort(table.begin(),table.end());
        return table;
    }();
    const auto key=a[0]?a.string(a[0],128):std::string{};
    const auto it=std::lower_bound(sorted.begin(),sorted.end(),key,
        [](const Entry& e,std::string_view name){return e.first<name;});
    if (it!=sorted.end() && it->first==key) {
        ++stats.procedure_hits[it->first];
        return it->second;
    }
    // Bound JSON expansion even for a long series of unknown procedure names.
    // Store only identifier-like names so malformed byte strings cannot take
    // up the entire instrumentation report via JSON escaping.
    const bool simple=std::all_of(key.begin(),key.end(),[](unsigned char c) {
        return (c>='A' && c<='Z') || (c>='a' && c<='z') || (c>='0' && c<='9') || c=='_';
    });
    if (simple && key.size()<=80 && (stats.procedure_misses.size()<192 || stats.procedure_misses.contains(key)))
        ++stats.procedure_misses[key];
    else ++stats.unrecorded_misses;
    return 0;
}
}
Bridge::Bridge():impl_(std::make_unique<Impl>()) {}
Bridge::~Bridge()=default;
Word Bridge::registerWindow(std::shared_ptr<void> native) {
    require(bool(native),"missing native window");
    for (auto& [id,item]:impl_->windows) {
        if (item.native.get()!=native.get()) continue;
        acquireWindow(id);
        return id;
    }
    require(impl_->windows.size()<32 && impl_->next_window<0x66000000,"native window limit");
    const Word token=impl_->next_window++;
    impl_->windows.emplace(token,Impl::Window{std::move(native),1});
    return token;
}
void* Bridge::window(Word token) const {
    const auto it=impl_->windows.find(token);
    require(it!=impl_->windows.end(),"invalid native window");
    return it->second.native.get();
}
void Bridge::acquireWindow(Word token) {
    auto it=impl_->windows.find(token);
    require(it!=impl_->windows.end() && it->second.references<UINT32_MAX,"native window acquire");
    ++it->second.references;
}
void Bridge::releaseWindow(Word token) {
    auto it=impl_->windows.find(token);
    require(it!=impl_->windows.end(),"native window release");
    if (!--it->second.references) impl_->windows.erase(it);
}
std::size_t Bridge::liveWindows() const { return impl_->windows.size(); }
void Bridge::paceWindows(FramePacer& pacer) { impl_->window_pacer=&pacer; }
void Bridge::onPresented(std::function<void()> callback) { impl_->presented=std::move(callback); }
const Report& Bridge::report() const { return impl_->stats; }
void Bridge::useUniformSource(UniformArraySource& source) {
    require(!source.binding.image.empty() && !source.name.empty() && source.rows_per_element &&
            source.capacity && source.capacity<=transferLimit/16 &&
            !(source.capacity%source.rows_per_element),"uniform source");
    impl_->uniform_source=&source;
}
GuestBufferSource* Bridge::bufferSource() noexcept {
    return impl_->uniform_source?&impl_->uniform_source->binding:nullptr;
}

Word Bridge::Impl::persistent(GuestMemory& mem,const char* value) {
    if (!value) return 0;
    const auto found=strings.find(value);
    if (found!=strings.end()) return found->second;
    const auto n=std::strlen(value)+1;
    const auto address=next_string;
    // Extension enumeration can return hundreds of small, permanent
    // strings. Pack read-only storage without moving earlier pointers.
    require(n<=256*1024 && n<=0x68100000-address,"string storage exhausted");
    const auto pageEnd=[](std::size_t x){return (x+kGuestPageSize-1)&~std::size_t{kGuestPageSize-1};};
    const auto end=pageEnd(address+n),mapped=pageEnd(address);
    if (end>mapped) mem.map(mapped,end-mapped,Read);
    mem.initialize(address,{reinterpret_cast<const std::uint8_t*>(value),n});
    next_string+=n;
    strings.emplace(value,address);
    return address;
}

bool Bridge::dispatch(Word tag,Word tid,std::array<Word,16>& regs,GuestMemory& memory) {
    auto& g=*impl_;
    if (!tid) { g.stats.error="missing graphics thread";return false; }
    // A bound span belongs to exactly one subsequent graphics call by its
    // owner. Never carry it across a draw, program switch or EGL transition.
    Word bound=0;
    if (auto* s=g.uniform_source) {
        const auto v=s->binding.take(tid);
        if (v.tid && tag==Word(Op::glUniform4fv) && regs[1]==s->capacity &&
            v.address && regs[2]==v.address && v.elements && v.elements<s->capacity &&
            v.elements%s->rows_per_element==0)
            bound=v.elements;
    }
    if (tag==A32_SWAP_READY) {
        // Do not activate EGL, consume an error or count a GL call here.
        // Pbuffers have no physical presentation cadence.
        if (g.window_pacer && g.display && regs[0]==Impl::displayHandle) {
            const auto surface=g.surfaces.find(regs[1]);
            if (surface!=g.surfaces.end() && surface->second.owner)
                g.window_pacer->ready();
        }
        return true;
    }
    const auto op=static_cast<Op>(tag);
    const auto name=operationName(tag);
    if (name.empty()) { g.stats.error="unknown graphics operation";return false; }
    try {
        const Arguments args{regs,memory};
        g.stats.last_call=name;
        ++g.stats.calls;
        auto& counter=g.counters[tag-firstOp];
        if (!counter) counter=&g.stats.functions[name];
        ++*counter;
        if (op==Op::eglGetProcAddress) {
            regs[0]=lookup(args,g.stats);
        } else if (tag>=0xa400) {
            throw std::invalid_argument("Android object provider required");
        } else if (tag>=0xa300) {
            g.activate(tid);
            regs[0]=g.egl(op,tid,args);
            if (!g.mapped_ranges.empty()) g.reapMappings(memory);
        } else {
            if (tid!=g.active_tid) g.activate(tid);
            require(g.active_context,"GLES call without a current EGL context");
            auto& ctx=*g.active_context;
            regs[0]=tag>=0xa200 && tag<0xa220?g.legacy(op,ctx,args):g.gl(op,ctx,args,bound);
        }
        return true;
    } catch (const std::exception& error) {
        g.stats.error=std::string(name)+": "+error.what();
        return false;
    }
}
}
