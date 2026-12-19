#include "stop_report.h"
#include "protocol.h"
#include "../graphics/operation_name.h"
#include "../graphics/swap_boundary.h"
#include "../audio/open_sl_protocol.h"
#include "../linux_abi/private_file.h"
#include "../jni/method_call.h"
#include "../../experiments/graphics32/guest/sdl_events.h"
#include <algorithm>
#include <charconv>
#include <ctime>

namespace a32bridge::nb {
namespace {
using namespace std::literals;
using std::to_string;
constexpr auto version="0.2.13"sv;
constexpr std::size_t capacity=8,maxLine=1536;
constexpr char journal[]="stops-v1.log";

std::string hex(std::uint64_t number) {
    char buf[16];
    const auto end=std::to_chars(buf,buf+sizeof(buf),number,16).ptr;
    return "0x"+std::string(buf,end);
}
std::string token(std::string_view text,std::size_t bound) {
    std::string result;
    for (char c:text.substr(0,bound)) {
        const bool ok=(c>='0' && c<='9') || (c>='a' && c<='z') || (c>='A' && c<='Z')
                      || c=='.' || c=='=' || c=='-';
        result+=ok?c:'_';
    }
    return result.empty()?"none":result;
}
std::string location(std::string_view path,std::uint64_t offset,std::uint32_t address) {
    // Mapping labels can include application-supplied filenames. Only
    // identify executable images from the fixed runtime namespace.
    constexpr std::string_view images[]={
        "/system/bin/linker","/system/lib/libc.so","/system/lib/libdl.so",
        "/system/lib/libm.so","/system/lib/libz.so","/system/lib/libstdc++.so","/a32bridge/program",
        "/a32bridge/lib/libandroid.so","/a32bridge/lib/liblog.so","/a32bridge/lib/libEGL.so",
        "/a32bridge/lib/libGLESv2.so","/a32bridge/lib/libGLESv3.so",
        "/a32bridge/lib/libGLESv1_CM.so","/a32bridge/lib/libOpenSLES.so"};
    for (auto entry:images) if (path==entry) return std::string(entry.substr(entry.rfind('/')+1))+"+"+hex(offset);
    if (path.starts_with("/a32bridge/lib/")) {
        path.remove_prefix("/a32bridge/lib/"sv.size());
        for (auto lib:nb_names) if (path==lib) return std::string(lib)+"+"+hex(offset);
    }
    return hex(address);
}
std::string location(const GuestLocation& loc) {
    return location(loc.image,loc.offset,loc.address);
}
std::string operation(std::uint32_t svc,const CpuResult& cpu) {
    if (auto name=graphics::operationName(svc);!name.empty()) return std::string(name);
    if (isJavaMethodCall(svc-0x1000)) return javaMethodCallName(svc-0x1000);
    if (svc>=0x1000 && svc<0x1000+233) return "JNIEnv."+to_string(svc-0x1000);
    if (svc>=0x2000 && svc<0x2008) return "JavaVM."+to_string(svc-0x2000);
    switch (svc) {
    case NB_READ:return "NB_READ";
    case NB_RETURN:return "NB_RETURN";
    case A32_SWAP_READY:return "swapReady";
    case A32_POLL_EVENT:return "pollEvent";
    case 0xa502:return "androidLog";
    case A32_OPENSL:return "OpenSL."+to_string(cpu.state.registers[0]);
    default:return "unknown";
    }
}
std::string javaTarget(const StopContext& s) {
    if (s.javaMethod.empty()) return {};
    // A successful ART lookup identifies the method. Restrict its display
    // to bounded, single-token metadata that fits the exception and logcat.
    constexpr auto names="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$"sv;
    if (s.javaMethod.size()>72 || s.javaMethod.find_first_not_of(names)!=std::string_view::npos)
        return " method=unprintable";
    auto result=" method="+std::string(s.javaMethod);
    const auto sig=s.javaSignature;
    if (sig.size()>72 || !sig.starts_with('(') || sig.find(')')==sig.npos ||
        !std::all_of(sig.begin(),sig.end(),[&](char c){
            return names.find(c)!=names.npos || "()/[;"sv.find(c)!=std::string_view::npos;
        })) return result+" sig=omitted";
    return result+" sig="+std::string(sig);
}
}

StopReport describeStop(const CpuResult& cpu,const StopContext& s) {
    const auto& r=cpu.state.registers;
    const auto& reason=cpu.stop_reason;
    const bool svc=reason=="guest_bridge_rejected" || reason=="host_bridge_exception" ||
                   reason=="guest_svc_rejected";
    const auto pc=location(cpu.pc_image,cpu.pc_offset,r[15]);
    auto summary="ARM32 "+token(reason,40)+" v="+std::string(version)+" f="+to_string(s.frame)+
                 " tid="+to_string(cpu.stop_tid);
    auto detail=s.validation;
    if (svc) {
        const auto fn=operation(cpu.fault_address,cpu);
        summary+=" svc="+hex(cpu.fault_address)+" fn="+fn;
        if (reason=="guest_bridge_rejected" &&
            (isJavaMethodCall(cpu.fault_address-0x1000) || detail=="pending Java exception"))
            summary+=javaTarget(s);
        if (detail.starts_with(fn+": ")) detail.remove_prefix(fn.size()+2);
        if (detail.empty()) detail=reason=="guest_bridge_rejected"?"adapter rejected call":"bridge exception";
    } else if (reason=="guest_thread_idle_timeout") {
        detail=s.paused && s.surfaceLost?"paused without surface":"idle budget expired";
    }
    summary+=" at="+(svc && cpu.svc_site.address?location(cpu.svc_site):pc)+
             " lr="+location(cpu.caller)+" why="+token(detail,128);
    auto context="ts="+to_string(std::time(nullptr))+" pid="+to_string(getpid())+
                 " op="+to_string(s.command)+" slot="+to_string(s.slot)+
                 " arch="+(cpu.state.cpsr&0x20?"thumb":"arm")+" pc="+pc+" next="+hex(r[15])+
                 " lrRaw="+hex(r[14])+" signal="+to_string(cpu.terminating_signal)+
                 " exit="+to_string(cpu.exit_status)+" paused="+to_string(s.paused)+
                 " surfaceLost="+to_string(s.surfaceLost)+" draws="+to_string(s.draws)+
                 " lastGL="+token(s.lastGraphics,64)+" glErrors="+to_string(s.glErrors)+
                 " audioErrors="+to_string(s.audioErrors)+" pendingJava="+to_string(s.pendingJava)+
                 " peakBytes="+to_string(cpu.peak_bytes)+" syscalls="+to_string(cpu.syscall_count);
    if (!svc) context+=" fault="+hex(cpu.fault_address);
    std::string history="recent=";
    const auto count=cpu.syscall_trace.size();
    for (auto i=count-std::min<std::size_t>(count,8);i<count;++i) {
        if (history.back()!='=') history+=',';
        const auto& event=cpu.syscall_trace[i];
        history+=to_string(event.tid)+"."+to_string(event.number);
        if (!event.completed) history+=".wait";
        else if (event.result>=std::uint32_t(-4095)) history+=".e"+to_string(0u-event.result);
    }
    if (!count) history+="none";
    if (!cpu.fault_trace.empty() || s.previousFault) {
        const auto& f=cpu.fault_trace.empty()?*s.previousFault:cpu.fault_trace.back();
        history+=" lastFault="+token(f.reason,40)+" tid="+to_string(f.tid)+
                 " at="+location(f.instruction)+" lr="+location(f.caller)+
                 " access="+(f.write?"write":"read")+" target="+hex(f.target.address)+
                 " perms="+to_string(f.target.permissions);
    }
    return {std::move(summary),std::move(context),std::move(history)};
}
std::string StopReport::line() const {
    return summary+" | "+context+" | "+history+"\n";
}

int saveStop(const std::string& app,const StopReport& report) noexcept {
    using namespace private_file;
    try {
        const auto line=report.line();
        if (line.size()>maxLine || !line.starts_with("ARM32 ") ||
            line.find_first_of("\r\n")!=line.size()-1) return EINVAL;
        Fd parent(open(app.c_str(),directoryFlags));
        if (!parent.ownedDirectory(false)) return EACCES;
        Fd dir(openat(parent.value,volume,directoryFlags));
        if (!dir.ownedDirectory(true)) return EACCES;
        // The profile lock serializes writers. Never append in place or
        // open a previously installed link or special file for writing.
        std::string data;
        Fd old(openat(dir.value,journal,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC));
        if (old.value<0) {
            if (errno!=ENOENT) return errno;
        } else {
            struct stat info{};
            if (fstat(old.value,&info) || !S_ISREG(info.st_mode) || (info.st_mode&0077) ||
                info.st_nlink!=1 || info.st_uid!=geteuid() || info.st_size<0 ||
                std::uint64_t(info.st_size)>capacity*maxLine) return EINVAL;
            data.resize(static_cast<std::size_t>(info.st_size));
            for (std::size_t pos=0;pos<data.size();) {
                auto n=read(old.value,data.data()+pos,data.size()-pos);
                if (n<0 && errno==EINTR) continue;
                if (n<=0) return EIO;
                pos+=std::size_t(n);
            }
            if (!data.empty() && data.back()!='\n') return EINVAL;
            auto lines=std::size_t(std::count(data.begin(),data.end(),'\n'));
            if (lines>capacity) return EINVAL;
            if (lines==capacity) data.erase(0,data.find('\n')+1);
        }
        data+=line;
        if (data.size()>capacity*maxLine) return EFBIG;
        unsigned attempt=0;
        if (int error=publishAt(dir.value,journal,attempt,
                {reinterpret_cast<const std::uint8_t*>(data.data()),data.size()})) return error;
        return fsync(dir.value)?errno:0;
    } catch (...) { return ENOMEM; }
}
}
