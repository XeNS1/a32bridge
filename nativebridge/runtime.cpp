#include "runtime.h"
#include "t3_skinning.h"
#include "stop_report.h"
#include "resources.h"
#include "guest_storage.h"
#include "episode_assets.h"
#include "ui.h"
#include "nb_payload.h"
#include "guest_jni.h"
#include <android/log.h>
#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <unistd.h>

namespace a32bridge::nb {
using graphics::require;
static_assert(sizeof(NbRequest)==24 && sizeof(NbReply)==200);

void log(const char* format,...) {
    char buf[512];
    va_list args;
    va_start(args,format);
    vsnprintf(buf,sizeof buf,format,args);
    va_end(args);
    __android_log_print(ANDROID_LOG_INFO,"A32NativeBridge","%s",buf);
    if (getenv("A32BRIDGE_CLI_DIR")) fprintf(stderr,"[a32bridge] %s\n",buf);
}

static std::vector<std::uint8_t> readImage(const std::string& path,std::size_t limit) {
    std::ifstream file(path,std::ios::binary|std::ios::ate);
    const auto length=file.tellg();
    if (!file || length<=0 || static_cast<std::size_t>(length)>limit)
        throw std::runtime_error("Unavailable guest image: "+path);
    std::vector<std::uint8_t> image(static_cast<std::size_t>(length));
    file.seekg(0);
    file.read(reinterpret_cast<char*>(image.data()),length);
    if (!file || file.peek()!=EOF || image.size()<20 ||
        std::memcmp(image.data(),"\x7f" "ELF\x01\x01",6) || image[18]!=40 || image[19])
        throw std::runtime_error("Expected ELF32 ARM: "+path);
    return image;
}

Runtime::Runtime(Directory directory):directory_(std::move(directory)) {
    std::vector<GuestFile> files;
    addPayload(files,directory_.game());
    if (directory_.package==Package::Game) {
        const auto home=std::string{"/data/user/0/"}+gameId;
        // app_process exercises game libraries in a different UID. Its
        // namespace must remain ephemeral even on a device with the game.
        const auto storage=getenv("A32BRIDGE_CLI_DIR")?nullptr:privateGuestStorage(home);
        auto legacy=GuestFile::scratchDirectory("/storage/emulated/0/Telltale",storage);
        auto external=GuestFile::scratchDirectory(std::string{"/storage/emulated/0/Android/data/"}+gameId,storage);
        if (storage) {
            const auto c=app::addEpisodes(external,&legacy,external.path+"/files",legacy.path);
            log("episodes manifests=%u archives=%u descriptors=%u failed=%u shared_errno=%d net_errno=%d",
                c.manifests,c.archives,c.descriptors,c.failed,c.sharedError,c.netError);
        }
        files.push_back(std::move(legacy));
        files.push_back(std::move(external));
        files.push_back(GuestFile::scratchDirectory(home+"/files",storage));
    }
    if (directory_.package==Package::Pocket) {
        // Keep PE writes separate from both the real worlds and Story Mode.
        const auto home=std::string{"/data/user/0/com.mojang.minecraftpe"};
        auto storage=getenv("A32BRIDGE_CLI_DIR")?nullptr:privateGuestStorage(home);
        for (const auto* root:{"/storage/emulated/0","/sdcard","/data/user/0/com.mojang.minecraftpe/files",
                              "/data/data/com.mojang.minecraftpe/files"})
            files.push_back(GuestFile::scratchDirectory(root,storage));
    }
    constexpr const char* linker="/system/bin/linker";
    for (const auto* path:{linker,"/system/lib/libc.so","/system/lib/libdl.so",
                           "/system/lib/libm.so"})
        files.push_back({path,readImage(path,4u<<20)});
    if (directory_.game())
        files.push_back({"/system/lib/libstdc++.so",readImage("/system/lib/libstdc++.so",4u<<20)});
    if (directory_.package==Package::Pocket)
        files.push_back({"/system/lib/libz.so",readImage("/system/lib/libz.so",4u<<20)});
    for (Word slot=0;slot<NB_COUNT;++slot) {
        if (!directory_.permits(slot)) continue;
        const auto path=directory_.path+"/"+nb_names[slot];
        if (!directory_.game() && access(path.c_str(),F_OK)) continue;
        files.push_back({std::string{"/a32bridge/lib/"}+nb_names[slot],readImage(path,48u<<20)});
        if (slot==NB_ENGINE) {
            if (directory_.game() && files.back().path==app::engineImage)
                skinning_=app::skinningSource(files.back().bytes());
            diagnostics_=std::make_unique<LaunchDiagnostics>();
            diagnostics_->prepare(files.back().bytes());
        }
    }
    const auto vm=std::to_string(kJniVm);
    const std::array<std::string_view,1> args{vm};
    const auto interpreter=std::find_if(files.begin(),files.end(),
                                       [&](const GuestFile& f){return f.path==linker;});
    const auto profile=directory_.package==Package::Pocket?
        GuestProfile::LargeApplication:GuestProfile::Application;
    auto image=loadInterpretedElf32(files.front().bytes(),linker,interpreter->bytes(),
                                  {files.front().path,args,{},profile});
    installJniTables(image.memory);
    session_=std::make_unique<ElfSession>(std::move(image),std::move(files),*this,true,
        CpuEngine::ExecutionMode::Optimized,directory_.game()?gameCacheMiB:16);
}

bool Runtime::dispatch(Word tag,Word tid,std::array<Word,16>& regs,GuestMemory& memory) {
    const graphics::Arguments a{regs,memory};
    if (tag>=NB_ACTIVITY_INFO && tag<=NB_ACTIVITY_RECT) {
        if (!transfer_ || command_.op!=NB_ACTIVITY || tid!=agentTid_ || !consumed_ || replied_) {
            protocolFailure_="unexpected NativeActivity transfer";
            return false;
        }
        auto& t=*transfer_;
        const auto event=command_.args[0];
        if (event==NBA_CREATE && tag==NB_ACTIVITY_INFO) {
            a.store(regs[0],t.info);
            android_->native.bind(t.activity,regs[1]);
        } else if (event==NBA_CREATE && tag==NB_ACTIVITY_RESTORE && regs[1]==t.saved.size()) {
            a.write(regs[0],t.saved.data(),t.saved.size());
        } else if (event==NBA_SAVE && tag==NB_ACTIVITY_SAVE && regs[1]<=NB_ACTIVITY_LIMIT) {
            t.saved=a.array<std::uint8_t>(regs[0],regs[1]);
        } else if (event==NBA_RECT && tag==NB_ACTIVITY_RECT) a.store(regs[0],t.rect);
        else { protocolFailure_="invalid NativeActivity transfer";return false; }
        return true;
    }
    if (tag==NB_READ) {
        if (!tid || consumed_ || replied_ || (agentTid_ && tid!=agentTid_)) {
            protocolFailure_=!tid?"missing agent thread":consumed_?"request already read":
                             replied_?"request already answered":"unexpected reader thread";
            return false;
        }
        agentTid_=tid;
        a.store(regs[0],command_);
        consumed_=true;
        return true;
    }
    if (tag==NB_RETURN) {
        if (!consumed_ || replied_ || tid!=agentTid_) {
            protocolFailure_=!consumed_?"reply before read":replied_?"duplicate reply":"unexpected reply thread";
            return false;
        }
        result_=a.load<NbReply>(regs[0]);
        result_.error[sizeof(result_.error)-1]=0;
        replied_=true;
        return true;
    }
    // ELF constructors may emit Android log messages before the first
    // JNI_OnLoad has supplied the JavaVM. They cannot issue JNI calls yet.
    if (!android_ && tag==0xa502) {
        const auto message=a.string(regs[2],4096);
        regs[0]=__android_log_write(ANDROID_LOG_INFO,"A32Guest",message.c_str());
        return true;
    }
    const auto eventAddress=regs[0];
    if (!android_) { protocolFailure_="Android adapter not initialized";return false; }
    if (!android_->dispatch(tag,tid,regs,memory)) return false;
    if (android_->hostCompletion) hostCompletion=std::move(android_->hostCompletion);
    if (diagnostics_ && tag==A32_POLL_EVENT && regs[0]) {
        const auto event=a.load<InputEvent>(eventAddress);
        if (event.type==PAUSE || event.type==RESUME) paused_=event.type==PAUSE;
        if (event.type==DESTROYED || event.type==CHANGED) surfaceLost_=event.type==DESTROYED;
        if (event.type==PAUSE || event.type==RESUME || event.type==DESTROYED) {
            frameWindow_.reset();
            framePacer={};
        }
        diagnostics_->lifecycle(event.type,event.args[1]!=0,presentedFrames());
    }
    return true;
}
void Runtime::threadExited(Word tid) {
    if (android_) android_->threadExited(tid);
}
std::uint64_t Runtime::presentedFrames() const noexcept {
    return android_?android_->presentedFrames():0;
}
std::string Runtime::reportStop(const CpuResult& result) {
    StopContext context{};
    context.previousFault=lastFault_?&*lastFault_:nullptr;
    context.frame=presentedFrames();
    context.command=command_.op;
    context.slot=command_.slot;
    context.paused=paused_;
    context.surfaceLost=surfaceLost_;
    context.validation=protocolFailure_;
    if (android_) {
        const auto& gl=android_->report();
        if (directory_.package==Package::Pocket)
            log("PE stopped event=%u ticks=%llu pcmBytes=%llu calls=%llu",command_.args[0],
                (unsigned long long)result.ticks,(unsigned long long)android_->pcmBytes8,
                (unsigned long long)android_->calls);
        context.draws=gl.draws;
        context.glErrors=gl.gl_errors;
        context.lastGraphics=gl.last_call;
        context.audioErrors=android_->audio.stats().errors;
        context.pendingJava=android_->pendingCount();
        if (context.validation.empty() && result.stop_reason=="guest_bridge_rejected") {
            context.validation=android_->rejection;
            context.javaMethod=android_->rejectedMethod;
            context.javaSignature=android_->rejectedSignature;
        }
    }
    const auto report=describeStop(result,context);
    log("guest stopped: %s at %s+%lx:",result.stop_reason.c_str(),result.pc_image.c_str(),
        static_cast<unsigned long>(result.pc_offset));
    log("stop detail %s",report.summary.c_str());
    log("stop context %s",report.context.c_str());
    log("stop history %s",report.history.c_str());
    if (directory_.game() && !getenv("A32BRIDGE_CLI_DIR")) {
        const auto id=directory_.package==Package::Pocket?"com.mojang.minecraftpe":gameId;
        const auto error=saveStop(std::string{"/data/user/0/"}+id,report);
        if (error) log("stop journal errno=%d",error);
    }
    return report.summary;
}
void Runtime::activity(JNIEnv* env,ActivityTransfer& transfer,Word event,Word value) {
    require(directory_.package==Package::Pocket && android_ && !transfer_,"NativeActivity session");
    if (event==NBA_CREATE) {
        android_->bindActivityLoader(env,transfer.activity->clazz);
        android_->paceWindows(framePacer);
        android_->onPresented([this] {
            const auto& gl=android_->report();
            if (gl.swaps==1 || gl.swaps==60 || gl.swaps%600==0) {
                log("frames=%llu draws=%llu JNI=%llu",static_cast<unsigned long long>(gl.swaps),
                    static_cast<unsigned long long>(gl.draws),static_cast<unsigned long long>(android_->calls));
                log("PE glErrors=%llu pcmBytes=%llu",static_cast<unsigned long long>(gl.gl_errors),
                    static_cast<unsigned long long>(android_->pcmBytes8));
                const auto calls=[&](std::string_view name)->unsigned long long {
                    auto it=gl.functions.find(name);
                    return it==gl.functions.end()?0:it->second;
                };
                log("PE render clears=%llu arrays=%llu elements=%llu textures=%llu shaders=%llu shaderFailures=%llu links=%llu linkFailures=%llu",
                    calls("glClear"),calls("glDrawArrays"),calls("glDrawElements"),calls("glTexImage2D"),
                    (unsigned long long)gl.compiled_shaders,(unsigned long long)gl.shader_failures,
                    (unsigned long long)gl.linked_programs,(unsigned long long)gl.link_failures);
                if (gl.swaps==60 && getenv("A32BRIDGE_CLI_DIR")) {
                    for (const auto& [fn,count]:gl.functions)
                        log("PE call %.*s=%llu",int(fn.size()),fn.data(),(unsigned long long)count);
                }
            }
        });
    }
    transfer_=&transfer;
    try {
        request(NB_ACTIVITY,NB_PE,env,event==NBA_CREATE?transfer.activity->clazz:nullptr,event,value);
    } catch (...) { transfer_=nullptr;throw; }
    transfer_=nullptr;
    if (event==NBA_DESTROY) android_->native.bind(nullptr,0);
}

Word Runtime::request(Word op,Word slot,JNIEnv* env,jobject owner,jlong left,Word right,jstring text) {
    require(!failed_ && directory_.permits(slot),"Guest session unavailable");
    if (env) {
        if (!android_) {
            android_=std::make_unique<app::AndroidProcess>(env);
            if (directory_.package==Package::Pocket) android_->usePocketClasses();
            if (skinning_) android_->useUniformSource(*skinning_);
            if (diagnostics_) android_->onJavaCall=[this](std::string_view name,bool result){
                diagnostics_->java(name,result,presentedFrames());
            };
        }
        android_->bind(env);
        android_->uiCall=dispatchOnMain;
        if (op==NB_ONLOAD && slot==NB_SDL) bindMainLooper(env);
    } else if (android_) {
        android_->bindCurrentThread();
    }
    if (op==NB_INIT) {
        require(env && owner,"Missing original SDL Activity");
        auto appFiles=resources(env,static_cast<jclass>(owner));
        const auto obb=std::count_if(appFiles.begin(),appFiles.end(),[](const GuestFile& file) {
            return file.path.starts_with("/storage/") && file.path.ends_with(".obb") && file.backing;
        });
        log("Activity resources=%zu obb=%u/2",appFiles.size(),static_cast<unsigned>(obb));
        if (directory_.game()) android_->paceWindows(framePacer);
        android_->onPresented([this,loggedUniforms=std::uint64_t{}]() mutable {
            const auto now=FrameWindow::Clock::now();
            frameWindow_.sample(now,android_->report().lastSwapUs,session_->counters(),
                                android_->audio.stats().drained,android_->audio.takePeakGapUs());
            const auto frames=presentedFrames();
            const auto& issue=android_->report().uniform_fault;
            if (issue.total!=loggedUniforms && (!loggedUniforms || frames%FrameWindow::capacity==0)) {
                log("Uniform rejected GL_INVALID_OPERATION total=%llu f=%llu fn=%.*s "
                    "addr=0x%08x bytes=%u available=%u",
                    static_cast<unsigned long long>(issue.total),static_cast<unsigned long long>(issue.frame),
                    int(issue.call.size()),issue.call.data(),issue.address,issue.bytes,issue.available);
                loggedUniforms=issue.total;
            }
            if (diagnostics_) diagnostics_->presented(frames);
            checkpoint_=command_.op==NB_INIT && frames>=nextCheckpoint_;
            if (frames==1 || frames%FrameWindow::capacity==0) {
                log("frames=%llu draws=%llu JNI=%llu",static_cast<unsigned long long>(frames),
                    static_cast<unsigned long long>(android_->report().draws),
                    static_cast<unsigned long long>(android_->calls));
                const auto w=frameWindow_.flush();
                const auto& gl=android_->report();
                if (gl.bounded_uniforms) {
                    log("Uniform bounds total=%llu avoided=%llu saved_bytes=%llu rejected=%llu",
                        static_cast<unsigned long long>(gl.bounded_uniforms),
                        static_cast<unsigned long long>(gl.uniform_page_crossings),
                        static_cast<unsigned long long>(gl.uniform_bytes_saved),
                        static_cast<unsigned long long>(gl.uniform_fault.total));
                }
                if (w.intervals) {
                    const auto n=[](auto v){return static_cast<unsigned long long>(v);};
                    log("Pacing n=%llu elapsed_ms=%llu gt33=%llu gt100=%llu max_us=%llu swap_max_us=%llu "
                        "jit_us=%llu code_KiB=%llu clears=%llu pcm_empty=%llu pcm_max_us=%llu "
                        "p95_us=%llu p99_us=%llu peak_frame=%llu peak_jit_us=%llu peak_swap_us=%llu peak_pcm_us=%llu",
                        n(w.intervals),n(w.elapsedUs/1000),n(w.over33),n(w.over100),n(w.maxUs),n(w.maxSwapUs),
                        n(w.jitUs),n(w.generatedBytes/1024),n(w.cacheClears),n(w.emptyQueues),n(w.pcmGapUs),
                        n(w.p95Us),n(w.p99Us),n(frames-w.intervals+w.peakIndex),
                        n(w.peakJitUs),n(w.peakSwapUs),n(w.peakPcmUs));
                }
                const auto& audio=android_->audio.stats();
                log("OpenSL players=%llu rate=%u channels=%u bits=%u buffers=%llu consumed=%llu errors=%u op=%u status=%u",
                    static_cast<unsigned long long>(audio.players),audio.rate,audio.channels,audio.bits,
                    static_cast<unsigned long long>(audio.buffers),static_cast<unsigned long long>(audio.consumed),
                    audio.errors,audio.lastOp,audio.lastError);
            }
        });
        session_->attachFiles(std::move(appFiles));
    }
    require(!owner || env,"Missing native caller");
    require(op==NB_PE_TEXT?(slot==NB_PE && owner && text):!text,"Unexpected text argument");
    const bool isClass=op!=NB_ACTIVITY && op!=NB_PE_METHOD && op!=NB_STORE_INIT && op!=NB_PE_TEXT;
    command_={op,slot,env?android_->beginNativeCall(agentTid_,owner,isClass):0,
              {Word(left),right,Word(std::uint64_t(left)>>32)}};
    consumed_=replied_=false;
    protocolFailure_={};
    result_={};
    CpuResult result;
    std::uint64_t totalTicks=0;
    try {
        if (text) command_.args[0]=android_->nativeStringArgument(text);
        // Keep a watchdog for wedged calls, without stopping an interactive
        // game after a fixed total number of frames or elapsed seconds.
        do {
            checkpoint_=false;
            nextCheckpoint_=presentedFrames()+120;
            result=session_->resume(op==NB_INIT?20000000000ull:500000000ull);
            if (result.stop_reason=="bridge_yield" && !result.fault_trace.empty()) {
                // A signal handler can exit in a later pump, after this trace is gone.
                lastFault_=result.fault_trace.back();
                log("Handled ARM32 fault %s",describeStop(result,{}).history.c_str());
            }
            totalTicks+=result.ticks;
        } while (!replied_ && checkpoint_ && result.stop_reason=="bridge_yield");
    } catch (...) {
        failed_=true;
        if (env) android_->finishNativeCall(agentTid_);
        throw;
    }
    if (env) android_->finishNativeCall(agentTid_);
    if (result.stop_reason!="bridge_yield" || !replied_) {
        failed_=true;
        if (diagnostics_) diagnostics_->report("stop",presentedFrames());
        throw std::runtime_error(reportStop(result));
    }
    if (!result_.success) throw std::runtime_error(result_.error);
    if (op!=NB_MIX && op!=NB_PUMP)
        log("%s op=%u ticks=%llu result=%u",nb_names[slot],op,
            static_cast<unsigned long long>(totalTicks),result_.value);
    return result_.value;
}
}
