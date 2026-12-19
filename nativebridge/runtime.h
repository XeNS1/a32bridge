#pragma once
#include "android_process.h"
#include "profile.h"
#include "launch_diagnostics.h"
#include "frame_window.h"
#include <array>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>

namespace a32bridge::nb {
using Word=std::uint32_t;
struct Directory {
    std::string path;
    Package package;
    bool game() const noexcept { return package==Package::Game || package==Package::Pocket; }
    bool permits(Word slot) const noexcept { return permitsLibrary(package,slot); }
};
struct ActivityTransfer {
    ANativeActivity* activity=nullptr;
    NbActivityInfo info{};
    ARect rect{};
    std::vector<std::uint8_t> saved;
};
class Runtime final:public GuestProcessBridge {
    Directory directory_;
    FrameWindow frameWindow_;
    std::unique_ptr<LaunchDiagnostics> diagnostics_;
    std::optional<graphics::UniformArraySource> skinning_;
    bool allowUdp() const noexcept override {
        return directory_.package==Package::Pocket &&
            (!getenv("A32BRIDGE_CLI_DIR") || getenv("A32BRIDGE_TEST_UDP"));
    }
    GuestBufferSource* bufferSource() noexcept override {
        return skinning_?&skinning_->binding:nullptr;
    }
    GuestCodeProfile* codeProfile() noexcept override {
        return diagnostics_?diagnostics_->profile():nullptr;
    }
    void observeSyscall(const GuestSyscall& event,const GuestMemory& memory) override {
        if (diagnostics_) diagnostics_->syscall(event,memory,presentedFrames());
    }
    std::unique_ptr<app::AndroidProcess> android_;
    std::unique_ptr<ElfSession> session_;
    ActivityTransfer* transfer_=nullptr;
    NbRequest command_{};
    NbReply result_{};
    Word agentTid_=0;
    std::uint64_t nextCheckpoint_=0;
    bool consumed_=false,replied_=false,failed_=false,checkpoint_=false;
    bool paused_=false,surfaceLost_=false;
    std::string_view protocolFailure_;
    std::optional<GuestFault> lastFault_;
    std::string reportStop(const CpuResult& result);
    bool dispatch(Word tag,Word tid,std::array<Word,16>& regs,GuestMemory& memory) override;
    bool yieldRequested() const noexcept override {
        return replied_ || checkpoint_;
    }
    void threadExited(Word tid) override;
    std::uint64_t presentedFrames() const noexcept override;
    unsigned timeLimitSeconds() const noexcept override { return command_.op==NB_INIT?maxSeconds:15; }
public:
    explicit Runtime(Directory directory);
    const Directory& directory() const noexcept { return directory_; }
    Word request(Word op,Word slot,JNIEnv* env=nullptr,jobject owner=nullptr,jlong left=0,Word right=0,
                 jstring text=nullptr);
    void activity(JNIEnv* env,ActivityTransfer& transfer,Word event,Word value);
    app::AndroidProcess& platform() { return *android_; }
};
}
