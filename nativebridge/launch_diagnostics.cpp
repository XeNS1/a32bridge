#include "launch_diagnostics.h"
#include "launch_symbols.h"
#include "../diagnostic/arm_exports.h"
#include "../../experiments/graphics32/guest/sdl_events.h"
#include <cerrno>
#include <cstdio>

namespace a32bridge::nb {
namespace {
using namespace std::literals;
static_assert(launchSymbols.size()<=GuestCodeProfile::capacity);

// Match only fixed, public directory prefixes. Never retain the guest path.
std::string_view areaOf(const GuestMemory& memory,std::uint32_t address) {
    std::array<std::uint8_t,192> bytes{};
    std::size_t used=0;
    while (used<bytes.size()) {
        const auto chunk=std::min<std::size_t>(bytes.size()-used,kGuestPageSize-address%kGuestPageSize);
        if (!memory.read(address,std::span{bytes}.subspan(used,chunk))) return {};
        const auto* end=static_cast<const std::uint8_t*>(std::memchr(bytes.data()+used,0,chunk));
        if (end) { used=static_cast<std::size_t>(end-bytes.data());break; }
        used+=chunk;
        if (address>UINT32_MAX-chunk) break;
        address+=static_cast<std::uint32_t>(chunk);
    }
    const std::string_view path{reinterpret_cast<const char*>(bytes.data()),used};
    const auto below=[path](std::string_view dir) {
        return path.starts_with(dir) && (path.size()==dir.size() || path[dir.size()]=='/');
    };
    if (below("/storage/emulated/0/Telltale/Minecraft") ||
        below("/storage/emulated/0/Android/data/com.telltalegames.minecraft100") ||
        below("/data/user/0/com.telltalegames.minecraft100/files")) {
        if (path.ends_with("_autosave.bundle")) return "autosave"sv;
        if (path.ends_with(".bundle")) return "save-slot"sv;
        if (path.ends_with(".prop")) return "preferences"sv;
    }
    if (below("/storage/emulated/0/Telltale/Minecraft/Net")) return "legacy-net"sv;
    if (below("/storage/emulated/0/Telltale/Minecraft")) return "legacy-game"sv;
    if (below("/storage/emulated/0/Telltale")) return "legacy-root"sv;
    if (below("/storage/emulated/0/Android/data/com.telltalegames.minecraft100")) return "external-app"sv;
    if (below("/data/user/0/com.telltalegames.minecraft100/files")) return "internal-app"sv;
    if (below("/storage/emulated/0/Android/obb/com.telltalegames.minecraft100")) return "obb"sv;
    return {};
}
}

void LaunchDiagnostics::prepare(std::span<const std::uint8_t> image) {
    struct Entry { Word offset; std::string_view label; };
    std::array<Entry,capacity> entries{};
    std::size_t size=0;
    const bool valid=diagnostic::ArmExports{image}.visit(launchLabel,[&](Word offset,std::string_view label){
        if (size==entries.size()) return false;
        entries[size++]={offset,label};
        return true;
    });
    if (!valid || !size) {
        log("DLC profile=unavailable symbols=0");
        return;
    }
    auto selected=std::span{entries}.first(size);
    std::sort(selected.begin(),selected.end(),[](auto a,auto b){return a.offset<b.offset;});
    std::array<Word,capacity> offsets{};
    std::size_t count=0;
    for (const auto& entry:selected) {
        if (count && entry.offset==offsets[count-1]) continue;
        labels_[count]=entry.label;
        offsets[count++]=entry.offset;
    }
    code_.emplace("/a32bridge/lib/libGameEngine.so",std::span{offsets}.first(count));
    log("DLC profile=engine symbols=%zu/%zu",count,launchSymbols.size());
}

void LaunchDiagnostics::observeIo(std::string_view area,Word number,Word error,Count frame) noexcept {
    for (auto& row:io_) {
        if (!row.hits) row={area,number,error,frame};
        if (row.area!=area || row.syscall!=number || row.error!=error) continue;
        row.last=frame;
        if (!row.hits++ && error)
            log("DLC first f=%llu area=%s nr=%u errno=%u",frame,area.data(),number,error);
        return;
    }
    ++omitted_;
}
void LaunchDiagnostics::syscall(const GuestSyscall& e,const GuestMemory& memory,Count frame) noexcept {
    const Word error=e.completed && e.result>=Word(-4095)?0-e.result:0;
    const auto n=e.number;
    if (error==ENOSYS) ++unsupported_;
    if ((n>=281 && n<=297) || n==365 || n==366 || n==374 || n==417) {
        ++sockets_;
        if (n==283) ++connects_;
        if (error) {
            ++networkErrors_;
            observeIo("socket",n,error,frame);
        }
        return;
    }
    if (!e.completed) return;
    if (error && (n==4 || n==6 || n==93 || n==118 || n==146 || n==148 || n==181 || n==194 ||
                  n==362 || n==393)) {
        observeIo("write-error",n,error,frame);
        return;
    }
    if (error && (n==45 || n==91 || n==125 || n==163 || n==192)) {
        observeIo("memory",n,error,frame);
        return;
    }
    Word path=0;
    switch (n) {
    case 5:case 8:case 10:case 12:case 33:case 38:case 39:case 85:case 92:case 99:case 106:case 107:case 193:
    case 195:case 196:case 266:path=e.arguments[0];break;
    case 322:case 323:case 327:case 328:case 329:case 332:case 334:case 382:case 397:case 439:path=e.arguments[1];break;
    default:return;
    }
    const auto area=areaOf(memory,path);
    if (!area.empty()) observeIo(area,n,error,frame);
    else if (error && (n==39 || n==323 || error==EROFS || error==EACCES || error==EPERM))
        observeIo("other",n,error,frame);
}

void LaunchDiagnostics::java(std::string_view name,bool value,Count frame) noexcept {
    if (name=="onUnlockAchievement") {
        log("Java f=%llu method=onUnlockAchievement status=%s",frame,value?"returned":"threw");
        return;
    }
    if (name=="requestPermission") {
        if (!requests_) { boundary_=frame;report("before-permission",frame); }
        ++requests_;
        return;
    }
    if (name=="updatePurchases") { ++updates_;return; }
    auto* outcome=name=="isDataAvailable"?&ready_:name=="hasPermission"?&permission_:
                  name=="isNetworkAvailable"?&network_:nullptr;
    if (!outcome) return;
    auto& count=value?outcome->yes:outcome->no;
    if (!count++) {
        const char* label=outcome==&ready_?"isDataAvailable":outcome==&permission_?"hasPermission":"isNetworkAvailable";
        log("DLC first f=%llu method=%s result=%u",frame,label,unsigned(value));
    }
}

void LaunchDiagnostics::lifecycle(Word type,bool granted,Count frame) noexcept {
    if (type==PERMISSION_RESULT) {
        ++(granted?callback_.yes:callback_.no);
        if (callback_.yes+callback_.no<=8)
            log("DLC event f=%llu permission=%u",frame,unsigned(granted));
        return;
    }
    const char* name=type==PAUSE?"pause":type==RESUME?"resume":type==QUIT?"quit":
                     type==DESTROYED?"surface-destroyed":nullptr;
    if (name && events_++<32) report(name,frame);
}

void LaunchDiagnostics::presented(Count frame) noexcept {
    const auto delta=frame-boundary_;
    if (frame==1 || frame%600==0 || (requests_ && (delta==1 || delta==30 || delta==150 || delta==300)))
        report("frame",frame);
}

void LaunchDiagnostics::emitPoints(Count frame) noexcept {
    if (!code_) return;
    const auto points=code_->points();
    std::array<std::size_t,capacity> indices{};
    std::size_t count=0;
    for (std::size_t i=0;i<points.size();++i)
        if (points[i].hits!=previous_[i]) indices[count++]=i;
    auto changed=std::span{indices}.first(count);
    std::sort(changed.begin(),changed.end(),[points](auto i,auto j){return points[i].lastOrder<points[j].lastOrder;});
    // Pack multiple entries into one bounded log line, ordered by last visit.
    // Each entry is name=total_hits@first_frame-last_frame.
    char line[400]{};
    std::size_t used=0;
    for (auto index:changed) {
        const auto& p=points[index];
        const auto label=labels_[index];
        if (used+label.size()+66>=sizeof(line)) {
            log("DLC calls f=%llu%s",frame,line);
            used=0;
        }
        const auto n=std::snprintf(line+used,sizeof(line)-used," %s=%llu@%llu-%llu",label.data(),
            Count(p.hits),Count(p.firstFrame),Count(p.lastFrame));
        if (n>0 && static_cast<std::size_t>(n)<sizeof(line)-used) used+=static_cast<std::size_t>(n);
        previous_[index]=p.hits;
    }
    if (used) log("DLC calls f=%llu%s",frame,line);
}

void LaunchDiagnostics::report(const char* reason,Count frame) noexcept {
    log("DLC state f=%llu reason=%s requests=%llu granted=%llu denied=%llu hasYes=%llu hasNo=%llu "
        "updates=%llu readyYes=%llu readyNo=%llu onlineYes=%llu onlineNo=%llu "
        "sockets=%llu connect=%llu socketErrors=%llu enosys=%llu omitted=%llu",
        frame,reason,requests_,callback_.yes,callback_.no,permission_.yes,permission_.no,
        updates_,ready_.yes,ready_.no,network_.yes,network_.no,
        sockets_,connects_,networkErrors_,unsupported_,omitted_);
    for (auto& row:io_) if (row.hits!=row.reported) {
        log("DLC io f=%llu area=%s nr=%u errno=%u hits=%llu first=%llu last=%llu",frame,
            row.area.data(),row.syscall,row.error,row.hits,row.first,row.last);
        row.reported=row.hits;
    }
    emitPoints(frame);
}
}
