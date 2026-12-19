#include "guest_jni.h"
#include <algorithm>
#include <bit>
#include <stdexcept>
#include <string>

namespace a32bridge {
namespace {
constexpr std::uint32_t kStringUnitLimit = 128;
constexpr std::uint32_t kCopyBase = 0x40002000;
constexpr std::uint32_t kCommit = 1, kAbort = 2;
constexpr std::uint32_t kScalarTokenBase=0x20100;
constexpr std::uint32_t kFirstStaticScalarSlot=117, kLastStaticScalarSlot=143;
enum class StaticArgumentForm { Variadic, VaList, JValues };

bool putWord(GuestMemory& m,std::uint32_t address,std::uint32_t value,bool initialize=false) {
    const std::array<std::uint8_t,4> bytes{static_cast<std::uint8_t>(value),static_cast<std::uint8_t>(value>>8),
        static_cast<std::uint8_t>(value>>16),static_cast<std::uint8_t>(value>>24)};
    if (initialize) { m.initialize(address,bytes);return true; }return m.write(address,bytes);
}
std::uint32_t word(GuestMemory& m,std::uint32_t address) {
    std::array<std::uint8_t,4> bytes{};
    if (!m.read(address,bytes)) throw std::invalid_argument("jni_word_unmapped");
    return bytes[0]|(std::uint32_t{bytes[1]}<<8)|(std::uint32_t{bytes[2]}<<16)|(std::uint32_t{bytes[3]}<<24);
}
std::uint64_t doubleWord(GuestMemory& memory,std::uint32_t address) {
    return std::uint64_t{word(memory,address)} | (std::uint64_t{word(memory,address+4)}<<32);
}

struct ScalarArguments { std::int64_t wide;float single;double real; };

ScalarArguments readScalarArguments(GuestMemory& memory,const std::array<std::uint32_t,16>& regs,StaticArgumentForm form) {
    // With three fixed words, AAPCS32 spills the first aligned jlong to the stack.
    // The va_list is passed as its sole pointer member and can require alignment.
    const auto raw=form==StaticArgumentForm::Variadic ? regs[13] : regs[3];
    const auto address=form==StaticArgumentForm::VaList ? (std::uint64_t{raw}+7)&~std::uint64_t{7} : raw;
    if (!raw || raw%4 || address>UINT32_MAX || address%8 || !memory.access(address,24,Read))
        throw std::invalid_argument("jni_scalar_arguments_unmapped_or_unaligned");
    const auto start=static_cast<std::uint32_t>(address);
    const auto single=form==StaticArgumentForm::JValues ? std::bit_cast<float>(word(memory,start+8))
        : static_cast<float>(std::bit_cast<double>(doubleWord(memory,start+8)));
    return {std::bit_cast<std::int64_t>(doubleWord(memory,start)),single,
            std::bit_cast<double>(doubleWord(memory,start+16))};
}
std::string asciiString(GuestMemory& m,std::uint32_t address) {
    std::string text;
    for (std::uint64_t i=0;i<=255;++i) {
        std::array<std::uint8_t,1> byte{};
        if (std::uint64_t{address}+i>0xffffffffu || !m.read(static_cast<std::uint32_t>(address+i),byte))
            throw std::invalid_argument("jni_string_unmapped");
        if (!byte[0]) return text;
        if (byte[0]>127) throw std::invalid_argument("jni_non_ascii_unsupported");
        text.push_back(static_cast<char>(byte[0]));
    }
    throw std::invalid_argument("jni_string_limit");
}

std::vector<std::uint16_t> readModifiedUtf8(GuestMemory& memory, std::uint32_t address) {
    if (!address) throw std::invalid_argument("jni_null_utf8_string");
    std::uint64_t cursor = address;
    const auto readByte = [&] {
        std::array<std::uint8_t, 1> byte{};
        if (cursor > 0xffffffffu || !memory.read(static_cast<std::uint32_t>(cursor), byte))
            throw std::invalid_argument("jni_utf8_input_unmapped");
        ++cursor;
        return byte[0];
    };
    const auto continuation = [&] {
        const auto byte = readByte();
        if ((byte & 0xc0) != 0x80) throw std::invalid_argument("jni_utf8_continuation");
        return byte & 0x3f;
    };

    std::vector<std::uint16_t> units;
    for (;;) {
        const auto lead = readByte();
        if (!lead) return units;
        if (units.size() == kStringUnitLimit) throw std::invalid_argument("jni_utf8_string_limit");
        if (lead <= 0x7f) {
            units.push_back(lead);
        } else if (lead >= 0xc0 && lead <= 0xdf) {
            const auto unit = ((lead & 0x1f) << 6) | continuation();
            if (unit && unit < 0x80) throw std::invalid_argument("jni_utf8_overlong");
            units.push_back(unit);
        } else if (lead >= 0xe0 && lead <= 0xef) {
            const auto middle = continuation();
            const auto last = continuation();
            const auto unit = ((lead & 0x0f) << 12) | (middle << 6) | last;
            if (unit < 0x800) throw std::invalid_argument("jni_utf8_overlong");
            units.push_back(unit);
        } else {
            throw std::invalid_argument("jni_utf8_lead_byte");
        }
    }
}

std::vector<std::uint8_t> encodeModifiedUtf8(std::span<const std::uint16_t> units) {
    std::vector<std::uint8_t> bytes;
    bytes.reserve(units.size() * 3);
    for (const auto unit : units) {
        if (unit && unit <= 0x7f) {
            bytes.push_back(unit);
        } else if (unit <= 0x7ff) {
            bytes.push_back(0xc0 | (unit >> 6));
            bytes.push_back(0x80 | (unit & 0x3f));
        } else {
            // Surrogate code units are encoded separately in JNI Modified UTF-8.
            bytes.push_back(0xe0 | (unit >> 12));
            bytes.push_back(0x80 | ((unit >> 6) & 0x3f));
            bytes.push_back(0x80 | (unit & 0x3f));
        }
    }
    return bytes;
}

std::vector<std::uint8_t> encodeUtf16(std::span<const std::uint16_t> units) {
    std::vector<std::uint8_t> bytes(units.size()*2);
    for (std::size_t i=0; i<units.size(); ++i) {
        bytes[i*2]=units[i];
        bytes[i*2+1]=units[i]>>8;
    }
    return bytes;
}

std::vector<std::uint8_t> encodeArray(std::span<const GuestArrayElement> values, std::uint32_t width) {
    std::vector<std::uint8_t> bytes(values.size()*width);
    for (std::size_t i=0; i<values.size(); ++i)
        for (std::uint32_t b=0; b<width; ++b)
            bytes[i*width+b]=values[i]>>(b*8);
    return bytes;
}

std::vector<GuestArrayElement> decodeArray(std::span<const std::uint8_t> bytes, std::uint32_t width) {
    std::vector<GuestArrayElement> values(bytes.size()/width);
    for (std::size_t i=0; i<values.size(); ++i)
        for (std::uint32_t b=0; b<width; ++b)
            values[i]|=GuestArrayElement{bytes[i*width+b]}<<(b*8);
    return values;
}
}
void GuestJni::install(GuestMemory& m) { installJniTables(m); }
void installJniTables(GuestMemory& m) {
    m.map(kJniEnv,4096,Read|Write);m.map(kJniStubs,4096,Read|Execute);
    putWord(m,kJniEnv,kEnvTable,true);putWord(m,kJniVm,kVmTable,true);
    for (std::uint32_t i=0;i<233;++i) {
        putWord(m,kEnvTable+i*4,kJniStubs+i*8,true);
        putWord(m,kJniStubs+i*8,0xef000000|0x1000|i,true);
        putWord(m,kJniStubs+i*8+4,0xe12fff1e,true); // ARM bx lr
    }
    for (std::uint32_t i=0;i<8;++i) {
        putWord(m,kVmTable+i*4,kVmStubs+i*8,true);
        putWord(m,kVmStubs+i*8,0xef000000|0x2000|i,true);
        putWord(m,kVmStubs+i*8+4,0xe12fff1e,true);
    }
    m.makeReadOnly(kJniEnv,4096);
}
void GuestJni::finishCall(GuestMemory& memory) noexcept {
    for (std::size_t index=0; index<next_copy_; ++index) {
        if (copies_[index].owner) memory.unmapPage(kCopyBase + static_cast<std::uint32_t>(index)*kGuestPageSize);
        copies_[index]={};
    }
    next_copy_=0;
    critical_copies_=0;
}
GuestJni::GuestCopy* GuestJni::findCopy(std::uint32_t address) noexcept {
    if (address<kCopyBase || address%kGuestPageSize) return nullptr;
    const auto index=(address-kCopyBase)/kGuestPageSize;
    if (index>=next_copy_ || !copies_[index].owner) return nullptr;
    return &copies_[index];
}
std::uint32_t GuestJni::publishCopy(GuestMemory& memory,std::span<const std::uint8_t> bytes,std::uint32_t is_copy,GuestCopy copy) {
    if (next_copy_==copies_.size()) return 0;
    // A fresh page makes a released pointer invalid for the rest of this call.
    const auto address=kCopyBase + static_cast<std::uint32_t>(next_copy_)*kGuestPageSize;
    const auto permissions=copy.kind==CopyKind::PrimitiveArray ? std::uint8_t(Read|Write) : std::uint8_t(Read);
    memory.map(address,kGuestPageSize,permissions);
    copies_[next_copy_++]=copy;
    memory.initialize(address,bytes);
    const std::array<std::uint8_t,1> copied{1};
    if (is_copy && !memory.write(is_copy,copied)) throw std::invalid_argument("jni_copy_flag_unmapped");
    if (copy.critical) ++critical_copies_;
    return address;
}
bool GuestJni::dispatch(std::uint32_t tag,std::array<std::uint32_t,16>& r,GuestMemory& m) {
    const bool vm=tag>=0x2000 && tag<0x2008;
    const bool env=tag>=0x1000 && tag<0x1000+233;
    if (!vm && !env) return reject("jni_bad_trap");
    const auto slot=tag-(vm?0x2000:0x1000);last_slot=slot;
    if (r[15]!=(vm?kVmStubs:kJniStubs)+slot*8+4) return reject("jni_bad_trap_pc");
    if (r[0]!=(vm?kJniVm:kJniEnv)) return reject("jni_bad_interface_pointer");
    if (call_count==calls.size()) return reject("jni_callback_limit");
    calls[call_count++]=tag;
    if (critical_copies_ && (vm || slot<222 || slot>225)) return reject("jni_critical_region_active");
    try {
        if (vm) {
            const bool get_env=slot==6;
            if (!get_env && slot!=4 && slot!=7) return reject("jni_vm_slot_unsupported");
            if (r[1]%4 || !m.access(r[1],4,Write)) return reject("jni_env_output_unmapped");
            if (get_env && r[2]!=0x10002 && r[2]!=0x10004 && r[2]!=kJniVersion) {
                putWord(m,r[1],0);r[0]=static_cast<std::uint32_t>(-3);return true; // JNI_EVERSION
            }
            if (!host_.envAvailable()) {
                putWord(m,r[1],0);r[0]=static_cast<std::uint32_t>(get_env?-2:-1);return true;
            }
            // Attaching an already attached Java thread returns its environment.
            // Only the guest interface address crosses into the LP32 ABI.
            if (!putWord(m,r[1],kJniEnv)) return reject("jni_env_output_unmapped");
            r[0]=0;return true;
        }
        // ExceptionCheck/Clear are allowed while a Java exception is pending.
        if (slot==228) { r[0]=host_.exceptionCheck()?1:0;return true; }
        if (slot==17) { host_.exceptionClear();r[0]=0;return true; }
        if (slot==227) { // DeleteWeakGlobalRef may run while an exception is pending.
            if (!host_.weakReferencesEnabled()) return reject("jni_slot_unsupported");
            host_.referenceWeakDelete(r[1]);r[0]=0;return true;
        }
        if (slot==22 || slot==23) {
            if (!host_.stringReferencesEnabled() && (slot==22 || !host_.arrayRegionsEnabled())) return reject("jni_slot_unsupported");
            host_.referenceDelete(r[1],slot==22);r[0]=0;return true;
        }
        if (slot==20) { // PopLocalFrame
            if (!host_.stringReferencesEnabled() && !host_.arrayRegionsEnabled()) return reject("jni_slot_unsupported");
            if (r[1] && host_.exceptionCheck()) return reject("jni_pending_exception");
            r[0] = host_.referencePopLocalFrame(r[1]);
            return true;
        }
        const bool release_array=(slot>=191 && slot<=198) || slot==223;
        const bool release_critical=slot==223 || slot==225;
        if (slot==166 || slot==170 || release_critical || release_array) { // Releases are valid during exception cleanup.
            if (release_array ? !host_.arrayRegionsEnabled() : !host_.stringReferencesEnabled()) return reject("jni_slot_unsupported");
            const auto address=r[2];
            const auto kind=release_array ? CopyKind::PrimitiveArray : (slot==170 ? CopyKind::ModifiedUtf8String : CopyKind::Utf16String);
            auto* copy=findCopy(address);
            if (!copy || copy->kind!=kind || copy->critical!=release_critical) return reject("jni_copy_pointer");
            if (!r[1] || (r[1]!=copy->owner && (host_.exceptionCheck() || !host_.referenceSame(copy->owner,r[1]))))
                return reject("jni_copy_owner");
            if (release_array) {
                const auto element_kind=release_critical ? copy->element_kind : static_cast<GuestArrayKind>(slot-191);
                if (element_kind!=copy->element_kind || r[3]>kAbort) return reject("jni_array_copy_type_or_mode");
                if (r[3]!=kAbort) {
                    const auto width=guestArrayWidth(element_kind);
                    std::vector<std::uint8_t> bytes(copy->length*width);
                    if (!m.read(address,bytes)) return reject("jni_array_copy_unmapped");
                    host_.referenceArrayWriteBack(r[1],element_kind,decodeArray(bytes,width));
                    if (r[3]==kCommit) { r[0]=0;return true; }
                }
            }
            if (!m.unmapPage(address)) return reject("jni_copy_pointer");
            if (release_critical) --critical_copies_;
            *copy={};
            r[0]=0;
            return true;
        }
        if (host_.exceptionCheck()) return reject("jni_pending_exception");
        if (slot>=kFirstStaticScalarSlot && slot<=kLastStaticScalarSlot) {
            const auto ordinal=(slot-kFirstStaticScalarSlot)/3;
            const auto kind=static_cast<StaticScalarKind>(ordinal);
            const auto form=static_cast<StaticArgumentForm>((slot-kFirstStaticScalarSlot)%3);
            if (r[1]!=kClassToken || !class_live_) return reject("jni_invalid_class_token");
            if (kind==StaticScalarKind::Int) {
                if (r[2]!=kMixToken && r[2]!=kFailToken) return reject("jni_invalid_method_token");
                if (r[2]==kMixToken ? !mix_live_ : !fail_live_) return reject("jni_invalid_method_token");
                std::uint32_t first,second;
                if (form==StaticArgumentForm::Variadic) {
                    if (!r[13] || r[13]%8 || !m.access(r[13],4,Read)) return reject("jni_arguments_unmapped_or_unaligned");
                    first=r[3];second=word(m,r[13]);
                } else {
                    const auto stride=form==StaticArgumentForm::JValues ? 8u : 4u;
                    if (!r[3] || r[3]%stride || !m.access(r[3],stride*2,Read))
                        return reject("jni_arguments_unmapped_or_unaligned");
                    first=word(m,r[3]);second=word(m,r[3]+stride);
                }
                r[0]=std::bit_cast<std::uint32_t>(
                    host_.callInt(r[2]==kFailToken,std::bit_cast<std::int32_t>(first),std::bit_cast<std::int32_t>(second)));
                return true;
            }
            if (r[2]!=kScalarTokenBase+ordinal || !static_scalar_live_[ordinal]) return reject("jni_invalid_method_token");
            const auto args=readScalarArguments(m,r,form);
            const auto bits=host_.callStaticScalar(kind,args.wide,args.single,args.real);
            r[0]=static_cast<std::uint32_t>(bits);
            if (kind==StaticScalarKind::Long || kind==StaticScalarKind::Double) r[1]=static_cast<std::uint32_t>(bits>>32);
            return true;
        }
        switch (slot) {
        case 4:r[0]=host_.version()>=kJniVersion?kJniVersion:0;return true;
        case 219: // GetJavaVM
            if (r[1]%4 || !m.access(r[1],4,Write)) return reject("jni_vm_output_unmapped");
            if (!host_.envAvailable()) { r[0]=static_cast<std::uint32_t>(-1);return true; }
            if (!putWord(m,r[1],kJniVm)) return reject("jni_vm_output_unmapped");
            r[0]=0;return true;
        case 19: // PushLocalFrame
            if (!host_.stringReferencesEnabled() && !host_.arrayRegionsEnabled()) return reject("jni_slot_unsupported");
            if (std::bit_cast<std::int32_t>(r[1]) <= 0) return reject("jni_local_frame_capacity_invalid");
            r[0] = host_.referencePushLocalFrame(r[1]) ? 0 : static_cast<std::uint32_t>(-1);
            return true;
        case 26: // EnsureLocalCapacity
            if (!host_.stringReferencesEnabled() && !host_.arrayRegionsEnabled()) return reject("jni_slot_unsupported");
            if (std::bit_cast<std::int32_t>(r[1]) < 0) return reject("jni_local_frame_capacity_invalid");
            r[0] = host_.referenceEnsureLocalCapacity(r[1]) ? 0 : static_cast<std::uint32_t>(-1);
            return true;
        case 21:case 25:
            if(!host_.stringReferencesEnabled() && (slot==21 || !host_.arrayRegionsEnabled()))return reject("jni_slot_unsupported");
            r[0]=host_.referenceClone(r[1],slot==21);return true;
        case 226:
            if (!host_.weakReferencesEnabled()) return reject("jni_slot_unsupported");
            r[0]=host_.referenceWeakNew(r[1]);return true;
        case 24:
            if(!host_.stringReferencesEnabled() && !host_.arrayRegionsEnabled())return reject("jni_slot_unsupported");
            r[0]=host_.referenceSame(r[1],r[2])?1:0;return true;
        case 232: // JNI GetObjectRefType
            if (!host_.stringReferencesEnabled() && !host_.arrayRegionsEnabled()) return reject("jni_slot_unsupported");
            r[0] = static_cast<std::uint32_t>(host_.referenceType(r[1]));
            return true;
        case 171:
            if(!host_.arrayRegionsEnabled())return reject("jni_slot_unsupported");
            r[0]=host_.referenceArrayLength(r[1]);return true;
        case 175:case 176:case 177:case 178:case 179:case 180:case 181:case 182:
            if(!host_.arrayRegionsEnabled())return reject("jni_slot_unsupported");
            if(r[1]>kArrayElementLimit)return reject("jni_array_length_range");
            r[0]=host_.referenceArrayNew(static_cast<GuestArrayKind>(slot-175),r[1]);return true;
        case 183:case 184:case 185:case 186:case 187:case 188:case 189:case 190:case 222: {
            if (!host_.arrayRegionsEnabled()) return reject("jni_slot_unsupported");
            if (r[2] && !m.access(r[2],1,Write)) return reject("jni_copy_flag_unmapped");
            const bool critical=slot==222;
            const auto kind=critical ? host_.referenceArrayKind(r[1]) : static_cast<GuestArrayKind>(slot-183);
            const auto length=host_.referenceArrayLength(r[1]);
            if (length>kArrayElementLimit) return reject("jni_array_length_range");
            if (next_copy_==copies_.size()) { r[0]=0;return true; }
            const auto values=host_.referenceArrayRegion(r[1],kind,0,length);
            if (values.size()!=length) return reject("jni_array_host_length");
            r[0]=publishCopy(m,encodeArray(values,guestArrayWidth(kind)),r[2],{r[1],CopyKind::PrimitiveArray,kind,length,critical});
            return true;
        }
        case 199:case 200:case 201:case 202:case 203:case 204:case 205:case 206:
        case 207:case 208:case 209:case 210:case 211:case 212:case 213:case 214: {
            if(!host_.arrayRegionsEnabled())return reject("jni_slot_unsupported");
            const bool get=slot<207;
            const auto kind=static_cast<GuestArrayKind>(slot-(get?199:207));
            const auto width=guestArrayWidth(kind);
            if(r[13]%8 || !m.access(r[13],4,Read))return reject("jni_array_stack_pointer");
            const auto buffer=word(m,r[13]),start=r[2],length=r[3];
            if(start>kArrayElementLimit || length>kArrayElementLimit || !buffer || buffer%width ||
               !m.access(buffer,(length?length:1)*width,get?Read|Write:Read))return reject("jni_array_buffer_range");
            const auto size=host_.referenceArrayLength(r[1]);if(start>size || length>size-start)return reject("jni_array_region_range");
            if(get){
                const auto values=host_.referenceArrayRegion(r[1],kind,start,length);if(values.size()!=length)return reject("jni_array_host_length");
                const auto bytes=encodeArray(values,width);
                if(length && !m.write(buffer,bytes))return reject("jni_array_buffer_range");
            }else{
                std::vector<std::uint8_t> bytes(length*width);if(length && !m.read(buffer,bytes))return reject("jni_array_buffer_range");
                host_.referenceArraySetRegion(r[1],kind,start,decodeArray(bytes,width));
            }r[0]=0;return true;
        }
        case 163: {
            if(!host_.stringReferencesEnabled())return reject("jni_slot_unsupported");
            if(r[2]>kStringUnitLimit || (r[2] && (r[1]%2 || !m.access(r[1],r[2]*2,Read))))return reject("jni_utf16_input_range");
            std::vector<std::uint16_t> units(r[2]);
            for(std::uint32_t i=0;i<r[2];++i){std::array<std::uint8_t,2> b{};
                if(!m.read(r[1]+i*2,b))return reject("jni_utf16_input_range");
                units[i]=b[0]|(std::uint16_t{b[1]}<<8);}
            r[0]=host_.referenceNewString(units);return true;
        }
        case 164:
            if(!host_.stringReferencesEnabled())return reject("jni_slot_unsupported");
            r[0]=host_.referenceStringLength(r[1]);return true;
        case 165: case 168: case 169: case 224: { // String copies and Modified UTF-8 length.
            if (!host_.stringReferencesEnabled()) return reject("jni_slot_unsupported");
            const auto is_copy=slot==168 ? 0 : r[2];
            if (is_copy && !m.access(is_copy,1,Write)) return reject("jni_string_copy_flag_unmapped");
            const auto length = host_.referenceStringLength(r[1]);
            if (length > kStringUnitLimit) return reject("jni_utf16_string_range");
            if (slot!=168 && next_copy_==copies_.size()) { r[0]=0;return true; }
            const auto units = host_.referenceStringRegion(r[1], 0, length);
            if (units.size() != length) return reject("jni_utf16_host_length");
            const bool utf16=slot==165 || slot==224;
            auto bytes=utf16 ? encodeUtf16(units) : encodeModifiedUtf8(units);
            if (slot==168) { r[0]=bytes.size();return true; }

            if (!utf16) bytes.push_back(0);
            r[0]=publishCopy(m,bytes,is_copy,{r[1],utf16?CopyKind::Utf16String:CopyKind::ModifiedUtf8String,{},length,slot==224});
            return true;
        }
        case 220: case 221: { // GetStringRegion / GetStringUTFRegion
            if(!host_.stringReferencesEnabled())return reject("jni_slot_unsupported");
            if(r[13]%8 || !m.access(r[13],4,Read))return reject("jni_utf16_stack_pointer");
            const auto out=word(m,r[13]),start=r[2],length=r[3];
            if (start > kStringUnitLimit || length > kStringUnitLimit) return reject("jni_utf16_string_range");
            if (slot == 220 && length && (out%2 || !m.access(out,length*2,Read|Write)))return reject("jni_utf16_output_range");
            const auto size=host_.referenceStringLength(r[1]);
            if(start>size || length>size-start)return reject("jni_utf16_string_range");
            const auto units=host_.referenceStringRegion(r[1],start,length);
            if(units.size()!=length)return reject("jni_utf16_host_length");
            const auto bytes=slot==220 ? encodeUtf16(units) : encodeModifiedUtf8(units);
            if (!bytes.empty() && (!out || !m.write(out,bytes)))
                return reject(slot==220 ? "jni_utf16_output_range" : "jni_utf8_output_range");
            r[0]=0;return true;
        }
        case 6:
            if (policy_ && asciiString(m,r[1])==policy_->class_name) {
                registration_class_live_=host_.findRegistrationClass();
                r[0]=registration_class_live_?policy_->class_token:0;return true;
            }
            if (asciiString(m,r[1])!="org/a32bridge/runtimeprobe/HostCallbacks") return reject("jni_class_not_allowlisted");
            class_live_=host_.findClass();r[0]=class_live_?kClassToken:0;return true;
        case 215: {
            if (!policy_) return reject("jni_registration_disabled");
            if (r[1]!=policy_->class_token || !registration_class_live_) return reject("jni_invalid_registration_class");
            const std::array<AllowedNativeMethod,2> legacy{{{NativeMethodKind::Mix,"mix","(II)I",policy_->mix},
                {NativeMethodKind::Constant,"constant","()I",policy_->constant}}};
            const auto allowed=policy_->methods.empty()?std::span<const AllowedNativeMethod>{legacy}:policy_->methods;
            if (allowed.empty() || allowed.size()>4 || r[3]!=allowed.size()) return reject("jni_registration_count");
            if (r[2]%4 || !m.access(r[2],allowed.size()*12,Read)) return reject("jni_registration_table_unmapped_or_unaligned");
            std::array<GuestNativeMethod,4> methods{};std::array<bool,4> seen{};
            for (std::uint32_t i=0;i<allowed.size();++i) {
                const auto base=r[2]+i*12;
                const auto name=asciiString(m,word(m,base)),signature=asciiString(m,word(m,base+4));
                const auto function=word(m,base+8);
                const auto found=std::find_if(allowed.begin(),allowed.end(),[&](const auto& a){return name==a.name && signature==a.signature;});
                if(found==allowed.end() || seen[found-allowed.begin()])return reject("jni_registration_method_not_allowlisted");
                seen[found-allowed.begin()]=true;
                if (!found->address || function!=found->address || !m.access(function&~1u,4,Execute))
                    return reject("jni_registration_function_not_allowlisted");
                methods[i]={found->kind,function};
            }
            // Validate the entire LP32 table before any actual ART mutation.
            r[0]=std::bit_cast<std::uint32_t>(host_.registerNatives(std::span{methods}.first(allowed.size())));return true;
        }
        case 216:
            if (!policy_) return reject("jni_registration_disabled");
            if (r[1]!=policy_->class_token || !registration_class_live_) return reject("jni_invalid_registration_class");
            r[0]=std::bit_cast<std::uint32_t>(host_.unregisterNatives());return true;
        case 113: {
            if (r[1]!=kClassToken || !class_live_) return reject("jni_invalid_class_token");
            const auto name=asciiString(m,r[2]),signature=asciiString(m,r[3]);
            if (signature=="(II)I" && (name=="mix" || name=="fail")) {
                const bool failure=name=="fail";
                const bool found=host_.findMethod(failure);
                if (failure) fail_live_=found;else mix_live_=found;
                r[0]=found?(failure?kFailToken:kMixToken):0;
                return true;
            }
            const auto match=std::find_if(kStaticScalarMethods.begin(),kStaticScalarMethods.end(),[&](const auto& method){
                return !method.name.empty() && method.name==name && method.signature==signature;
            });
            if (match==kStaticScalarMethods.end()) return reject("jni_signature_not_allowlisted");
            const auto ordinal=static_cast<std::size_t>(match-kStaticScalarMethods.begin());
            const bool found=host_.findStaticScalar(static_cast<StaticScalarKind>(ordinal));
            static_scalar_live_[ordinal]=found;
            r[0]=found?kScalarTokenBase+static_cast<std::uint32_t>(ordinal):0;
            return true;
        }
        case 167: { // NewStringUTF
            if (host_.stringReferencesEnabled()) {
                r[0] = host_.referenceNewString(readModifiedUtf8(m, r[1]));
                return true;
            }
            if (string_live_) return reject("jni_single_string_limit");
            const auto text=asciiString(m,r[1]);string_live_=host_.newString(text);
            r[0]=string_live_?kStringToken:0;return true;
        }
        default:return reject("jni_slot_unsupported");
        }
    } catch (const std::invalid_argument&) { return reject("jni_guest_memory_or_encoding_invalid"); }
      catch (...) { return reject("jni_host_callback_failed"); }
}
}
