#pragma once
#include "guest_assets.h"
#include "../../experiments/graphics32/mapped_asset.h"
#include <android/asset_manager_jni.h>
#include <jni.h>

namespace a32bridge::nb {
inline constexpr auto gameId="com.telltalegames.minecraft100";

inline std::vector<GuestFile> resources(JNIEnv* env,jclass sdl) {
    // The Activity supplies resources from its own package. Never open a
    // second APK or use a probe-specific path in an installed game process.
    auto getContext=env->GetStaticMethodID(sdl,"getContext","()Landroid/content/Context;");
    if (!getContext) throw std::runtime_error("SDLActivity.getContext");
    auto context=env->CallStaticObjectMethod(sdl,getContext);
    if (env->ExceptionCheck() || !context) throw std::runtime_error("SDL Activity not created");
    auto cls=env->GetObjectClass(context);
    if (!cls) throw std::runtime_error("Missing Android context");
    auto getAssets=env->GetMethodID(cls,"getAssets","()Landroid/content/res/AssetManager;");
    if (!getAssets) throw std::runtime_error("Context.getAssets");
    auto assets=env->CallObjectMethod(context,getAssets);
    if (env->ExceptionCheck() || !assets) throw std::runtime_error("Missing Android AssetManager");
    auto* manager=AAssetManager_fromJava(env,assets);
    if (!manager) throw std::runtime_error("Cannot read Activity resources");
    std::vector<GuestFile> files;
    app::appendGuestAssets(files,manager);
    env->DeleteLocalRef(assets);
    env->DeleteLocalRef(cls);
    env->DeleteLocalRef(context);
    using Asset=graphics::MappedAsset;
    for (const char* prefix:{"main.30129.","patch.30135."}) {
        auto filename=std::string{prefix}+gameId+".obb";
        auto suffix=std::string{"/Android/obb/"}+gameId+"/"+filename;
        auto file="/storage/emulated/0"+suffix;
        if (access(file.c_str(),R_OK)) {
            if (errno==ENOENT) continue;
            throw std::runtime_error("Cannot read "+filename);
        }
        auto data=std::make_shared<Asset>(file,Asset::Kind::Expansion);
        files.push_back({file,{},data});
        files.push_back({"/sdcard"+suffix,{},std::move(data)});
    }
    return files;
}
}
