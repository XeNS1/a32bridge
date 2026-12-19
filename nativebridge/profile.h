#pragma once
#include <string_view>
#include "protocol.h"

namespace a32bridge::nb {
enum class Package { Unsupported, Check, Original, Game, Pocket };

constexpr bool permitsLibrary(Package package,unsigned slot) noexcept {
    switch (package) {
    case Package::Pocket: return slot==NB_GNUSTL || slot==NB_FMOD || slot==NB_PE;
    case Package::Game: return slot>=NB_SDL && slot<=NB_MAIN;
    case Package::Check: case Package::Original: return slot==NB_CHECK || slot==NB_ORIGINAL;
    default: return false;
    }
}

constexpr Package packageId(std::string_view name) noexcept {
    if (name=="org.a32bridge.nb") return Package::Check;
    if (name=="org.a32bridge.probe") return Package::Original;
    if (name=="com.telltalegames.minecraft100") return Package::Game;
    if (name=="com.mojang.minecraftpe") return Package::Pocket;
    return Package::Unsupported;
}

// ART supplies the code-cache path before the app class loader exists.
constexpr Package cacheOwner(std::string_view dir) noexcept {
    constexpr std::string_view suffix="/code_cache";
    if (!dir.ends_with(suffix)) return Package::Unsupported;
    dir.remove_suffix(suffix.size());
    for (std::string_view prefix:{"/data/user/0/","/data/user_de/0/","/data/data/"})
        if (dir.starts_with(prefix)) return packageId(dir.substr(prefix.size()));
    return Package::Unsupported;
}

constexpr Package libraryOwner(std::string_view dir) noexcept {
    constexpr std::string_view root="/data/app/",suffix="/lib/arm";
    if (dir.size()<=root.size()+suffix.size() || !dir.starts_with(root) || !dir.ends_with(suffix))
        return Package::Unsupported;
    dir.remove_prefix(root.size());
    dir.remove_suffix(suffix.size());
    const auto slash=dir.find('/');
    if (slash!=dir.npos) {
        if (!dir.starts_with("~~") || slash<=2) return Package::Unsupported;
        dir.remove_prefix(slash+1);
    }
    if (dir.find('/')!=dir.npos) return Package::Unsupported;
    const auto dash=dir.find('-');
    if (dash==dir.npos || dash+1==dir.size()) return Package::Unsupported;
    return packageId(dir.substr(0,dash));
}
}
