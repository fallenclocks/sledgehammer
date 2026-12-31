#!/usr/bin/env bash
# Builds the practice games of the standing exam as Windows programs, on Linux.
#
#   scripts/exam/build.sh <shelf> [flare|angband|town|town-hidden ...]
#
# Everything stays inside <shelf>. `games/` is what the exam gives to the tool: programs without
# debug information, and their data. `built/` keeps the same programs with it, for the answer keys.
# On Ubuntu it needs: cmake ninja-build curl g++-mingw-w64-x86-64-posix libz-mingw-w64-dev
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || { sed -n '2,8p' "$0"; exit 2; }
mkdir -p "$1"
shelf=$(cd "$1" && pwd)
shift
[ $# -gt 0 ] || set -- flare angband town town-hidden
work=$shelf/work
mkdir -p "$shelf"/{games,built} "$work"/{dl,src,build,parts,headers}

# <name> <sha256> <address>: unpacks to $work/src/<name>, once.
fetch() {
    local file=$work/dl/$1.tar.gz
    if [ ! -d "$work/src/$1" ]; then
        [ -f "$file" ] || curl -fsSL --retry 3 -o "$file.part" "$3"
        [ -f "$file" ] || mv "$file.part" "$file"
        echo "$2  $file" | sha256sum -c --quiet
        mkdir "$work/src/$1"
        tar xzf "$file" -C "$work/src/$1" --strip-components=1
    fi
}

cat > "$work/mingw.cmake" <<END
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc-posix)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++-posix)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32 $work/parts)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)
END
# The system's own libraries must stay out of a Windows build.
export PKG_CONFIG_LIBDIR=$work/parts/lib/pkgconfig PKG_CONFIG_PATH=

make_with() {
    local name=$1
    shift
    cmake -S "$work/src/$name" -B "$work/build/$name" -G Ninja -DCMAKE_TOOLCHAIN_FILE="$work/mingw.cmake" \
        -DCMAKE_BUILD_TYPE=None -DCMAKE_PREFIX_PATH="$work/parts" -DCMAKE_POLICY_VERSION_MINIMUM=3.5 "$@" >"$work/$name.log"
    ninja -C "$work/build/$name" >>"$work/$name.log"
}

# <id> <program>: keeps it with debug information, and gives the exam a copy without.
ship() {
    cp "$2" "$shelf/built/$1.exe"
    mkdir -p "$shelf/games/$1"
    x86_64-w64-mingw32-strip -o "$shelf/games/$1/$1.exe" "$2"
}

flare() {
    local sdl=https://github.com/libsdl-org part
    fetch SDL2 b188d165dc4a0372042bff3d0c18e9bb90772581e92a7b8b47b521b47714f75c $sdl/SDL/releases/download/release-2.30.9/SDL2-devel-2.30.9-mingw.tar.gz
    fetch SDL2_image 9dc1348c36d94cbbd4702dd2f2e6ba151b9c835eb13d55ec6c03a9c2cb9b7748 $sdl/SDL_image/releases/download/release-2.8.2/SDL2_image-devel-2.8.2-mingw.tar.gz
    fetch SDL2_mixer 4f426c9f0863707a1315333c7e41e0b56099fa412d26a27756ad8fa4ef0240ae $sdl/SDL_mixer/releases/download/release-2.8.0/SDL2_mixer-devel-2.8.0-mingw.tar.gz
    fetch SDL2_ttf 7e3edf46630bbfb1cb8bffd69a5456b037469ed7a20a75232caee0b1752dc65b $sdl/SDL_ttf/releases/download/release-2.22.0/SDL2_ttf-devel-2.22.0-mingw.tar.gz
    for part in SDL2 SDL2_image SDL2_mixer SDL2_ttf; do
        cp -r "$work/src/$part/x86_64-w64-mingw32/." "$work/parts/"
    done
    fetch flare-engine 2c1bafeaa5ac26c10449bfcb7151b06e8a22547aa7364d2a39bbcb135aa50a09 https://codeload.github.com/flareteam/flare-engine/tar.gz/refs/tags/v1.14
    fetch flare-game 65758462070aa88842084f8ee69083d8226e93cfbf83481663276d8307494b8e https://codeload.github.com/flareteam/flare-game/tar.gz/refs/tags/v1.14
    # Names that only a Windows disk finds.
    echo '#include <winver.h>' > "$work/headers/WinVer.h"
    sed -i "s|\"\.\.[^\"]*Flare.ico\"|\"$work/src/flare-engine/distribution/Flare.ico\"|" "$work/src/flare-engine/src/Flare.rc"
    make_with flare-engine -DCMAKE_CXX_FLAGS="-O2 -g" -DCMAKE_RC_FLAGS="-I$work/headers" \
        -DCMAKE_EXE_LINKER_FLAGS="-static -lstdc++ -lwinpthread"
    ship flare "$work/build/flare-engine/flare.exe"
    cp "$work"/parts/bin/SDL2*.dll "$shelf/games/flare/"
    cp -r "$work/src/flare-engine/mods" "$work/src/flare-game/mods" "$shelf/games/flare/"
}

angband() {
    fetch libpng 0ef5b633d0c65f780c4fced27ff832998e71478c13b45dfb6e94f23a82f64f7c https://codeload.github.com/pnggroup/libpng/tar.gz/refs/tags/v1.6.44
    fetch angband 2a27ce296310c4cbf960e2eb41ef55d383e546f24533446cf224119498a99651 https://codeload.github.com/angband/angband/tar.gz/refs/tags/4.2.5
    make_with libpng -DPNG_SHARED=OFF -DPNG_TESTS=OFF -DPNG_TOOLS=OFF -DCMAKE_INSTALL_PREFIX="$work/parts"
    cmake --install "$work/build/libpng" >/dev/null
    # Its own copies of zlib and libpng are for 32 bits.
    sed -i -E '/INSTALL\((zlib1|libpng12)\.dll/d' "$work/src/angband/CMakeLists.txt"
    sed -i 's/OurWindowsZLib OurWindowsPNGLib/png z/' "$work/src/angband/src/cmake/macros/WINDOWS_Frontend.cmake"
    make_with angband -DSUPPORT_WINDOWS_FRONTEND=ON -DCMAKE_C_FLAGS="-O2 -g -I$work/parts/include" \
        -DCMAKE_EXE_LINKER_FLAGS="-L$work/parts/lib -static"
    ship angband "$(find "$work/build/angband" -iname angband.exe | head -1)"
    cp -r "$work/src/angband/lib" "$shelf/games/angband/"
    # Its windows would lie over each other.
    printf '[Angband]\n[Term-0]\nPositionX=60\nPositionY=80\n' > "$shelf/games/angband/angband.INI"
}

made_up() {
    local id=$1
    shift
    x86_64-w64-mingw32-g++-posix -O2 -g -std=c++17 -static "$@" "$here"/town/*.cpp -o "$work/$id.exe"
    ship "$id" "$work/$id.exe"
}

for game in "$@"; do
    case $game in
        flare | angband) $game ;;
        town) made_up town ;;
        town-hidden) made_up town-hidden -DNAMELESS ;;
        *) echo "no recipe for $game" >&2; exit 2 ;;
    esac
    echo "$game is ready"
done
