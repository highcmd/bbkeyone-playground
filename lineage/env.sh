# source this: build environment for LineageOS 15.1 (Android 8.1) on this host (no sudo)
# Resolve the Lineage workspace from this file's location (overridable via LROOT).
if [ -z "${LROOT:-}" ]; then
  _ENV_SRC="${BASH_SOURCE[0]:-$0}"
  LROOT="$(cd "$(dirname "$_ENV_SRC")" && pwd)"
  unset _ENV_SRC
fi
export LROOT
export GIT_CONFIG_GLOBAL=$LROOT/host/gitconfig
export PATH=$LROOT/host/py2/bin:$LROOT/host/bin:$LROOT/bin:$PATH
export LC_ALL=C                 # prebuilt flex/bison crash with non-C locales on new glibc
unset USE_CCACHE CCACHE_EXEC   # build/core/ccache.mk enables ccache for any value except "false"/empty
export ALLOW_MISSING_DEPENDENCIES=true
export TMPDIR=$LROOT/tmp
export ANDROID_JACK_VM_ARGS="-Dfile.encoding=UTF-8 -XX:+TieredCompilation -Xmx8g"   # keep UTF-8: LC_ALL=C would make Jack read sources as ASCII
export OUT_DIR_COMMON_BASE=$LROOT/out   # => OUT_DIR=lineage/out/src (soong_ui appends basename of the source dir)
# Host JDK 8 (8.1 needs a host java; none installed system-wide): use the tree's prebuilt
export JAVA_HOME=$LROOT/src/prebuilts/jdk/jdk8/linux-x86
export PATH=$JAVA_HOME/bin:$PATH
export ANDROID_JAVA_HOME=$JAVA_HOME
# libncurses.so.5/libtinfo.so.5 compat links for old prebuilt LLVM tools (created by scripts/fix-host.sh)
export LD_LIBRARY_PATH=$LROOT/host/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
