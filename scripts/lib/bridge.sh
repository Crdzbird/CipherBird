# The C ABI bridge for the platform scripts that compile it directly instead
# of through CMake. Source this file, then:
#
#   BRIDGE_SOURCES   every translation unit of bridge/src, one per feature;
#                    each guards itself by the feature macros of the profile
#
#   compile_bridge OUT_DIR COMPILER [FLAG...]
#                    compiles every source into OUT_DIR/<name>.o with the
#                    given compiler command, CIPHERBIRD_JOBS at a time (the
#                    CPU count by default), and sets BRIDGE_OBJECTS to the
#                    objects. A failed compile prints its log; the function
#                    then returns 1 once the running compiles have finished.
#
# Written for bash 3.2, the bash of macOS, so it runs the compiles in batches
# rather than with wait -n.
BRIDGE_SOURCES=("$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"/bridge/src/*.cpp)

bridge_cpu_count() {
    getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2
}

compile_bridge() {
    local out="$1"
    shift
    local jobs="${CIPHERBIRD_JOBS:-$(bridge_cpu_count)}"
    local count="${#BRIDGE_SOURCES[@]}" next=0 failed=0
    local pids batch k src obj
    mkdir -p "$out"
    BRIDGE_OBJECTS=()
    while (( next < count )); do
        pids=()
        batch=()
        while (( ${#pids[@]} < jobs && next < count )); do
            src="${BRIDGE_SOURCES[$next]}"
            obj="$out/$(basename "${src%.cpp}").o"
            "$@" -c "$src" -o "$obj" > "$obj.log" 2>&1 &
            pids+=("$!")
            batch+=("$obj")
            BRIDGE_OBJECTS+=("$obj")
            next=$((next + 1))
        done
        for k in "${!pids[@]}"; do
            if wait "${pids[$k]}"; then
                rm -f "${batch[$k]}.log"
            else
                echo "compiling $(basename "${batch[$k]%.o}").cpp failed:" >&2
                cat "${batch[$k]}.log" >&2
                failed=1
            fi
        done
    done
    return "$failed"
}
