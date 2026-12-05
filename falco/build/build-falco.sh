#!/usr/bin/env bash
# Build Falco 0.45.2 from source where download.falco.org is unreachable. x86_64 Ubuntu 24.04, ~30-45 min on 2 CPUs.
# PREFER THE OFFICIAL PACKAGES when you can reach them. This script records the steps used for the verified
# results; it was assembled from those steps and has not been re-run end to end as a single script.
#   Usage: build-falco.sh <empty work directory>
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
W="$(realpath "${1:?work directory}")"; cd "$W"
apt-get install -y -q build-essential cmake clang llvm pkg-config git libssl-dev libyaml-cpp-dev libcurl4-openssl-dev \
  libelf-dev zlib1g-dev libcap-dev libzstd-dev libre2-dev libtbb-dev libjsoncpp-dev libgrpc++-dev protobuf-compiler-grpc \
  libprotobuf-dev uthash-dev libbpf-dev linux-tools-generic libcxxopts-dev nlohmann-json3-dev libc-ares-dev libjq-dev
clone() { git clone -q --depth 1 --branch "$2" "https://github.com/$1" "$3"; }
clone falcosecurity/falco 0.45.2 falco
clone falcosecurity/libs 0.26.1 libs
clone yhirose/cpp-httplib v0.23.1 httplib
clone tristanpenman/valijson v1.0.2 valijson
cmake -S httplib -B httplib-build -DCMAKE_INSTALL_PREFIX="$W/prefix" -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF \
  -DHTTPLIB_USE_BROTLI_IF_AVAILABLE=OFF -DHTTPLIB_USE_ZLIB_IF_AVAILABLE=OFF
cmake --install httplib-build
# Sandbox-specific patches (kernel verifier limit; no CAP_SYS_RESOURCE). Skip with NO_VM_PATCHES=1.
if [ "${NO_VM_PATCHES:-0}" != 1 ]; then git -C libs apply "$HERE"/*.patch; fi
# The container plugin is fetched from download.falco.org: leave it out.
sed -i 's/^\(\s*\)add_dependencies(falco container)/\1# add_dependencies(falco container)/' falco/CMakeLists.txt
OFF=()
for o in $(grep -rhoE 'option\(USE_BUNDLED_[A-Z0-9_]+' libs/cmake falco/cmake falco/CMakeLists.txt | sed 's/option(//' | sort -u) \
         USE_BUNDLED_UTHASH USE_BUNDLED_TBB; do OFF+=("-D$o=OFF"); done
cmake -S falco -B build -DCMAKE_BUILD_TYPE=Release "${OFF[@]}" -Dhttplib_DIR="$W/prefix/lib/cmake/httplib" \
  -DFALCOSECURITY_LIBS_SOURCE_DIR="$W/libs" -DDRIVER_SOURCE_DIR="$W/libs/driver" -DBUILD_DRIVER=OFF -DBUILD_BPF=OFF \
  -DBUILD_FALCO_MODERN_BPF=ON -DMODERN_BPFTOOL_EXE="$(ls /usr/lib/linux-tools/*/bpftool | head -1)" \
  -DBUILD_WARNINGS_AS_ERRORS=OFF -DCREATE_TEST_TARGETS=OFF -DBUILD_SINSP_EXAMPLES=OFF -DFALCO_VERSION=0.45.2
# Ubuntu's valijson is incompatible: put the pinned headers first.
sed -i "s#CXX_INCLUDES = #CXX_INCLUDES = -I$W/valijson/include #" build/userspace/*/CMakeFiles/*/flags.make
make -C build -j"$(nproc)" falco
install -m755 build/userspace/falco/falco /usr/local/bin/falco
falco --version
