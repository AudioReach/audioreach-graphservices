#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
set -ex
PREBUILD_SCRIPT_PATH="${PREBUILD_SCRIPT:-$(dirname "${BASH_SOURCE[0]}")/pre_build.sh}"
source "$PREBUILD_SCRIPT_PATH"

# load build args from file if environment variable is not set
if [ -z "${BUILD_ARGS:-}" ]; then
    BUILD_OPTIONS_FILE="${GITHUB_WORKSPACE}/ci/build_options.txt"
    BUILD_ARGS="$(sed -E 's/#.*$//' "$BUILD_OPTIONS_FILE" | sed '/^[[:space:]]*$/d' | tr '\n' ' ')"
fi

echo "Running build script..."
# Build/Compile audioreach-graphservices
# One script for every Qualcomm target: the SDK of the target (armv8-2a or
# armv8-6a) has a single environment-setup file
env_setup=("${GITHUB_WORKSPACE}"/install/environment-setup-*-qcom-linux)
if [ "${#env_setup[@]}" -ne 1 ] || [ ! -f "${env_setup[0]}" ]; then
    echo "Expected one environment-setup file in ${GITHUB_WORKSPACE}/install"
    exit 1
fi
source "${env_setup[0]}"
# Build the pull requests named by "Depends-on:" (see ci/DEPENDS_ON.md)
source "$(dirname "${BASH_SOURCE[0]}")/depends_on.sh"

# make sure we are in the right directory
cd ${GITHUB_WORKSPACE}

# Run autoreconf to generate the configure script
autoreconf -Wcross --verbose --install --force --exclude=autopoint
autoconf --force

# Run the configure script with the specified arguments
./configure ${BUILD_ARGS}
# make
make DESTDIR=${GITHUB_WORKSPACE}/build install
