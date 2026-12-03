#!/bin/bash -ex

# Set by setup-uv to the matrix Python version, uv would otherwise pick whatever
# Python it finds first.
if [[ "${GITHUB_ACTIONS}" == "true" && -z "${UV_PYTHON}" ]]; then
    echo "UV_PYTHON is not set, refusing to fall back to the system Python" >&2
    exit 1
fi

source ./build_helpers/lib.sh

lib::setup::system_requirements
lib::setup::python_requirements
lib::sanity::run
lib::tests::run
