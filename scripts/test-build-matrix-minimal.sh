#!/usr/bin/env bash
set -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

features=(
    connection-rate-limit
    api-key-auth
    jwt-auth
    external-auth
    scoped-rate-limit
    quota
    response-cache
    response-compression
)
log_dir=${BUILD_MATRIX_LOG_DIR:-"$repo_root/target/build-matrix-minimal"}
mkdir -p "$log_dir"
labels=()
feature_sets=()
failures=()

add_case() {
    local label=$1
    local feature_set=$2
    local index
    for ((index = 0; index < ${#feature_sets[@]}; index++)); do
        [[ "${feature_sets[index]}" == "$feature_set" ]] && return
    done
    labels+=("$label")
    feature_sets+=("$feature_set")
}

for feature in "${features[@]}"; do
    add_case "$feature" "$feature"
done
for ((left = 0; left < ${#features[@]}; left++)); do
    for ((right = left + 1; right < ${#features[@]}; right++)); do
        add_case "${features[left]}+${features[right]}" "${features[left]},${features[right]}"
    done
done
add_case plugins-full "$(IFS=,; printf '%s' "${features[*]}")"
add_case plugins-minimal connection-rate-limit

if ((${#feature_sets[@]} != 37)); then
    printf 'Expected 37 unique pairwise cases, found %s\n' "${#feature_sets[@]}" >&2
    exit 2
fi

for ((index = 0; index < ${#labels[@]}; index++)); do
    label=${labels[index]}
    feature_set=${feature_sets[index]}
    log_file="$log_dir/${label//[^a-zA-Z0-9_-]/_}.log"
    printf '[BUILD %s/%s] %s\n' "$((index + 1))" "${#labels[@]}" "$label"
    if cargo build --locked -p impulse --bin impulse --no-default-features --features "$feature_set" >"$log_file" 2>&1; then
        printf '  PASS (%s)\n' "$log_file"
    else
        failures+=("build:$label")
        printf '  FAIL (%s)\n' "$log_file"
    fi
done

for profile in plugins-full plugins-minimal; do
    log_file="$log_dir/tests-${profile}.log"
    printf '[TEST %s] workspace, %s\n' "$profile" "$log_file"
    if cargo test --locked --workspace --no-default-features --features "impulse/$profile" >"$log_file" 2>&1; then
        printf '  PASS\n'
    else
        failures+=("test:$profile")
        printf '  FAIL\n'
    fi
done

if ((${#failures[@]})); then
    printf '\nFailed cases (%s):\n' "${#failures[@]}"
    printf '  %s\n' "${failures[@]}"
    printf 'Logs: %s\n' "$log_dir"
    exit 1
fi

printf '\nAll %s pairwise build configurations and both workspace test profiles passed.\n' "${#labels[@]}"
printf 'Logs: %s\n' "$log_dir"
