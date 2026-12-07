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
log_dir=${BUILD_MATRIX_LOG_DIR:-"$repo_root/target/build-matrix-full"}
mkdir -p "$log_dir"
failures=()
case_count=$((1 << ${#features[@]}))

for ((mask = 0; mask < case_count; mask++)); do
    feature_set=''
    for ((index = 0; index < ${#features[@]}; index++)); do
        if ((mask & (1 << index))); then
            if [[ -n "$feature_set" ]]; then
                feature_set+=,
            fi
            feature_set+=${features[index]}
        fi
    done

    label=${feature_set:-no-plugins}
    safe_label=${label//[^a-zA-Z0-9_-]/_}
    log_file="$log_dir/${safe_label}.log"
    printf '[BUILD %s/%s] %s\n' "$((mask + 1))" "$case_count" "$label"

    if [[ -n "$feature_set" ]]; then
        if cargo build --locked -p impulse --bin impulse --no-default-features --features "$feature_set" >"$log_file" 2>&1; then
            printf '  PASS (%s)\n' "$log_file"
        else
            failures+=("build:$label")
            printf '  FAIL (%s)\n' "$log_file"
        fi
    elif cargo build --locked -p impulse --bin impulse --no-default-features >"$log_file" 2>&1; then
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

printf '\nAll %s feature combinations and both workspace test profiles passed.\n' "$case_count"
printf 'Logs: %s\n' "$log_dir"
