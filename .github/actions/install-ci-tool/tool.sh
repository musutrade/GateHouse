#!/usr/bin/env bash
set -euo pipefail

mode=${1:?expected resolve or verify}
tool=${2:?expected tool name}
case "$tool" in
  cargo-nextest|cargo-llvm-cov|cargo-audit|cargo-tarpaulin) ;;
  *) echo "::error::Unsupported CI tool: $tool" >&2; exit 1 ;;
esac

case "$mode" in
  resolve) printf 'spec=%s\n' "$tool" ;;
  verify)
    # Invoke through Cargo exactly as the consuming gates do, including PATH lookup.
    output=$(cargo "${tool#cargo-}" --version)
    printf '%s\n' "$output"
    read -r name actual rest <<< "$output"
    # These releases may repeat their subcommand in Cargo's version output.
    expected_name=$tool
    case "$tool" in
      cargo-audit) expected_name=cargo-audit-audit ;;
      cargo-tarpaulin) expected_name=cargo-tarpaulin-tarpaulin ;;
    esac
    if [[ ! "$actual" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\+[0-9A-Za-z.-]+)?$ ]] ||
       [[ "$name" != "$tool" && "$name" != "$expected_name" ]]; then
      echo "::error::Invalid release version evidence for $tool; installed executable reported: $output" >&2
      exit 1
    fi
    ;;
  *) echo "::error::Unsupported CI tool operation: $mode" >&2; exit 1 ;;
esac
