#!/usr/bin/env bash
# 编译 airs-guard 插件并运行单元测试。用法：bash build.sh
set -euo pipefail
cd "$(dirname "$0")"
go mod tidy
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o main.wasm ./
echo "编译完成：$(pwd)/main.wasm"
go test ./... -count=1 -timeout 300s
