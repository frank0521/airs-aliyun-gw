#!/usr/bin/env bash
# 编译 airs-guard 并以 OCI 镜像推送到你的镜像仓库，供自建 Higress 通过 oci:// 拉取。
# 用法：bash build-push.sh <镜像仓库地址/airs-guard:版本>
#   例：bash build-push.sh registry.example.com/higress-plugins/airs-guard:1.0.0
# 前提：Go 1.24+、Docker，且已 docker login 到目标仓库。
set -euo pipefail
IMAGE=${1:?用法：bash build-push.sh <仓库/airs-guard:版本>}
PLUGIN_DIR="$(cd "$(dirname "$0")/../plugin" && pwd)"
cd "$PLUGIN_DIR"
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o main.wasm ./
go test ./... -count=1 -timeout 300s
docker build -t "$IMAGE" -f Dockerfile .
docker push "$IMAGE"
echo "已推送：oci://$IMAGE"
