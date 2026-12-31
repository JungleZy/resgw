#!/bin/sh
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = x86_64 ] && command -v apk >/dev/null || {
	echo '请在 x86_64 的 ImmortalWrt 25.12.2 上使用 root 运行本脚本。'
	exit 1
}
sha256sum -c SHA256SUMS
if [ "$(uci -q get resgw.main.enabled)" = 1 ] && [ -n "$(uci -q get resgw.main.devices)" ]; then
	echo '检测到已有接管配置。请先从 LuCI 停用接管再安装，避免重新激活旧配置。'
	exit 1
fi
if [ "${1:-}" != --tcp-only ] && ! apk --repositories-file /dev/null --no-network info -e kmod-nft-tproxy >/dev/null; then
	# 官方内核包由签名索引校验，不能对这些包使用 --allow-untrusted。
	apk verify "$PWD/packages.adb"
	if ! apk --repositories-file /dev/null --no-network -X "$PWD/packages.adb" add kmod-nft-tproxy; then
		echo '无法安装匹配的 UDP 模块。若只需要 TCP 和 DNS，可用 sh install.sh --tcp-only 安装。'
		exit 1
	fi
fi
# 只安装本次清单里的插件，忽略目录中可能留存的旧版 APK。
plugin="$(awk '$2 ~ /^luci-app-resgw-[0-9.-]+r[0-9]+-x86_64\.apk$/ {print $2}' SHA256SUMS)"
[ -n "$plugin" ] && [ -f "./$plugin" ] || exit 1
apk --repositories-file /dev/null --no-network add --allow-untrusted "./$plugin"
/usr/lib/resgw/resgw-config plan >/dev/null || { echo '请核对数据库迁移结果和原有配置。'; exit 1; }
echo '安装完成。请重新登录 LuCI，在「服务 → 住宅代理网关」核对设备和放行状态。'
