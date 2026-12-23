# F7005 管理（iPhone）

SwiftUI 原生 App，管理 F7005MV3 FerroOS 路由器。iOS 16+。

功能：总览（WAN IP/类型、终端数、流卸载开关、NPU/内存原始数据）、终端列表、Mesh 节点与纳管、端口转发查看/开关、重启。局域网/远程双地址，自动切换；密码存 iOS 钥匙串。

## 接口（ferro-apid 源码核对）
- POST /api/auth/login {username,password} → Set-Cookie ferro_session + csrf_token；写操作带 x-ferro-csrf 头和同源 Origin/Referer
- GET /api/healthz、/api/overview、/api/clients/list、/api/wireless/mesh、/api/security/nat、/api/security/firewall
- POST /api/wireless/mesh {action:"adopt",host,al_mac}
- POST /api/security/nat {action:"edit",...enabled}
- POST /api/system/reboot

## 构建未签名 IPA
GitHub Actions（macos-14）自动构建，产物 F7005Manager-unsigned.ipa。
本地有 Mac 也可：xcodebuild -project F7005Manager.xcodeproj -scheme F7005Manager -sdk iphoneos CODE_SIGNING_ALLOWED=NO build

## 安装（免费 Apple ID）
1. 电脑装 AltStore 或 Sideloadly，iPhone 数据线连接，信任电脑。
2. 用自己的 Apple ID 签名 F7005Manager-unsigned.ipa 并安装。
3. iPhone 设置 → 通用 → VPN与设备管理 → 信任开发者。
4. 免费账号签名 7 天过期，AltStore 同 Wi-Fi 自动续签，或到期重装。

## 远程管理
- 局域网地址填 http://192.168.31.1
- 远程地址填你的 HTTPS 反代或 Tailscale/VPN 地址，不要把后台 HTTP 直接暴露公网。
- 自签证书才打开「允许自签证书」，有中间人风险，优先正规证书/VPN。

Bundle ID：com.shenlan.f7005mv3manager（可改）

## 安装（巨魔 TrollStore）
用 F7005Manager-trollstore.ipa（ldid 伪签名版），巨魔直接安装，永久有效不用续签。未签名版巨魔会解析错误，不要用。

<!-- v2.0 rebuild -->

## v3.0
TP-Link Tether depth redesign.

<!-- v5.0 build retrigger -->
<!-- retrigger2 -->
