# F7005Manager v3.0 接口盘点与缺口（对标 TP-Link Tether）

## 已有接口，App 已接入
- 总览/流量历史/连接跟踪：/api/overview, /api/traffic/history, /api/overview/connections
- 设备：/api/clients/list, /{mac}/action（block/unblock/rate_limit）, /api/clients/policy, /api/traffic/limits（硬件限速）
- Mesh：/api/wireless/mesh（纳管）, /api/wireless/ssids, /api/wireless/roaming
- 网络：/api/wan/interfaces, /api/wan/ipv6, /api/services/lan, /api/services/dhcp, /api/services/dns, /api/services/routes
- 映射远程：/api/security/nat, /api/services/ddns, /api/services/upnp, /api/security/wireguard, /api/security/vpn
- 流量安全：/api/traffic/qos, /api/wan/public-ip-guard, /api/security/firewall（硬件卸载）
- 系统：/api/system/general, resources, processes, services, logs, packages（商店）, backup, cron, reboot, factory-reset
- 存储：/api/storage/disks；WoL：/api/services/wol

## TP-Link 有、固件缺口（建议下一版固件补接口）
1. 一键测速（下行/上行/延迟）：需固件侧 speedtest 接口（iperf/speedtest-cli 或自研探针），App 无法直测 WAN 带宽。
2. 家长控制（按设备上网时段/网站过滤）：已有 block/rate_limit 基础，缺定时策略与域名过滤接口。
3. 定时重启：cron 接口已有，缺一键式「每天X点重启」封装与状态回显，App 可用 cron 拼但不友好。
4. 固件在线升级检查：/api/system/ota 存在但 F7005MV3 定制版无 OTA 源，需自建版本清单接口。
5. LED 控制：无接口（设备可能无可控 LED）。
6. 访客网络一键开关：ssids 接口可读，写路径需确认 guest BSS 下发（zte_acd 已开多 SSID 同步）。
7. 设备备注/改名持久化、静态 IP 绑定一键：clients 有 note/static 字段，写接口需确认。
8. 推送通知（新设备上线/断网）：需固件事件推送或 App 后台轮询，iOS 后台受限。
