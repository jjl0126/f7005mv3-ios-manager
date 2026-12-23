import SwiftUI
import Security

// MARK: - Keychain
enum Keychain {
    static func save(_ value: String, key: String) {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrAccount as String: key]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        SecItemAdd(add as CFDictionary, nil)
    }
    static func load(key: String) -> String {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrAccount as String: key,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return "" }
        return String(decoding: data, as: UTF8.self)
    }
}

// MARK: - JSON helpers
typealias JSONDict = [String: Any]
func jstr(_ d: JSONDict, _ keys: [String]) -> String {
    for k in keys {
        if let v = d[k] as? String, !v.isEmpty { return v }
        if let v = d[k] as? NSNumber { return v.stringValue }
    }
    return ""
}
func jbool(_ d: JSONDict, _ keys: [String], def: Bool = false) -> Bool {
    for k in keys {
        if let v = d[k] as? Bool { return v }
        if let v = d[k] as? NSNumber { return v.boolValue }
        if let v = d[k] as? String { return v == "1" || v.lowercased() == "true" }
    }
    return def
}
func jnum(_ d: JSONDict, _ keys: [String]) -> Double {
    for k in keys {
        if let v = d[k] as? NSNumber { return v.doubleValue }
        if let v = d[k] as? String, let n = Double(v) { return n }
    }
    return 0
}
func jdict(_ d: JSONDict, _ key: String) -> JSONDict { d[key] as? JSONDict ?? [:] }
func findArrays(_ any: Any, depth: Int = 0) -> [[JSONDict]] {
    if depth > 4 { return [] }
    if let arr = any as? [JSONDict], !arr.isEmpty { return [arr] }
    if let d = any as? JSONDict {
        var out: [[JSONDict]] = []
        for v in d.values { out += findArrays(v, depth: depth + 1) }
        return out
    }
    return []
}
func fmtRate(_ bps: Double) -> String {
    if bps >= 1_000_000_000 { return String(format: "%.2f Gbps", bps / 1e9) }
    if bps >= 1_000_000 { return String(format: "%.1f Mbps", bps / 1e6) }
    if bps >= 1_000 { return String(format: "%.0f Kbps", bps / 1e3) }
    return "\(Int(bps)) bps"
}
func fmtUptime(_ sec: Double) -> String {
    if sec <= 0 { return "--" }
    let d = Int(sec) / 86400, h = (Int(sec) % 86400) / 3600, m = (Int(sec) % 3600) / 60
    if d > 0 { return "\(d)天 \(h)小时" }
    if h > 0 { return "\(h)小时 \(m)分" }
    return "\(m)分钟"
}

// MARK: - API client
final class APIClient: NSObject, URLSessionDelegate {
    var base: URL?
    var cookie = ""
    var csrf = ""
    var allowSelfSigned = false
    private lazy var session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 12
        cfg.httpCookieStorage = nil
        return URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
    }()
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if allowSelfSigned, challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else { completionHandler(.performDefaultHandling, nil) }
    }
    private func request(_ method: String, _ path: String, body: JSONDict? = nil) async throws -> JSONDict {
        guard let base else { throw NSError(domain: "api", code: -1, userInfo: [NSLocalizedDescriptionKey: "未设置服务器地址"]) }
        var req = URLRequest(url: base.appendingPathComponent(path))
        req.httpMethod = method
        var origin = "\(base.scheme ?? "http")://\(base.host ?? "")"
        if let p = base.port { origin += ":\(p)" }
        req.setValue(origin, forHTTPHeaderField: "Origin")
        req.setValue(origin + "/ferro/", forHTTPHeaderField: "Referer")
        if !cookie.isEmpty { req.setValue(cookie, forHTTPHeaderField: "Cookie") }
        if method != "GET" {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            if !csrf.isEmpty { req.setValue(csrf, forHTTPHeaderField: "x-ferro-csrf") }
            if let body { req.httpBody = try JSONSerialization.data(withJSONObject: body) }
        }
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw NSError(domain: "api", code: -2) }
        if let setCookie = http.value(forHTTPHeaderField: "Set-Cookie") {
            cookie = String(setCookie.split(separator: ";").first ?? "")
        }
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? JSONDict ?? [:]
        if http.statusCode >= 400 {
            let msg = jstr(obj, ["message", "error", "detail"])
            throw NSError(domain: "api", code: http.statusCode,
                          userInfo: [NSLocalizedDescriptionKey: msg.isEmpty ? "HTTP \(http.statusCode)" : msg])
        }
        return obj
    }
    func health() async -> Bool { (try? await request("GET", "api/healthz")) != nil }
    func login(user: String, pass: String) async throws {
        csrf = jstr(try await request("POST", "api/auth/login",
                                      body: ["username": user, "password": pass]), ["csrf_token"])
    }
    func get(_ path: String) async throws -> JSONDict { try await request("GET", path) }
    @discardableResult
    func post(_ path: String, _ body: JSONDict) async throws -> JSONDict {
        try await request("POST", path, body: body)
    }
}

// MARK: - Store
@MainActor
final class Store: ObservableObject {
    @Published var lanURL = UserDefaults.standard.string(forKey: "lanURL") ?? "http://192.168.31.1"
    @Published var remoteURL = UserDefaults.standard.string(forKey: "remoteURL") ?? ""
    @Published var mode = UserDefaults.standard.string(forKey: "mode") ?? "auto"
    @Published var username = UserDefaults.standard.string(forKey: "username") ?? "root"
    @Published var allowSelfSigned = UserDefaults.standard.bool(forKey: "selfSigned")
    @Published var connected = false
    @Published var activeBase = ""
    @Published var busy = false
    @Published var error = ""
    @Published var overview: JSONDict = [:]
    @Published var nat: JSONDict = [:]
    @Published var firewall: JSONDict = [:]
    @Published var clients: [JSONDict] = []
    @Published var mesh: JSONDict = [:]
    @Published var guardCfg: JSONDict = [:]
    @Published var sysInfo: JSONDict = [:]
    @Published var lastRefresh: Date?

    let api = APIClient()
    var password: String {
        get { Keychain.load(key: "routerPassword") }
        set { Keychain.save(newValue, key: "routerPassword") }
    }
    func saveSettings() {
        let d = UserDefaults.standard
        d.set(lanURL, forKey: "lanURL"); d.set(remoteURL, forKey: "remoteURL")
        d.set(mode, forKey: "mode"); d.set(username, forKey: "username")
        d.set(allowSelfSigned, forKey: "selfSigned")
    }
    private func normalized(_ s: String) -> URL? {
        var t = s.trimmingCharacters(in: .whitespaces)
        if t.isEmpty { return nil }
        if !t.contains("://") { t = "http://" + t }
        while t.hasSuffix("/") { t.removeLast() }
        return URL(string: t)
    }
    func connect() async {
        saveSettings(); busy = true; error = ""
        defer { busy = false }
        api.allowSelfSigned = allowSelfSigned
        var candidates: [URL] = []
        switch mode {
        case "lan": if let u = normalized(lanURL) { candidates = [u] }
        case "remote": if let u = normalized(remoteURL) { candidates = [u] }
        default:
            if let u = normalized(lanURL) { candidates.append(u) }
            if let u = normalized(remoteURL) { candidates.append(u) }
        }
        if candidates.isEmpty { error = "请填服务器地址"; return }
        for u in candidates {
            api.base = u; api.cookie = ""; api.csrf = ""
            if mode == "auto" && candidates.count > 1 {
                let healthy = await api.health()
                if !healthy { continue }
            }
            do {
                try await api.login(user: username, pass: password)
                activeBase = u.absoluteString; connected = true
                await refreshAll(); return
            } catch { self.error = error.localizedDescription }
        }
        connected = false
        if error.isEmpty { error = "连接失败" }
    }
    func refreshAll() async {
        async let ov = try? api.get("api/overview")
        async let nt = try? api.get("api/security/nat")
        async let fw = try? api.get("api/security/firewall")
        async let cl = try? api.get("api/clients/list")
        async let ms = try? api.get("api/wireless/mesh")
        async let gd = try? api.get("api/wan/public-ip-guard")
        async let sy = try? api.get("api/system/general")
        overview = await ov ?? overview
        nat = await nt ?? nat
        firewall = await fw ?? firewall
        if let c = await cl { clients = (c["clients"] as? [JSONDict]) ?? findArrays(c).first ?? clients }
        mesh = await ms ?? mesh
        guardCfg = await gd ?? guardCfg
        sysInfo = await sy ?? sysInfo
        lastRefresh = Date()
    }
    func natAction(_ body: JSONDict) async -> String {
        do {
            _ = try await api.post("api/security/nat", body)
            nat = (try? await api.get("api/security/nat")) ?? nat
            return ""
        } catch { return error.localizedDescription }
    }
    func adopt(_ node: JSONDict) async -> String {
        do {
            let res = try await api.post("api/wireless/mesh", [
                "action": "adopt", "host": jstr(node, ["ip", "host", "address"]),
                "al_mac": jstr(node, ["al_mac", "mac", "alMac"])])
            mesh = (try? await api.get("api/wireless/mesh")) ?? mesh
            let msg = jstr(res, ["message", "result", "status"])
            return msg.isEmpty ? "纳管已发起，等 10–60 秒刷新" : msg
        } catch { return error.localizedDescription }
    }
    func setGuard(enabled: Bool) async {
        do {
            _ = try await api.post("api/wan/public-ip-guard", ["enabled": enabled])
            guardCfg = (try? await api.get("api/wan/public-ip-guard")) ?? guardCfg
        } catch { self.error = error.localizedDescription }
    }
    func reboot() async {
        do { _ = try await api.post("api/system/reboot", [:]); connected = false }
        catch { self.error = error.localizedDescription }
    }
}

// MARK: - Theme components
struct Card<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 18).fill(Color(.secondarySystemGroupedBackground)))
    }
}
struct KV: View {
    let k: String; let v: String; var color: Color = .primary
    var body: some View {
        HStack { Text(k).foregroundStyle(.secondary); Spacer()
            Text(v).fontWeight(.medium).foregroundStyle(color) }
        .font(.subheadline)
    }
}
struct Pill: View {
    let text: String; let color: Color
    var body: some View {
        Text(text).font(.caption.weight(.semibold))
            .padding(.horizontal, 10).padding(.vertical, 4)
            .background(Capsule().fill(color.opacity(0.16)))
            .foregroundStyle(color)
    }
}
struct EmptyState: View {
    let icon: String; let text: String
    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: icon).font(.system(size: 36)).foregroundStyle(.tertiary)
            Text(text).foregroundStyle(.secondary).font(.subheadline)
        }.frame(maxWidth: .infinity).padding(.vertical, 40)
    }
}
struct Sparkline: View {
    let rx: [Double]; let tx: [Double]
    var body: some View {
        GeometryReader { geo in
            let maxV = max(rx.max() ?? 1, tx.max() ?? 1, 1)
            ZStack {
                path(rx, geo.size, maxV).stroke(Color.cyan, lineWidth: 2)
                path(tx, geo.size, maxV).stroke(Color.orange, lineWidth: 2)
            }
        }.frame(height: 72)
    }
    func path(_ vals: [Double], _ size: CGSize, _ maxV: Double) -> Path {
        Path { p in
            guard vals.count > 1 else { return }
            for (i, v) in vals.enumerated() {
                let x = size.width * CGFloat(i) / CGFloat(vals.count - 1)
                let y = size.height - size.height * CGFloat(v / maxV) * 0.92 - 2
                if i == 0 { p.move(to: CGPoint(x: x, y: y)) } else { p.addLine(to: CGPoint(x: x, y: y)) }
            }
        }
    }
}
struct RingGauge: View {
    let pct: Double; let label: String; let value: String; let color: Color
    var body: some View {
        VStack(spacing: 6) {
            ZStack {
                Circle().stroke(color.opacity(0.15), lineWidth: 9)
                Circle().trim(from: 0, to: min(max(pct, 0), 1))
                    .stroke(color, style: StrokeStyle(lineWidth: 9, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                Text(value).font(.caption.weight(.bold))
            }.frame(width: 74, height: 74)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
    }
}

// MARK: - Overview
struct OverviewView: View {
    @EnvironmentObject var s: Store
    var wanKind: (String, Color) {
        switch jstr(s.nat, ["wan_kind"]) {
        case "public": return ("公网 IP", .green)
        case "cgnat": return ("运营商大内网", .orange)
        case "private": return ("内网 · 双层 NAT", .orange)
        default: return ("未知", .gray)
        }
    }
    var history: [JSONDict] { s.overview["traffic_history"] as? [JSONDict] ?? [] }
    var health: JSONDict { jdict(s.overview, "hw_offload_health") }
    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                header
                if !s.connected {
                    Card(title: "未连接") {
                        Text(s.error.isEmpty ? "到「设置」填地址并连接" : s.error)
                            .foregroundStyle(s.error.isEmpty ? Color.secondary : Color.red)
                        Button("重新连接") { Task { await s.connect() } }
                            .buttonStyle(.borderedProminent)
                    }
                }
                wanCard
                trafficCard
                statsCard
                offloadCard
            }.padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("总览")
        .refreshable { await s.refreshAll() }
    }
    var header: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 14)
                    .fill(LinearGradient(colors: [.blue, .cyan], startPoint: .topLeading, endPoint: .bottomTrailing))
                    .frame(width: 52, height: 52)
                Image(systemName: "wifi.router").foregroundStyle(.white).font(.title2)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text("F7005MV3").font(.title3.weight(.bold))
                Text(s.connected ? s.activeBase : "未连接")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Circle().fill(s.connected ? Color.green : Color.gray).frame(width: 10, height: 10)
        }
    }
    var wanCard: some View {
        Card(title: "WAN") {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(jstr(s.nat, ["wan_ip"]).isEmpty ? "--" : jstr(s.nat, ["wan_ip"]))
                        .font(.title2.weight(.bold)).monospacedDigit()
                    Text(jstr(s.nat, ["wan_iface"]).isEmpty ? "拨号接口" : jstr(s.nat, ["wan_iface"]))
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Pill(text: wanKind.0, color: wanKind.1)
            }
            if !s.guardCfg.isEmpty {
                Divider()
                HStack {
                    Image(systemName: "shield.lefthalf.filled").foregroundStyle(.cyan)
                    Text("公网 IP 守护").font(.subheadline)
                    Spacer()
                    Text(jbool(s.guardCfg, ["enabled"]) ? "开 · 已重拨 \(Int(jnum(s.guardCfg, ["total_redials"]))) 次" : "关")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
            }
        }
    }
    var trafficCard: some View {
        Card(title: "实时流量") {
            let rx = history.map { jnum($0, ["rx_bps"]) }
            let tx = history.map { jnum($0, ["tx_bps"]) }
            HStack(spacing: 24) {
                VStack(alignment: .leading, spacing: 2) {
                    Label("下载", systemImage: "arrow.down").font(.caption).foregroundStyle(.cyan)
                    Text(fmtRate(rx.last ?? 0)).font(.headline).monospacedDigit()
                }
                VStack(alignment: .leading, spacing: 2) {
                    Label("上传", systemImage: "arrow.up").font(.caption).foregroundStyle(.orange)
                    Text(fmtRate(tx.last ?? 0)).font(.headline).monospacedDigit()
                }
                Spacer()
            }
            if rx.count > 1 { Sparkline(rx: rx, tx: tx) }
            else { Text("暂无流量数据").font(.caption).foregroundStyle(.secondary) }
        }
    }
    var statsCard: some View {
        let mem = jdict(s.overview, "memory")
        let total = jnum(mem, ["total_kb"]), avail = jnum(mem, ["available_kb"])
        let memPct = total > 0 ? 1 - avail / total : 0
        let online = s.clients.filter { jbool($0, ["online"], def: true) }.count
        let wireless = s.clients.filter { jstr($0, ["access_type"]).contains("wireless") || jstr($0, ["access_type"]).contains("wifi") }.count
        return Card(title: "状态") {
            HStack {
                RingGauge(pct: memPct, label: "内存",
                          value: total > 0 ? "\(Int(memPct * 100))%" : "--", color: .purple)
                Spacer()
                VStack(spacing: 6) {
                    Text("\(online)").font(.title.weight(.bold))
                    Text("在线终端").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                VStack(spacing: 6) {
                    Text("\(wireless)").font(.title.weight(.bold))
                    Text("无线终端").font(.caption).foregroundStyle(.secondary)
                }
            }
            Divider()
            KV(k: "运行时间", v: fmtUptime(jnum(s.overview, ["uptime_sec", "uptime"])))
            KV(k: "固件", v: {
                let v = jstr(s.sysInfo, ["version", "firmware_version", "current_version"])
                return v.isEmpty ? "--" : v
            }())
        }
    }
    var offloadCard: some View {
        Card(title: "硬件流卸载") {
            HStack {
                Pill(text: jbool(s.firewall, ["flow_offloading_hw"]) ? "硬件卸载 开" : "硬件卸载 关",
                     color: jbool(s.firewall, ["flow_offloading_hw"]) ? .green : .gray)
                Pill(text: jbool(s.firewall, ["flow_offloading"]) ? "软件卸载 开" : "软件卸载 关",
                     color: jbool(s.firewall, ["flow_offloading"]) ? .cyan : .gray)
                Spacer()
            }
            if jbool(health, ["available"]) {
                KV(k: "已进硬件表", v: "\(Int(jnum(health, ["installed"]))) 条", color: .green)
                KV(k: "被拒", v: "\(Int(jnum(health, ["unsupported"]))) 条（\(Int(jnum(health, ["unsupported_pct"])))%）",
                   color: jbool(health, ["warn"]) ? .red : .primary)
                if let reasons = health["top_reasons"] as? [JSONDict], let first = reasons.first {
                    KV(k: "主要原因", v: jstr(first, ["reason"]))
                }
            } else {
                Text("健康数据待固件 v4.3.4").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

// MARK: - Clients
func clientIcon(_ c: JSONDict) -> String {
    let name = (jstr(c, ["hostname", "name", "category", "device_type"]) ).lowercased()
    if name.contains("iphone") || name.contains("phone") || name.contains("android") { return "iphone" }
    if name.contains("ipad") || name.contains("pad") { return "ipad" }
    if name.contains("mac") || name.contains("pc") || name.contains("laptop") || name.contains("desktop") { return "laptopcomputer" }
    if name.contains("tv") { return "tv" }
    if name.contains("printer") { return "printer" }
    if name.contains("camera") || name.contains("cam") { return "video" }
    return jstr(c, ["access_type"]).contains("wireless") ? "wifi" : "cable.connector"
}
struct ClientsView: View {
    @EnvironmentObject var s: Store
    @State private var query = ""
    var filtered: [JSONDict] {
        let sorted = s.clients.sorted {
            (jbool($0, ["online"], def: true) ? 0 : 1) < (jbool($1, ["online"], def: true) ? 0 : 1)
        }
        if query.isEmpty { return sorted }
        return sorted.filter {
            jstr($0, ["hostname", "name", "ip", "mac"]).lowercased().contains(query.lowercased())
        }
    }
    var body: some View {
        List {
            if filtered.isEmpty { EmptyState(icon: "iphone.slash", text: "暂无终端") }
            ForEach(filtered.indices, id: \.self) { i in
                let c = filtered[i]
                let online = jbool(c, ["online"], def: true)
                NavigationLink {
                    ClientDetail(c: c)
                } label: {
                    HStack(spacing: 12) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 10)
                                .fill((online ? Color.cyan : Color.gray).opacity(0.15))
                                .frame(width: 40, height: 40)
                            Image(systemName: clientIcon(c))
                                .foregroundStyle(online ? .cyan : .gray)
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            Text(jstr(c, ["hostname", "name", "dhcp_hostname"]).isEmpty
                                 ? jstr(c, ["ip"]) : jstr(c, ["hostname", "name", "dhcp_hostname"]))
                                .fontWeight(.medium)
                            Text("\(jstr(c, ["ip"])) · \(jstr(c, ["access_type", "interface"]))")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Circle().fill(online ? Color.green : Color.gray).frame(width: 8, height: 8)
                    }.padding(.vertical, 2)
                }
            }
        }
        .navigationTitle("终端 \(s.clients.filter { jbool($0, ["online"], def: true) }.count)")
        .searchable(text: $query, prompt: "搜索名称 / IP / MAC")
        .refreshable { await s.refreshAll() }
    }
}
struct ClientDetail: View {
    let c: JSONDict
    var body: some View {
        List {
            Section {
                HStack(spacing: 12) {
                    Image(systemName: clientIcon(c)).font(.largeTitle).foregroundStyle(.cyan)
                    VStack(alignment: .leading) {
                        Text(jstr(c, ["hostname", "name", "dhcp_hostname"]).isEmpty ? "未知设备" : jstr(c, ["hostname", "name", "dhcp_hostname"]))
                            .font(.headline)
                        Text(jbool(c, ["online"], def: true) ? "在线" : "离线")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Section("详情") {
                KV(k: "IP", v: jstr(c, ["ip"]).isEmpty ? "--" : jstr(c, ["ip"]))
                KV(k: "MAC", v: jstr(c, ["mac", "macaddr"]).isEmpty ? "--" : jstr(c, ["mac", "macaddr"]))
                KV(k: "接入", v: jstr(c, ["access_type", "interface"]).isEmpty ? "--" : jstr(c, ["access_type", "interface"]))
                if !jstr(c, ["band"]).isEmpty { KV(k: "频段", v: jstr(c, ["band"])) }
                if !jstr(c, ["signal", "rssi"]).isEmpty { KV(k: "信号", v: jstr(c, ["signal", "rssi"])) }
                if !jstr(c, ["category", "device_type"]).isEmpty { KV(k: "类型", v: jstr(c, ["category", "device_type"])) }
            }
        }.navigationTitle("终端详情")
    }
}

// MARK: - Mesh
struct MeshView: View {
    @EnvironmentObject var s: Store
    @State private var msg = ""
    var nodes: [JSONDict] {
        if let n = s.mesh["nodes"] as? [JSONDict], !n.isEmpty { return n }
        return findArrays(s.mesh).max(by: { $0.count < $1.count }) ?? []
    }
    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                Card(title: "拓扑") {
                    HStack {
                        Spacer()
                        VStack(spacing: 4) {
                            ZStack {
                                Circle().fill(LinearGradient(colors: [.blue, .cyan],
                                              startPoint: .top, endPoint: .bottom))
                                    .frame(width: 64, height: 64)
                                Image(systemName: "wifi.router").foregroundStyle(.white).font(.title2)
                            }
                            Text("主路由").font(.caption.weight(.semibold))
                            Text("F7005MV3").font(.caption2).foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                    if nodes.isEmpty {
                        EmptyState(icon: "antenna.radiowaves.left.and.right", text: "暂无 Mesh 节点")
                    } else {
                        HStack(alignment: .top, spacing: 12) {
                            ForEach(nodes.indices, id: \.self) { i in
                                let n = nodes[i]
                                VStack(spacing: 4) {
                                    Image(systemName: "arrow.down").font(.caption2).foregroundStyle(.tertiary)
                                    ZStack {
                                        Circle().fill(Color.cyan.opacity(0.15)).frame(width: 52, height: 52)
                                        Image(systemName: "antenna.radiowaves.left.and.right")
                                            .foregroundStyle(.cyan)
                                    }
                                    Text(nodeName(n)).font(.caption.weight(.medium))
                                        .lineLimit(1)
                                    Text(jstr(n, ["ip", "host"])).font(.caption2).foregroundStyle(.secondary)
                                }.frame(maxWidth: .infinity)
                            }
                        }
                    }
                }
                if !msg.isEmpty {
                    Text(msg).font(.caption).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                ForEach(nodes.indices, id: \.self) { i in
                    let n = nodes[i]
                    Card(title: nodeName(n)) {
                        KV(k: "IP", v: jstr(n, ["ip", "host"]).isEmpty ? "--" : jstr(n, ["ip", "host"]))
                        KV(k: "状态", v: jstr(n, ["status", "state", "role"]).isEmpty ? "--" : jstr(n, ["status", "state", "role"]))
                        if !jstr(n, ["backhaul_type", "backhaul"]).isEmpty {
                            KV(k: "回程", v: jstr(n, ["backhaul_type", "backhaul"]))
                        }
                        if !jstr(n, ["signal", "rssi"]).isEmpty { KV(k: "信号", v: jstr(n, ["signal", "rssi"])) }
                        Button("纳管") { Task { msg = await s.adopt(n) } }
                            .buttonStyle(.borderedProminent)
                    }
                }
            }.padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Mesh")
        .refreshable { await s.refreshAll() }
    }
    func nodeName(_ n: JSONDict) -> String {
        let v = jstr(n, ["name", "room", "hostname", "model"])
        return v.isEmpty ? jstr(n, ["ip", "host"]) : v
    }
}

// MARK: - NAT
struct NATForm: View {
    @EnvironmentObject var s: Store
    @Environment(\.dismiss) var dismiss
    var existing: JSONDict?
    @State private var name = ""
    @State private var proto = "tcp"
    @State private var srcPort = ""
    @State private var destIP = ""
    @State private var destPort = ""
    @State private var err = ""
    var body: some View {
        Form {
            Section("规则") {
                TextField("名称", text: $name)
                Picker("协议", selection: $proto) {
                    Text("TCP").tag("tcp"); Text("UDP").tag("udp"); Text("TCP+UDP").tag("tcp udp")
                }
                TextField("外部端口", text: $srcPort).keyboardType(.numberPad)
                TextField("内网 IP", text: $destIP).keyboardType(.decimalPad)
                TextField("内网端口", text: $destPort).keyboardType(.numberPad)
            }
            if !err.isEmpty { Text(err).foregroundStyle(.red).font(.caption) }
            Button(existing == nil ? "添加" : "保存") {
                Task {
                    let body: JSONDict = [
                        "action": existing == nil ? "add" : "edit",
                        "id": jstr(existing ?? [:], ["id", "name"]),
                        "old_name": jstr(existing ?? [:], ["name", "id"]),
                        "name": name.isEmpty ? "rule\(srcPort)" : name,
                        "src": "wan", "dest": "lan", "proto": proto,
                        "src_dport": srcPort, "dest_ip": destIP,
                        "dest_port": destPort.isEmpty ? srcPort : destPort,
                        "enabled": true]
                    err = await s.natAction(body)
                    if err.isEmpty { dismiss() }
                }
            }
        }
        .navigationTitle(existing == nil ? "新增转发" : "编辑转发")
        .onAppear {
            guard let e = existing else { return }
            name = jstr(e, ["name"]); proto = jstr(e, ["proto"]).isEmpty ? "tcp" : jstr(e, ["proto"])
            srcPort = jstr(e, ["src_dport"]); destIP = jstr(e, ["dest_ip"])
            destPort = jstr(e, ["dest_port"])
        }
    }
}
struct NATView: View {
    @EnvironmentObject var s: Store
    @State private var showAdd = false
    @State private var editing: Int?
    var rules: [JSONDict] { s.nat["redirects"] as? [JSONDict] ?? [] }
    var body: some View {
        List {
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(jstr(s.nat, ["wan_ip"]).isEmpty ? "--" : jstr(s.nat, ["wan_ip"]))
                            .font(.headline).monospacedDigit()
                        Text("WAN 地址").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Pill(text: ["public": "公网", "cgnat": "大内网", "private": "内网"][jstr(s.nat, ["wan_kind"])] ?? "未知",
                         color: jstr(s.nat, ["wan_kind"]) == "public" ? .green : .orange)
                }
            }
            Section("规则") {
                if rules.isEmpty { EmptyState(icon: "arrow.left.arrow.right", text: "暂无转发规则") }
                ForEach(rules.indices, id: \.self) { i in
                    let r = rules[i]
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(jstr(r, ["name", "id"])).fontWeight(.medium)
                            Text("\(jstr(r, ["proto"]).uppercased()) \(jstr(r, ["src_dport"])) → \(jstr(r, ["dest_ip"])):\(jstr(r, ["dest_port", "src_dport"]))")
                                .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                        }
                        Spacer()
                        Toggle("", isOn: Binding(
                            get: { jbool(r, ["enabled"], def: true) },
                            set: { v in Task { _ = await s.natAction([
                                "action": "edit", "id": jstr(r, ["id", "name"]),
                                "old_name": jstr(r, ["name", "id"]), "name": jstr(r, ["name", "id"]),
                                "src": jstr(r, ["src"]).isEmpty ? "wan" : jstr(r, ["src"]),
                                "dest": jstr(r, ["dest"]).isEmpty ? "lan" : jstr(r, ["dest"]),
                                "proto": jstr(r, ["proto"]).isEmpty ? "tcp" : jstr(r, ["proto"]),
                                "src_dport": jstr(r, ["src_dport"]), "dest_ip": jstr(r, ["dest_ip"]),
                                "dest_port": jstr(r, ["dest_port", "src_dport"]), "enabled": v]) } }))
                            .labelsHidden()
                    }
                    .contentShape(Rectangle())
                    .onTapGesture { editing = i }
                    .swipeActions {
                        Button("删除", role: .destructive) {
                            Task { _ = await s.natAction(["action": "delete",
                                                          "id": jstr(r, ["id", "name"]),
                                                          "name": jstr(r, ["name", "id"])]) }
                        }
                    }
                }
            }
        }
        .navigationTitle("端口转发")
        .toolbar {
            Button { showAdd = true } label: { Image(systemName: "plus") }
        }
        .sheet(isPresented: $showAdd) {
            NavigationStack { NATForm().environmentObject(s) }
        }
        .sheet(item: Binding(get: { editing.map { IdentInt(v: $0) } },
                             set: { editing = $0?.v })) { item in
            NavigationStack { NATForm(existing: rules[item.v]).environmentObject(s) }
        }
        .refreshable { await s.refreshAll() }
    }
}
struct IdentInt: Identifiable { let v: Int; var id: Int { v } }

// MARK: - System / Settings
struct SystemView: View {
    @EnvironmentObject var s: Store
    @State private var pass = ""
    @State private var confirmReboot = false
    var body: some View {
        Form {
            Section("连接") {
                HStack {
                    Circle().fill(s.connected ? Color.green : Color.gray).frame(width: 9, height: 9)
                    Text(s.connected ? "已连接" : "未连接")
                    Spacer()
                    Text(s.activeBase).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                TextField("局域网地址", text: $s.lanURL)
                    .autocapitalization(.none).keyboardType(.URL)
                TextField("远程地址（HTTPS / VPN）", text: $s.remoteURL)
                    .autocapitalization(.none).keyboardType(.URL)
                Picker("连接方式", selection: $s.mode) {
                    Text("自动").tag("auto"); Text("局域网").tag("lan"); Text("远程").tag("remote")
                }
                Toggle("允许自签证书", isOn: $s.allowSelfSigned)
            }
            Section("登录") {
                TextField("用户名", text: $s.username).autocapitalization(.none)
                SecureField("密码", text: $pass)
                Button {
                    if !pass.isEmpty { s.password = pass }
                    Task { await s.connect() }
                } label: {
                    HStack {
                        if s.busy { ProgressView() }
                        Text(s.busy ? "连接中…" : "连接")
                    }
                }.disabled(s.busy)
                if !s.error.isEmpty { Text(s.error).foregroundStyle(.red).font(.caption) }
            }
            if !s.guardCfg.isEmpty {
                Section("公网 IP 守护") {
                    Toggle("非公网自动重拨", isOn: Binding(
                        get: { jbool(s.guardCfg, ["enabled"]) },
                        set: { v in Task { await s.setGuard(enabled: v) } }))
                    KV(k: "当前类型", v: jstr(s.guardCfg, ["kind"]).isEmpty ? "--" : jstr(s.guardCfg, ["kind"]))
                    KV(k: "累计重拨", v: "\(Int(jnum(s.guardCfg, ["total_redials"]))) 次")
                    KV(k: "最近动作", v: jstr(s.guardCfg, ["last_action"]).isEmpty ? "--" : jstr(s.guardCfg, ["last_action"]))
                }
            }
            Section("系统") {
                KV(k: "固件", v: {
                    let v = jstr(s.sysInfo, ["version", "firmware_version", "current_version"])
                    return v.isEmpty ? "--" : v
                }())
                KV(k: "运行时间", v: fmtUptime(jnum(s.overview, ["uptime_sec", "uptime"])))
                Button("重启路由器", role: .destructive) { confirmReboot = true }
                    .disabled(!s.connected)
            }
            Section {
                Text("远程优先 Tailscale / VPN 或 HTTPS 反代，不要把后台 HTTP 暴露公网。密码只存本机钥匙串。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .navigationTitle("系统")
        .confirmationDialog("确定重启路由器？", isPresented: $confirmReboot) {
            Button("重启", role: .destructive) { Task { await s.reboot() } }
            Button("取消", role: .cancel) {}
        }
    }
}

// MARK: - Root
struct ContentView: View {
    @StateObject private var store = Store()
    var body: some View {
        TabView {
            NavigationStack { OverviewView() }
                .tabItem { Label("总览", systemImage: "gauge.with.dots.needle.67percent") }
            NavigationStack { ClientsView() }
                .tabItem { Label("终端", systemImage: "iphone") }
            NavigationStack { MeshView() }
                .tabItem { Label("Mesh", systemImage: "antenna.radiowaves.left.and.right") }
            NavigationStack { NATView() }
                .tabItem { Label("转发", systemImage: "arrow.left.arrow.right") }
            NavigationStack { SystemView() }
                .tabItem { Label("系统", systemImage: "gearshape") }
        }
        .tint(.cyan)
        .environmentObject(store)
        .task {
            if !store.password.isEmpty { await store.connect() }
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 8_000_000_000)
                if store.connected { await store.refreshAll() }
            }
        }
    }
}
@main
struct F7005ManagerApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}
