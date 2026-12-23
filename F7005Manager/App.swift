import SwiftUI
import Security
import Charts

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
    @Published var extra: [String: JSONDict] = [:]
    @Published var toast = ""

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
        let paths = ["ddns":"api/services/ddns","upnp":"api/services/upnp","qos":"api/traffic/qos",
                     "ipv6":"api/wan/ipv6","wanif":"api/wan/interfaces","ssids":"api/wireless/ssids",
                     "roaming":"api/wireless/roaming","logs":"api/system/logs",
                     "storage":"api/storage/disks","history":"api/traffic/history",
                     "lan":"api/services/lan"]
        await withTaskGroup(of: (String, JSONDict?).self) { group in
            for (k, path) in paths {
                group.addTask { [api] in (k, try? await api.get(path)) }
            }
            for await (k, v) in group { if let v { extra[k] = v } }
        }
        lastRefresh = Date()
    }
    func action(_ path: String, _ body: JSONDict, ok: String) async {
        do { _ = try await api.post(path, body); toast = ok; await refreshAll() }
        catch { toast = error.localizedDescription }
    }
    func clientAction(mac: String, body: JSONDict, ok: String) async {
        let enc = mac.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? mac
        await action("api/clients/\(enc)/action", body, ok: ok)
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


// MARK: - v5 Design System (ASUS-style IA, original visuals)
enum Theme {
    static let accent = Color(red: 0.0, green: 0.72, blue: 1.0)
    static let accent2 = Color(red: 0.10, green: 0.32, blue: 0.95)
    static let mint = Color(red: 0.10, green: 0.90, blue: 0.65)
    static let amber = Color(red: 1.0, green: 0.62, blue: 0.10)
    static let heroGradient = LinearGradient(
        colors: [Color(red: 0.01, green: 0.05, blue: 0.16),
                 Color(red: 0.02, green: 0.16, blue: 0.38),
                 Color(red: 0.0, green: 0.38, blue: 0.72)],
        startPoint: .topLeading, endPoint: .bottomTrailing)
    static let accentGradient = LinearGradient(
        colors: [accent2, accent, mint], startPoint: .leading, endPoint: .trailing)
}
struct AppBackground: View {
    @Environment(\.colorScheme) var scheme
    var body: some View {
        ZStack {
            (scheme == .dark ? Color(red: 0.01, green: 0.025, blue: 0.07)
                             : Color(red: 0.92, green: 0.95, blue: 1.0)).ignoresSafeArea()
            Circle().fill(Theme.accent.opacity(scheme == .dark ? 0.18 : 0.13))
                .frame(width: 360, height: 360).blur(radius: 95).offset(x: 150, y: -330)
            Circle().fill(Theme.accent2.opacity(scheme == .dark ? 0.16 : 0.09))
                .frame(width: 300, height: 300).blur(radius: 105).offset(x: -170, y: 320)
        }
    }
}
struct GradientIcon: View {
    let icon: String; let colors: [Color]; var size: CGFloat = 44
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.32, style: .continuous)
                .fill(LinearGradient(colors: colors, startPoint: .topLeading, endPoint: .bottomTrailing))
                .frame(width: size, height: size)
                .shadow(color: (colors.last ?? .blue).opacity(0.45), radius: 8, y: 4)
            Image(systemName: icon).foregroundStyle(.white)
                .font(.system(size: size * 0.44, weight: .semibold))
        }
    }
}
struct BreathingDot: View {
    let on: Bool
    @State private var pulse = false
    var body: some View {
        ZStack {
            Circle().fill((on ? Color.green : Color.gray).opacity(0.35))
                .frame(width: 22, height: 22).scaleEffect(pulse ? 1.5 : 0.8)
                .opacity(pulse ? 0 : 0.8)
            Circle().fill(on ? Color.green : Color.gray).frame(width: 10, height: 10)
                .shadow(color: on ? .green : .clear, radius: 6)
        }
        .onAppear { withAnimation(.easeOut(duration: 1.6).repeatForever(autoreverses: false)) { pulse = true } }
    }
}
struct SkeletonCard: View {
    @State private var shimmer = false
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            RoundedRectangle(cornerRadius: 6).fill(Color.gray.opacity(0.25)).frame(width: 110, height: 14)
            RoundedRectangle(cornerRadius: 6).fill(Color.gray.opacity(0.18)).frame(height: 16)
            RoundedRectangle(cornerRadius: 6).fill(Color.gray.opacity(0.14)).frame(width: 200, height: 16)
        }
        .padding(18).frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 24, style: .continuous).fill(.ultraThinMaterial))
        .opacity(shimmer ? 0.55 : 1)
        .onAppear { withAnimation(.easeInOut(duration: 0.9).repeatForever(autoreverses: true)) { shimmer = true } }
    }
}
struct Appear: ViewModifier {
    let delay: Double
    @State private var shown = false
    func body(content: Content) -> some View {
        content.opacity(shown ? 1 : 0).offset(y: shown ? 0 : 18)
            .onAppear { withAnimation(.spring(response: 0.55, dampingFraction: 0.85).delay(delay)) { shown = true } }
    }
}
extension View { func appear(_ delay: Double = 0) -> some View { modifier(Appear(delay: delay)) } }

struct Card<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                RoundedRectangle(cornerRadius: 3).fill(Theme.accentGradient).frame(width: 4, height: 16)
                Text(title).font(.subheadline.weight(.bold)).tracking(0.5)
                Spacer()
            }
            content
        }
        .padding(18).frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 24, style: .continuous).fill(.ultraThinMaterial)
                .overlay(RoundedRectangle(cornerRadius: 24, style: .continuous)
                    .stroke(LinearGradient(colors: [.white.opacity(0.35), Theme.accent.opacity(0.25)],
                                           startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 1))
                .shadow(color: .black.opacity(0.12), radius: 18, y: 8))
    }
}
struct KV: View {
    let k: String; let v: String; var color: Color = .primary
    var body: some View {
        HStack { Text(k).foregroundStyle(.secondary); Spacer()
            Text(v).fontWeight(.medium).foregroundStyle(color) }.font(.subheadline)
    }
}
struct Pill: View {
    let text: String; let color: Color
    var body: some View {
        Text(text).font(.caption.weight(.semibold))
            .padding(.horizontal, 10).padding(.vertical, 4)
            .background(Capsule().fill(color.opacity(0.16))).foregroundStyle(color)
    }
}
struct EmptyState: View {
    let icon: String; let text: String
    var body: some View {
        VStack(spacing: 10) {
            GradientIcon(icon: icon, colors: [Theme.accent2, Theme.accent], size: 64)
            Text(text).foregroundStyle(.secondary).font(.subheadline)
        }.frame(maxWidth: .infinity).padding(.vertical, 36)
    }
}
struct Sparkline: View {
    let rx: [Double]; let tx: [Double]
    var body: some View {
        Chart {
            ForEach(rx.indices, id: \.self) { i in
                AreaMark(x: .value("t", i), y: .value("rx", rx[i]))
                    .foregroundStyle(LinearGradient(colors: [.cyan.opacity(0.45), .cyan.opacity(0.02)],
                                                    startPoint: .top, endPoint: .bottom))
                    .interpolationMethod(.catmullRom)
                LineMark(x: .value("t", i), y: .value("rx", rx[i]))
                    .foregroundStyle(.cyan).interpolationMethod(.catmullRom)
                    .lineStyle(StrokeStyle(lineWidth: 2.5))
            }
            ForEach(tx.indices, id: \.self) { i in
                LineMark(x: .value("t", i), y: .value("tx", tx[i]))
                    .foregroundStyle(.orange).interpolationMethod(.catmullRom)
                    .lineStyle(StrokeStyle(lineWidth: 2))
            }
        }
        .chartXAxis(.hidden).chartYAxis(.hidden).frame(height: 96)
        .animation(.easeInOut(duration: 0.6), value: rx.last)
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
                    .animation(.easeInOut(duration: 0.8), value: pct)
                Text(value).font(.caption.weight(.bold))
            }.frame(width: 74, height: 74)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
    }
}
// Traffic speedometer gauge (ASUS-style hero仪表, original drawing)
struct SpeedGauge: View {
    let downBps: Double; let upBps: Double
    var frac: Double { // log scale to 2.5Gbps
        let v = max(downBps + upBps, 1)
        return min(max(log10(v) - 3, 0) / (log10(2.5e9) - 3), 1)
    }
    var body: some View {
        ZStack {
            Circle().trim(from: 0.12, to: 0.88)
                .stroke(Color.white.opacity(0.14), style: StrokeStyle(lineWidth: 13, lineCap: .round))
                .rotationEffect(.degrees(90))
            Circle().trim(from: 0.12, to: 0.12 + 0.76 * frac)
                .stroke(Theme.accentGradient, style: StrokeStyle(lineWidth: 13, lineCap: .round))
                .rotationEffect(.degrees(90))
                .shadow(color: Theme.accent.opacity(0.8), radius: 10)
                .animation(.spring(response: 0.7, dampingFraction: 0.8), value: frac)
            VStack(spacing: 1) {
                Image(systemName: "wifi.router.fill").font(.title2).foregroundStyle(.white)
                    .shadow(color: Theme.accent, radius: 10)
                Text(fmtRate(downBps)).font(.title3.weight(.heavy)).foregroundStyle(.white)
                    .monospacedDigit().contentTransition(.numericText())
                Text("实时下载").font(.caption2).foregroundStyle(.white.opacity(0.7))
            }
        }.frame(width: 168, height: 168)
    }
}
struct FlowLine: View {
    @State private var phase: CGFloat = 0
    var body: some View {
        Rectangle().fill(Color.clear).frame(width: 2, height: 44)
            .overlay(
                LineShape().stroke(Theme.accentGradient,
                    style: StrokeStyle(lineWidth: 2.5, lineCap: .round, dash: [6, 7], dashPhase: phase)))
            .onAppear { withAnimation(.linear(duration: 0.9).repeatForever(autoreverses: false)) { phase = -26 } }
    }
}
struct LineShape: Shape {
    func path(in rect: CGRect) -> Path {
        var p = Path(); p.move(to: CGPoint(x: rect.midX, y: rect.minY))
        p.addLine(to: CGPoint(x: rect.midX, y: rect.maxY)); return p
    }
}

// MARK: - Home (ASUS-style)
struct HomeView: View {
    @EnvironmentObject var s: Store
    var history: [JSONDict] { s.overview["traffic_history"] as? [JSONDict] ?? [] }
    var health: JSONDict { jdict(s.overview, "hw_offload_health") }
    var online: Int { s.clients.filter { jbool($0, ["online"], def: true) }.count }
    var nodes: [JSONDict] {
        if let n = s.mesh["nodes"] as? [JSONDict], !n.isEmpty { return n }
        return findArrays(s.mesh).max(by: { $0.count < $1.count }) ?? []
    }
    var wanKind: (String, Color) {
        switch jstr(s.nat, ["wan_kind"]) {
        case "public": return ("互联网已连接 · 公网 IP", .green)
        case "cgnat": return ("互联网已连接 · 大内网", .orange)
        case "private": return ("互联网已连接 · 双层 NAT", .orange)
        default: return (s.connected ? "互联网状态未知" : "未连接路由器", .gray)
        }
    }
    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                hero.appear(0)
                if s.busy && s.overview.isEmpty { SkeletonCard(); SkeletonCard() }
                if !s.connected {
                    Card(title: "未连接") {
                        Text(s.error.isEmpty ? "到「设置」填地址并连接" : s.error)
                            .foregroundStyle(s.error.isEmpty ? Color.secondary : Color.red)
                        Button("重新连接") { Task { await s.connect() } }.buttonStyle(.borderedProminent)
                    }.appear(0.05)
                }
                featureGrid.appear(0.08)
                trafficCard.appear(0.12)
                statusCard.appear(0.16)
                offloadCard.appear(0.20)
            }.padding(16)
        }
        .background(AppBackground())
        .navigationTitle("F7005MV3")
        .refreshable { await s.refreshAll() }
    }
    var hero: some View {
        let rx = history.map { jnum($0, ["rx_bps"]) }.last ?? 0
        let tx = history.map { jnum($0, ["tx_bps"]) }.last ?? 0
        return VStack(spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("F7005MV3").font(.title2.weight(.heavy)).foregroundStyle(.white)
                    HStack(spacing: 6) {
                        BreathingDot(on: s.connected)
                        Text(wanKind.0).font(.subheadline).foregroundStyle(.white.opacity(0.85))
                    }
                }
                Spacer()
                Pill(text: jstr(s.nat, ["wan_ip"]).isEmpty ? "--" : jstr(s.nat, ["wan_ip"]), color: .cyan)
            }
            SpeedGauge(downBps: rx, upBps: tx)
            HStack(spacing: 0) {
                heroStat("arrow.down.circle.fill", "下载", fmtRate(rx), .cyan)
                Divider().frame(height: 40).overlay(Color.white.opacity(0.25))
                heroStat("arrow.up.circle.fill", "上传", fmtRate(tx), .orange)
                Divider().frame(height: 40).overlay(Color.white.opacity(0.25))
                heroStat("iphone", "设备", "\(online) 台", Theme.mint)
                Divider().frame(height: 40).overlay(Color.white.opacity(0.25))
                heroStat("antenna.radiowaves.left.and.right", "Mesh", "\(nodes.count) 节点", .purple)
            }
            .padding(.vertical, 12)
            .background(RoundedRectangle(cornerRadius: 18, style: .continuous).fill(Color.white.opacity(0.10)))
            if !s.guardCfg.isEmpty {
                HStack {
                    Image(systemName: "shield.lefthalf.filled").foregroundStyle(.cyan)
                    Text("公网 IP 守护 \(jbool(s.guardCfg, ["enabled"]) ? "开" : "关") · 已重拨 \(Int(jnum(s.guardCfg, ["total_redials"]))) 次")
                        .font(.caption).foregroundStyle(.white.opacity(0.85))
                    Spacer()
                }
            }
        }
        .padding(20)
        .background(
            RoundedRectangle(cornerRadius: 28, style: .continuous).fill(Theme.heroGradient)
                .overlay(Circle().fill(Theme.accent.opacity(0.35)).frame(width: 230, height: 230)
                    .blur(radius: 70).offset(x: 130, y: -100))
                .shadow(color: Theme.accent2.opacity(0.45), radius: 24, y: 12))
        .clipShape(RoundedRectangle(cornerRadius: 28, style: .continuous))
    }
    func heroStat(_ icon: String, _ label: String, _ value: String, _ color: Color) -> some View {
        VStack(spacing: 3) {
            Label(label, systemImage: icon).font(.caption.weight(.semibold)).foregroundStyle(color)
            Text(value).font(.subheadline.weight(.heavy)).foregroundStyle(.white)
                .monospacedDigit().contentTransition(.numericText()).lineLimit(1)
        }.frame(maxWidth: .infinity)
    }
    var featureGrid: some View {
        Card(title: "功能") {
            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()),
                                GridItem(.flexible()), GridItem(.flexible())], spacing: 16) {
                NavigationLink { friendly("流量分析", "history") } label: {
                    feat("chart.bar.xaxis", "流量分析", .cyan) }
                NavigationLink { RoamingView() } label: { feat("arrow.triangle.swap", "漫游", .mint) }
                NavigationLink { NATView() } label: { feat("arrow.left.arrow.right", "端口转发", .orange) }
                NavigationLink { friendly("访客网络", "ssids") } label: {
                    feat("person.3", "访客网络", .teal) }
                NavigationLink { friendly("QoS", "qos") } label: {
                    feat("speedometer", "QoS", .red) }
                NavigationLink { friendly("系统日志", "logs") } label: { feat("doc.text", "日志", .teal) }
                NavigationLink { friendly("DDNS", "ddns") } label: {
                    feat("link", "DDNS", .mint) }
                NavigationLink { friendly("UPnP", "upnp") } label: {
                    feat("lock.shield", "VPN", .blue) }
            }
            .buttonStyle(.plain)
        }
    }
    func feat(_ icon: String, _ label: String, _ color: Color) -> some View {
        VStack(spacing: 6) {
            GradientIcon(icon: icon, colors: [color, color.opacity(0.6)], size: 52)
            Text(label).font(.caption).foregroundStyle(.primary)
        }
    }
    var trafficCard: some View {
        Card(title: "实时流量") {
            let rx = history.map { jnum($0, ["rx_bps"]) }
            let tx = history.map { jnum($0, ["tx_bps"]) }
            HStack(spacing: 24) {
                VStack(alignment: .leading, spacing: 2) {
                    Label("下载", systemImage: "arrow.down").font(.caption).foregroundStyle(.cyan)
                    Text(fmtRate(rx.last ?? 0)).font(.headline).monospacedDigit().contentTransition(.numericText())
                }
                VStack(alignment: .leading, spacing: 2) {
                    Label("上传", systemImage: "arrow.up").font(.caption).foregroundStyle(.orange)
                    Text(fmtRate(tx.last ?? 0)).font(.headline).monospacedDigit().contentTransition(.numericText())
                }
                Spacer()
            }
            if rx.count > 1 { Sparkline(rx: rx, tx: tx) }
            else { Text("暂无流量数据").font(.caption).foregroundStyle(.secondary) }
        }
    }
    var statusCard: some View {
        let mem = jdict(s.overview, "memory")
        let total = jnum(mem, ["total_kb"]), avail = jnum(mem, ["available_kb"])
        let memPct = total > 0 ? 1 - avail / total : 0
        let wireless = s.clients.filter { jstr($0, ["access_type"]).contains("wireless") || jstr($0, ["access_type"]).contains("wifi") }.count
        return Card(title: "路由器状态") {
            HStack {
                RingGauge(pct: memPct, label: "内存",
                          value: total > 0 ? "\(Int(memPct * 100))%" : "--", color: .purple)
                Spacer()
                VStack(spacing: 6) {
                    Text("\(online)").font(.title.weight(.bold)).contentTransition(.numericText())
                    Text("在线设备").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                VStack(spacing: 6) {
                    Text("\(wireless)").font(.title.weight(.bold)).contentTransition(.numericText())
                    Text("无线设备").font(.caption).foregroundStyle(.secondary)
                }
            }
            Divider()
            KV(k: "运行时间", v: fmtUptime(jnum(s.overview, ["uptime_sec", "uptime"])))
            KV(k: "固件", v: {
                let v = jstr(s.sysInfo, ["version", "firmware_version", "current_version"])
                return v.isEmpty ? "--" : v }())
            KV(k: "WAN 接口", v: jstr(s.nat, ["wan_iface"]).isEmpty ? "--" : jstr(s.nat, ["wan_iface"]))
        }
    }
    var offloadCard: some View {
        Card(title: "硬件加速") {
            HStack {
                Pill(text: jbool(s.firewall, ["flow_offloading_hw"]) ? "NPU 硬件卸载 开" : "NPU 硬件卸载 关",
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
            } else { Text("健康数据待新版固件").font(.caption).foregroundStyle(.secondary) }
        }
    }
}
struct PlaceholderView: View {
    let title: String; let icon: String; let text: String
    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                GradientIcon(icon: icon, colors: [Theme.accent2, Theme.accent], size: 84).padding(.top, 40)
                Text(title).font(.title2.weight(.bold))
                Text(text).font(.subheadline).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center).padding(.horizontal, 28)
            }.frame(maxWidth: .infinity)
        }.background(AppBackground()).navigationTitle(title)
    }
}

// MARK: - Devices (ASUS-style)
// Device identification: title is device info, never an IP address.
// Priority: firmware display_name > custom note > DHCP hostname >
// MAC OUI vendor + type > unknown device + MAC tail.
func isIPLike(_ v: String) -> Bool {
    let t = v.trimmingCharacters(in: .whitespaces)
    if t.isEmpty || t == "*" { return true }
    let parts = t.split(separator: ".")
    if parts.count == 4 && parts.allSatisfy({ Int($0) != nil }) { return true }
    return t.contains(":") && t.contains("::")
}
func ouiVendor(_ mac: String) -> String {
    let p = String(mac.lowercased().prefix(8))
    let table: [String: String] = [
        "78:df:72":"小米","c4:93:bb":"小米","64:09:80":"小米","78:11:dc":"小米","8c:be:be":"小米","f0:b4:29":"小米",
        "00:e0:fc":"华为","04:bd:70":"华为","08:19:a6":"华为","18:c5:8a":"华为","24:31:54":"华为","28:31:52":"华为",
        "00:0a:eb":"TP-Link","14:cc:20":"TP-Link","30:b5:c2":"TP-Link","50:c7:bf":"TP-Link","54:c8:0f":"TP-Link","60:32:b1":"TP-Link",
        "bc:6c:96":"腾达","00:b0:0c":"腾达","c8:3a:35":"腾达",
        "00:19:c6":"中兴","d4:76:ea":"中兴","08:18:1a":"中兴","34:4b:50":"中兴","48:28:2f":"中兴","68:72:51":"中兴",
        "24:0a:c4":"乐鑫ESP智能设备","24:6f:28":"乐鑫ESP智能设备","30:ae:a4":"乐鑫ESP智能设备","3c:71:bf":"乐鑫ESP智能设备",
        "84:cc:a8":"乐鑫ESP智能设备","a4:cf:12":"乐鑫ESP智能设备","cc:50:e3":"乐鑫ESP智能设备","dc:4f:22":"乐鑫ESP智能设备","ec:fa:bc":"乐鑫ESP智能设备",
        "44:19:b6":"海康威视摄像头","54:c4:15":"海康威视摄像头","3c:ef:8c":"大华摄像头","90:02:a9":"大华摄像头",
        "08:d2:61":"美的智能设备","e8:4a:54":"美的智能设备","08:2f:e6":"天猫精灵","78:da:07":"天猫精灵",
        "00:14:22":"戴尔电脑","18:03:73":"戴尔电脑","3c:d9:2b":"惠普电脑","54:ee:75":"联想电脑","04:d9:f5":"华硕电脑",
        "00:50:f2":"微软设备","00:09:bf":"任天堂","f4:f5:d8":"Google设备","74:75:48":"亚马逊设备","84:d6:d0":"亚马逊设备",
        "00:e0:4c":"瑞昱网卡设备","52:54:00":"虚拟机","00:0c:29":"虚拟机","00:50:56":"虚拟机","08:00:27":"虚拟机",
    ]
    if let v = table[p] { return v }
    // Apple / Samsung / Intel have very large OUI blocks; firmware display_name covers most.
    return ""
}
func deviceDisplayName(_ c: JSONDict) -> String {
    for k in ["display_name", "note", "nickname", "hostname", "name", "dhcp_hostname"] {
        let v = jstr(c, [k]).trimmingCharacters(in: .whitespaces)
        if !isIPLike(v) { return v }
    }
    let mac = jstr(c, ["mac", "macaddr"]).lowercased()
    let tail = mac.count >= 5 ? String(mac.suffix(5)).uppercased() : mac.uppercased()
    let vendor = jstr(c, ["vendor"])
    if !vendor.isEmpty {
        let t = jstr(c, ["device_type"])
        return t.isEmpty || t == "未知类型" ? "\(vendor) · \(tail)" : "\(vendor)\(t) · \(tail)"
    }
    let v = ouiVendor(mac)
    if !v.isEmpty { return "\(v) · \(tail)" }
    return tail.isEmpty ? "未知设备" : "未知设备 · \(tail)"
}
func deviceSubtitle(_ c: JSONDict) -> String {
    var parts: [String] = []
    let t = jstr(c, ["device_type", "category"])
    if !t.isEmpty && t != "未知类型" { parts.append(t) }
    let ip = jstr(c, ["ip"]); if !ip.isEmpty { parts.append(ip) }
    let mac = jstr(c, ["mac", "macaddr"]); if !mac.isEmpty { parts.append(mac) }
    let acc = jstr(c, ["access_type", "interface"]); if !acc.isEmpty { parts.append(acc) }
    return parts.joined(separator: " · ")
}

func clientIcon(_ c: JSONDict) -> String {
    let name = (deviceDisplayName(c) + " " + jstr(c, ["hostname", "name", "category", "device_type", "vendor"])).lowercased()
    if name.contains("iphone") || name.contains("phone") || name.contains("android") { return "iphone" }
    if name.contains("ipad") || name.contains("pad") { return "ipad" }
    if name.contains("mac") || name.contains("pc") || name.contains("laptop") || name.contains("desktop") { return "laptopcomputer" }
    if name.contains("tv") { return "tv" }
    if name.contains("printer") { return "printer" }
    if name.contains("camera") || name.contains("cam") || name.contains("摄像头") { return "video" }
    if name.contains("电视") || name.contains("盒子") { return "tv" }
    if name.contains("音箱") || name.contains("天猫精灵") { return "hifispeaker" }
    if name.contains("智能") || name.contains("esp") || name.contains("iot") { return "sensor" }
    if name.contains("路由器") || name.contains("router") { return "wifi.router" }
    if name.contains("手机") || name.contains("平板") { return "iphone" }
    return jstr(c, ["access_type"]).contains("wireless") ? "wifi" : "cable.connector"
}
func isWireless(_ c: JSONDict) -> Bool {
    let a = jstr(c, ["access_type", "interface"]).lowercased()
    return a.contains("wireless") || a.contains("wifi") || a.contains("mesh") || a.contains("ap")
}
struct DevicesView: View {
    @EnvironmentObject var s: Store
    @State private var query = ""
    var filtered: [JSONDict] {
        let sorted = s.clients.sorted {
            let ao = jbool($0, ["online"], def: true), bo = jbool($1, ["online"], def: true)
            if ao != bo { return ao }
            return jnum($0, ["download_bit_s"]) > jnum($1, ["download_bit_s"])
        }
        if query.isEmpty { return sorted }
        return sorted.filter { (deviceDisplayName($0) + " " + jstr($0, ["hostname", "name", "vendor", "device_type", "ip", "mac"])).lowercased().contains(query.lowercased()) }
    }
    var body: some View {
        List {
            let wired = filtered.filter { !isWireless($0) }
            let wireless = filtered.filter { isWireless($0) }
            if filtered.isEmpty { EmptyState(icon: "iphone.slash", text: "暂无设备") }
            if !wireless.isEmpty {
                Section("无线设备（\(wireless.count)）") { ForEach(wireless.indices, id: \.self) { row(wireless[$0]) } }
            }
            if !wired.isEmpty {
                Section("有线设备（\(wired.count)）") { ForEach(wired.indices, id: \.self) { row(wired[$0]) } }
            }
        }
        .scrollContentBackground(.hidden).background(AppBackground())
        .navigationTitle("设备 \(s.clients.filter { jbool($0, ["online"], def: true) }.count)")
        .searchable(text: $query, prompt: "搜索名称 / IP / MAC")
        .refreshable { await s.refreshAll() }
    }
    func row(_ c: JSONDict) -> some View {
        let online = jbool(c, ["online"], def: true)
        return NavigationLink { ClientDetail(c: c) } label: {
            HStack(spacing: 12) {
                GradientIcon(icon: clientIcon(c),
                             colors: online ? [Theme.accent2, Theme.accent] : [.gray, .gray.opacity(0.6)], size: 46)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(deviceDisplayName(c)).fontWeight(.medium)
                        if jbool(c, ["blocked"]) { Pill(text: "已封锁", color: .red) }
                    }
                    Text(deviceSubtitle(c))
                        .font(.caption).foregroundStyle(.secondary)
                    if jnum(c, ["download_bit_s"]) > 0 || jnum(c, ["upload_bit_s"]) > 0 {
                        Text("↓ \(fmtRate(jnum(c, ["download_bit_s"])))  ↑ \(fmtRate(jnum(c, ["upload_bit_s"])))")
                            .font(.caption2).foregroundStyle(.cyan).monospacedDigit()
                    }
                }
                Spacer()
                BreathingDot(on: online)
            }.padding(.vertical, 2)
        }
    }
}
struct ClientDetail: View {
    @EnvironmentObject var s: Store
    let c: JSONDict
    @State private var upLimit = ""
    @State private var downLimit = ""
    @State private var confirmBlock = false
    var body: some View {
        List {
            Section {
                HStack(spacing: 14) {
                    GradientIcon(icon: clientIcon(c), colors: [Theme.accent2, Theme.accent], size: 58)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(deviceDisplayName(c))
                            .font(.headline)
                        HStack(spacing: 6) {
                            BreathingDot(on: jbool(c, ["online"], def: true))
                            Text(jbool(c, ["online"], def: true) ? "在线" : "离线")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }.padding(.vertical, 4)
            }
            Section("详情") {
                if !jstr(c, ["vendor"]).isEmpty { KV(k: "厂商", v: jstr(c, ["vendor"])) }
                if !jstr(c, ["device_type"]).isEmpty { KV(k: "设备类型", v: jstr(c, ["device_type"])) }
                if !jstr(c, ["hostname", "dhcp_hostname"]).isEmpty { KV(k: "主机名", v: jstr(c, ["hostname", "dhcp_hostname"])) }
                KV(k: "IP", v: jstr(c, ["ip"]).isEmpty ? "--" : jstr(c, ["ip"]))
                KV(k: "MAC", v: jstr(c, ["mac", "macaddr"]).isEmpty ? "--" : jstr(c, ["mac", "macaddr"]))
                KV(k: "接入", v: jstr(c, ["access_type", "interface"]).isEmpty ? "--" : jstr(c, ["access_type", "interface"]))
                if !jstr(c, ["band"]).isEmpty { KV(k: "频段", v: jstr(c, ["band"])) }
                if !jstr(c, ["signal", "rssi"]).isEmpty { KV(k: "信号", v: jstr(c, ["signal", "rssi"])) }
                if !jstr(c, ["category", "device_type"]).isEmpty { KV(k: "类型", v: jstr(c, ["category", "device_type"])) }
                if jnum(c, ["download_bit_s"]) > 0 { KV(k: "下载速率", v: fmtRate(jnum(c, ["download_bit_s"]))) }
                if jnum(c, ["upload_bit_s"]) > 0 { KV(k: "上传速率", v: fmtRate(jnum(c, ["upload_bit_s"]))) }
                if jnum(c, ["active_conns"]) > 0 { KV(k: "活跃连接", v: "\(Int(jnum(c, ["active_conns"])))") }
                if jbool(c, ["blocked"]) { KV(k: "状态", v: "已封锁", color: .red) }
                if !jstr(c, ["static_ip"]).isEmpty { KV(k: "静态 IP", v: jstr(c, ["static_ip"])) }
            }
            Section("带宽限制") {
                HStack {
                    TextField("上行 Kbps", text: $upLimit).keyboardType(.numberPad)
                    TextField("下行 Kbps", text: $downLimit).keyboardType(.numberPad)
                }
                Button("应用限速") {
                    Task { await s.clientAction(mac: jstr(c, ["mac", "macaddr"]), body: [
                        "action": "rate_limit", "up_kbps": Int(upLimit) ?? 0,
                        "down_kbps": Int(downLimit) ?? 0], ok: "限速已应用") }
                }
                Button("解除限速") {
                    Task { await s.clientAction(mac: jstr(c, ["mac", "macaddr"]), body: [
                        "action": "rate_limit", "up_kbps": 0, "down_kbps": 0], ok: "限速已解除") }
                }
            }
            Section("管理") {
                Button("网络唤醒 WoL") {
                    Task { await s.action("api/services/wol", ["mac": jstr(c, ["mac", "macaddr"])], ok: "唤醒包已发送") }
                }
                if jbool(c, ["blocked"]) {
                    Button("解除封锁") {
                        Task { await s.clientAction(mac: jstr(c, ["mac", "macaddr"]),
                                                    body: ["action": "unblock"], ok: "已解除封锁") }
                    }
                } else {
                    Button("封锁此设备", role: .destructive) { confirmBlock = true }
                }
                if !s.toast.isEmpty { Text(s.toast).font(.caption).foregroundStyle(.secondary) }
            }
        }.navigationTitle("设备详情")
        .confirmationDialog("封锁后此设备无法上网，确定？", isPresented: $confirmBlock) {
            Button("封锁", role: .destructive) {
                Task { await s.clientAction(mac: jstr(c, ["mac", "macaddr"]),
                                            body: ["action": "block"], ok: "已封锁") }
            }
            Button("取消", role: .cancel) {}
        }
    }
}

// MARK: - Mesh (AiMesh-style topology)
struct MeshView: View {
    @EnvironmentObject var s: Store
    @State private var msg = ""
    @State private var expanded: Set<String> = []
    var onlineClients: [JSONDict] { s.clients.filter { jbool($0, ["online"], def: true) } }
    var mainClients: [JSONDict] { onlineClients.filter { !isWireless($0) } }
    var wirelessClients: [JSONDict] { onlineClients.filter { isWireless($0) } }
    func clients(for node: JSONDict, index: Int) -> [JSONDict] {
        let ids = [jstr(node, ["ip", "host"]), jstr(node, ["mac", "al_mac", "alMac"])].filter { !$0.isEmpty }
        let matched = wirelessClients.filter { c in
            let refs = [jstr(c, ["ap_ip", "node_ip", "parent_ip"]), jstr(c, ["ap_mac", "node_mac", "parent_mac", "bssid"])]
            return refs.contains { ids.contains($0) }
        }
        if !matched.isEmpty { return matched }
        // No per-AP attribution from firmware: single node takes all wireless,
        // multiple nodes show wireless under first node rather than duplicating.
        return index == 0 ? wirelessClients : []
    }
    @ViewBuilder
    func terminalGroup(title: String, clients: [JSONDict], key: String) -> some View {
        if !clients.isEmpty {
            let shown = expanded.contains(key) ? clients : Array(clients.prefix(6))
            VStack(spacing: 8) {
                Text("\(title)（\(clients.count)）").font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary).padding(.top, 8)
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 12) {
                    ForEach(shown.indices, id: \.self) { i in
                        let c = shown[i]
                        NavigationLink { ClientDetail(c: c) } label: {
                            VStack(spacing: 4) {
                                GradientIcon(icon: clientIcon(c),
                                             colors: isWireless(c) ? [.teal, Theme.accent] : [.gray, Theme.accent2], size: 42)
                                Text(deviceDisplayName(c)).font(.caption2.weight(.medium))
                                    .foregroundStyle(.primary).lineLimit(1)
                                Text(jstr(c, ["ip"])).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }.buttonStyle(.plain)
                    }
                }
                if clients.count > 6 {
                    Button(expanded.contains(key) ? "收起" : "展开全部 \(clients.count) 台") {
                        withAnimation { if expanded.contains(key) { expanded.remove(key) } else { expanded.insert(key) } }
                    }.font(.caption.weight(.semibold))
                }
            }
        }
    }
    var nodes: [JSONDict] {
        if let n = s.mesh["nodes"] as? [JSONDict], !n.isEmpty { return n }
        return findArrays(s.mesh).max(by: { $0.count < $1.count }) ?? []
    }
    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                Card(title: "Mesh 拓扑") {
                    VStack(spacing: 0) {
                        nodeBubble(icon: "wifi.router.fill", name: "主路由", sub: "F7005MV3", main: true)
                        terminalGroup(title: "主路由有线设备", clients: mainClients, key: "main")
                        if nodes.isEmpty {
                            if wirelessClients.isEmpty {
                                EmptyState(icon: "antenna.radiowaves.left.and.right", text: "暂无 Mesh 节点")
                            } else {
                                FlowLine()
                                nodeBubble(icon: "antenna.radiowaves.left.and.right", name: "无线接入", sub: "\(wirelessClients.count) 台设备", main: false)
                                terminalGroup(title: "无线设备", clients: wirelessClients, key: "wifi")
                            }
                        } else {
                            ForEach(nodes.indices, id: \.self) { i in
                                FlowLine()
                                nodeBubble(icon: "antenna.radiowaves.left.and.right",
                                           name: nodeName(nodes[i]),
                                           sub: jstr(nodes[i], ["ip", "host"]), main: false)
                                terminalGroup(title: "\(nodeName(nodes[i])) 下设备",
                                              clients: clients(for: nodes[i], index: i),
                                              key: "node\(i)")
                            }
                        }
                    }.frame(maxWidth: .infinity)
                }.appear(0)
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
                            KV(k: "回程", v: jstr(n, ["backhaul_type", "backhaul"])) }
                        if !jstr(n, ["signal", "rssi"]).isEmpty { KV(k: "信号", v: jstr(n, ["signal", "rssi"])) }
                        if !jstr(n, ["clients", "client_count"]).isEmpty {
                            KV(k: "连接设备", v: jstr(n, ["clients", "client_count"])) }
                        Button("纳管") { Task { msg = await s.adopt(n) } }.buttonStyle(.borderedProminent)
                    }.appear(Double(i) * 0.06 + 0.05)
                }
                Card(title: "无线设置") {
                    NavigationLink { friendly("SSID 设置", "ssids") } label: {
                        MenuRow(icon: "wifi", title: "SSID 设置", sub: "主 / 访客 / IoT 多 SSID 同步", color: .cyan) }
                    NavigationLink { RoamingView() } label: {
                        MenuRow(icon: "arrow.triangle.swap", title: "漫游设置", sub: "无缝漫游", color: .mint) }
                }.buttonStyle(.plain).appear(0.15)
            }.padding(16)
        }
        .background(AppBackground()).navigationTitle("Mesh")
        .refreshable { await s.refreshAll() }
    }
    func nodeBubble(icon: String, name: String, sub: String, main: Bool) -> some View {
        VStack(spacing: 4) {
            ZStack {
                Circle().fill(main ? AnyShapeStyle(Theme.heroGradient) : AnyShapeStyle(Theme.accentGradient))
                    .frame(width: main ? 76 : 60, height: main ? 76 : 60)
                    .shadow(color: Theme.accent.opacity(0.6), radius: 14)
                Image(systemName: icon).foregroundStyle(.white).font(main ? .title : .title3)
            }
            Text(name).font(.caption.weight(.semibold)).lineLimit(1)
            Text(sub).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
        }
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
        .scrollContentBackground(.hidden)
        .background(AppBackground())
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
        .scrollContentBackground(.hidden)
        .background(AppBackground())
        .navigationTitle("系统")
        .confirmationDialog("确定重启路由器？", isPresented: $confirmReboot) {
            Button("重启", role: .destructive) { Task { await s.reboot() } }
            Button("取消", role: .cancel) {}
        }
    }
}


// MARK: - Friendly status pages (curated Chinese, no raw JSON)
struct FieldSpec { let label: String; let keys: [String]; var bool = false }
func fieldValue(_ d: JSONDict, _ f: FieldSpec) -> String {
    if f.bool { return jbool(d, f.keys) ? "开" : "关" }
    let v = jstr(d, f.keys)
    if v == "1" { return "开" }
    if v == "0" { return "关" }
    return v
}
struct FriendlyView: View {
    @EnvironmentObject var s: Store
    let title: String; let key: String; let fields: [FieldSpec]
    var listTitle = ""; var itemKeys: [String] = []; var itemSubKeys: [String] = []
    var body: some View {
        let d = s.extra[key] ?? [:]
        let rows = fields.map { ($0.label, fieldValue(d, $0)) }.filter { !$0.1.isEmpty }
        let items = findArrays(d).first ?? []
        List {
            if d.isEmpty { EmptyState(icon: "tray", text: s.connected ? "暂无数据" : "未连接") }
            if !rows.isEmpty {
                Section("状态") { ForEach(rows.indices, id: \.self) { i in KV(k: rows[i].0, v: rows[i].1) } }
            }
            if !listTitle.isEmpty && !items.isEmpty {
                Section("\(listTitle)（\(items.count)）") {
                    ForEach(items.indices, id: \.self) { i in
                        let it = items[i]
                        let name = jstr(it, itemKeys)
                        let sub = itemSubKeys.map { jstr(it, [$0]) }.filter { !$0.isEmpty }.joined(separator: " · ")
                        VStack(alignment: .leading, spacing: 3) {
                            Text(name.isEmpty ? "—" : name).fontWeight(.medium)
                            if !sub.isEmpty { Text(sub).font(.caption).foregroundStyle(.secondary) }
                        }.padding(.vertical, 2)
                    }
                }
            }
            if !d.isEmpty && rows.isEmpty && items.isEmpty {
                EmptyState(icon: "checkmark.circle", text: "运行正常")
            }
        }
        .scrollContentBackground(.hidden).background(AppBackground())
        .navigationTitle(title).refreshable { await s.refreshAll() }
    }
}
func friendly(_ title: String, _ key: String) -> FriendlyView {
    switch key {
    case "ssids": return FriendlyView(title: title, key: key, fields: [], listTitle: "无线网络",
        itemKeys: ["ssid", "name"], itemSubKeys: ["band", "encryption", "security"])
    case "wanif": return FriendlyView(title: title, key: key, fields: [
        FieldSpec(label: "连接状态", keys: ["status", "state", "connected"]),
        FieldSpec(label: "拨号方式", keys: ["proto", "protocol", "type"]),
        FieldSpec(label: "WAN 地址", keys: ["ip", "ipaddr", "address", "wan_ip"]),
        FieldSpec(label: "网关", keys: ["gateway", "gw"])], listTitle: "接口",
        itemKeys: ["name", "interface", "device"], itemSubKeys: ["proto", "ip", "ipaddr", "status"])
    case "ipv6": return FriendlyView(title: title, key: key, fields: [
        FieldSpec(label: "IPv6 状态", keys: ["status", "enabled", "connected"]),
        FieldSpec(label: "IPv6 地址", keys: ["address", "ip6addr", "ip"]),
        FieldSpec(label: "前缀", keys: ["prefix", "pd_prefix", "delegated_prefix"])])
    case "lan": return FriendlyView(title: title, key: key, fields: [
        FieldSpec(label: "管理地址", keys: ["ip", "ipaddr", "address", "gateway"]),
        FieldSpec(label: "子网掩码", keys: ["netmask", "mask"]),
        FieldSpec(label: "DHCP", keys: ["dhcp_enabled", "dhcp"], bool: true)])
    case "ddns": return FriendlyView(title: title, key: key, fields: [
        FieldSpec(label: "DDNS 状态", keys: ["status", "enabled", "running"]),
        FieldSpec(label: "域名", keys: ["domain", "hostname", "host"]),
        FieldSpec(label: "当前地址", keys: ["ip", "current_ip", "address"])], listTitle: "服务",
        itemKeys: ["domain", "hostname", "name", "service"], itemSubKeys: ["status", "ip", "provider"])
    case "upnp": return FriendlyView(title: title, key: key, fields: [
        FieldSpec(label: "UPnP", keys: ["enabled", "running"], bool: true)], listTitle: "已映射端口",
        itemKeys: ["description", "name", "external_port", "port"], itemSubKeys: ["internal_ip", "ip", "protocol"])
    case "qos": return FriendlyView(title: title, key: key, fields: [
        FieldSpec(label: "智能限速", keys: ["enabled", "running"], bool: true),
        FieldSpec(label: "下载带宽", keys: ["download_mbps", "down_mbps", "download"]),
        FieldSpec(label: "上传带宽", keys: ["upload_mbps", "up_mbps", "upload"]),
        FieldSpec(label: "模式", keys: ["mode", "profile", "algorithm"])])
    case "logs": return FriendlyView(title: title, key: key, fields: [], listTitle: "最近日志",
        itemKeys: ["message", "msg", "text", "line"], itemSubKeys: ["time", "timestamp", "level"])
    case "storage": return FriendlyView(title: title, key: key, fields: [], listTitle: "磁盘",
        itemKeys: ["name", "model", "device", "mount"], itemSubKeys: ["size", "used", "free", "fstype"])
    case "history": return FriendlyView(title: title, key: key, fields: [
        FieldSpec(label: "今日下载", keys: ["today_rx", "rx_today", "download_today"]),
        FieldSpec(label: "今日上传", keys: ["today_tx", "tx_today", "upload_today"]),
        FieldSpec(label: "本月下载", keys: ["month_rx", "rx_month"]),
        FieldSpec(label: "本月上传", keys: ["month_tx", "tx_month"])])
    default: return FriendlyView(title: title, key: key, fields: [
        FieldSpec(label: "状态", keys: ["status", "state", "enabled", "running"])])
    }
}
struct RoamingView: View {
    @EnvironmentObject var s: Store
    @State private var loaded = false
    @State private var enabled = true
    @State private var k = true
    @State private var v = true
    @State private var r = false
    @State private var profile = "balanced"
    @State private var rssi5 = -72.0
    @State private var rssi2 = -78.0
    @State private var saving = false
    @State private var msg = ""
    var d: JSONDict { s.extra["roaming"] ?? [:] }
    var body: some View {
        Form {
            Section {
                Toggle("无缝漫游", isOn: $enabled)
                Text("终端在子节点间移动时自动切换到信号更好的节点，不断线。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("漫游策略") {
                Picker("档位", selection: $profile) {
                    Text("保守稳定").tag("conservative")
                    Text("标准均衡（推荐）").tag("balanced")
                    Text("积极切频").tag("aggressive")
                }.onChange(of: profile) { p in
                    if p == "conservative" { rssi5 = -78; rssi2 = -82 }
                    if p == "balanced" { rssi5 = -72; rssi2 = -78 }
                    if p == "aggressive" { rssi5 = -66; rssi2 = -72 }
                }
                VStack(alignment: .leading) {
                    HStack { Text("5 GHz 切换门限"); Spacer(); Text("\(Int(rssi5)) dBm").foregroundStyle(.secondary) }
                    Slider(value: $rssi5, in: -90...(-50), step: 1)
                }
                VStack(alignment: .leading) {
                    HStack { Text("2.4 GHz 切换门限"); Spacer(); Text("\(Int(rssi2)) dBm").foregroundStyle(.secondary) }
                    Slider(value: $rssi2, in: -90...(-50), step: 1)
                }
                Text("信号低于门限时引导终端切换，数值越大切换越积极。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("漫游协议") {
                Toggle("802.11k 邻居报告", isOn: $k)
                Toggle("802.11v 引导切换", isOn: $v)
                Toggle("802.11r 快速漫游", isOn: $r)
            }
            Section {
                Button {
                    saving = true
                    Task {
                        await s.action("api/wireless/roaming", [
                            "enabled": enabled, "profile": profile,
                            "ieee80211k": k, "bss_transition": v, "ieee80211r": r,
                            "roam_rssi_5g": Int(rssi5), "roam_rssi_2g": Int(rssi2),
                            "roam_rssi_threshold": "\(Int(rssi5))"], ok: "漫游设置已保存")
                        msg = "已保存并生效"; saving = false
                    }
                } label: { HStack { if saving { ProgressView() }; Text(saving ? "保存中…" : "保存") } }
                .disabled(saving || !s.connected)
                if !msg.isEmpty { Text(msg).font(.caption).foregroundStyle(.green) }
            }
        }
        .scrollContentBackground(.hidden).background(AppBackground())
        .navigationTitle("漫游设置")
        .onAppear {
            if !loaded && !d.isEmpty {
                enabled = jbool(d, ["enabled"], def: true)
                k = jbool(d, ["ieee80211k"], def: true)
                v = jbool(d, ["bss_transition", "ieee80211v"], def: true)
                r = jbool(d, ["ieee80211r"])
                let p = jstr(d, ["profile"]); if !p.isEmpty { profile = p }
                let a = jnum(d, ["roam_rssi_5g", "roam_rssi_threshold"]); if a != 0 { rssi5 = a }
                let b = jnum(d, ["roam_rssi_2g"]); if b != 0 { rssi2 = b }
                loaded = true
            }
        }
    }
}

struct MenuRow: View {
    let icon: String; let title: String; let sub: String; let color: Color
    var body: some View {
        HStack(spacing: 12) {
            GradientIcon(icon: icon, colors: [color, color.opacity(0.6)], size: 38)
            VStack(alignment: .leading, spacing: 1) {
                Text(title).fontWeight(.medium)
                if !sub.isEmpty { Text(sub).font(.caption).foregroundStyle(.secondary) }
            }
        }.padding(.vertical, 2)
    }
}


// MARK: - Settings (ASUS-style: wireless / WAN / advanced / system)
struct SettingsView: View {
    @EnvironmentObject var s: Store
    @State private var confirmReboot = false
    @State private var confirmFactory = false
    var fwVersion: String {
        let v = jstr(s.sysInfo, ["version", "firmware_version", "current_version"])
        return v.isEmpty ? "--" : v
    }
    var body: some View {
        List {
            Section {
                HStack(spacing: 12) {
                    GradientIcon(icon: "wifi.router.fill", colors: [Theme.accent2, Theme.accent], size: 48)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("F7005MV3").fontWeight(.bold)
                        Text("固件 \(fwVersion) · 运行 \(fmtUptime(jnum(s.overview, ["uptime_sec", "uptime"])))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    BreathingDot(on: s.connected)
                }.padding(.vertical, 4)
            }
            Section("无线") {
                NavigationLink { friendly("SSID 设置", "ssids") } label: {
                    MenuRow(icon: "wifi", title: "无线网络", sub: "主 / 访客 / IoT", color: .cyan) }
                NavigationLink { RoamingView() } label: {
                    MenuRow(icon: "arrow.triangle.swap", title: "漫游设置", sub: "无缝漫游", color: .mint) }
            }
            Section("上网设置") {
                NavigationLink { friendly("WAN 接口", "wanif") } label: {
                    MenuRow(icon: "globe", title: "互联网连接", sub: "拨号状态 / 接口", color: .blue) }
                NavigationLink { friendly("IPv6", "ipv6") } label: {
                    MenuRow(icon: "6.circle", title: "IPv6", sub: "地址 / 前缀", color: .indigo) }
                NavigationLink { friendly("LAN 设置", "lan") } label: {
                    MenuRow(icon: "house.lodge", title: "局域网 LAN", sub: "网段 / 网关", color: .teal) } label: {
                    MenuRow(icon: "text.book.closed", title: "DNS", sub: "解析设置", color: .purple) }
            }
            Section("高级设置") {
                NavigationLink { NATView() } label: {
                    MenuRow(icon: "arrow.left.arrow.right", title: "端口转发",
                            sub: "\((s.nat["redirects"] as? [JSONDict])?.count ?? 0) 条规则", color: .orange) }
                NavigationLink { friendly("DDNS", "ddns") } label: {
                    MenuRow(icon: "link", title: "DDNS", sub: "动态域名", color: .green) }
                NavigationLink { friendly("UPnP", "upnp") } label: {
                    MenuRow(icon: "bolt.horizontal", title: "UPnP", sub: "自动端口映射", color: .yellow) } label: {
                    MenuRow(icon: "shield", title: "VPN", sub: "隧道状态", color: .blue) }
                NavigationLink { friendly("QoS", "qos") } label: {
                    MenuRow(icon: "speedometer", title: "QoS / SQM", sub: "智能限速", color: .pink) } label: {
                    MenuRow(icon: "point.3.connected.trianglepath.dotted", title: "连接跟踪", sub: "活跃连接", color: .cyan) }
                if !s.guardCfg.isEmpty {
                    Toggle(isOn: Binding(get: { jbool(s.guardCfg, ["enabled"]) },
                                         set: { v in Task { await s.setGuard(enabled: v) } })) {
                        MenuRow(icon: "shield.lefthalf.filled", title: "公网 IP 守护",
                                sub: "非公网自动重拨 · 已重拨 \(Int(jnum(s.guardCfg, ["total_redials"]))) 次", color: .green)
                    }
                }
                HStack {
                    MenuRow(icon: "flame", title: "硬件流卸载", sub: "NPU 加速", color: .orange)
                    Spacer()
                    Pill(text: jbool(s.firewall, ["flow_offloading_hw"]) ? "开" : "关",
                         color: jbool(s.firewall, ["flow_offloading_hw"]) ? .green : .gray)
                }
            }
            Section("系统") { label: {
                    MenuRow(icon: "list.bullet.rectangle", title: "进程", sub: "运行中服务进程", color: .gray) } label: {
                    MenuRow(icon: "doc.text", title: "系统日志", sub: "运行日志", color: .teal) } label: {
                    MenuRow(icon: "externaldrive", title: "存储 / USB", sub: "磁盘挂载", color: .brown) } label: {
                    MenuRow(icon: "clock.arrow.circlepath", title: "定时任务 / 定时重启", sub: "计划任务", color: .pink) }
                NavigationLink { PlaceholderView(title: "固件升级", icon: "arrow.down.circle",
                    text: "定制版暂无在线 OTA 源，下一版固件补版本清单。当前固件 \(fwVersion)，升级请在路由器后台上传 sysupgrade 包。") } label: {
                    MenuRow(icon: "arrow.down.circle", title: "固件升级", sub: "当前 \(fwVersion)", color: .green) }
            }
            Section("连接与账号") {
                NavigationLink { SystemView() } label: {
                    MenuRow(icon: "person.crop.circle", title: "连接设置", sub: "地址 / 登录 / 公网守护", color: .blue) }
            }
            Section {
                Button("重启路由器", role: .destructive) { confirmReboot = true }.disabled(!s.connected)
                Button("恢复出厂设置", role: .destructive) { confirmFactory = true }.disabled(!s.connected)
            }
            Section {
                Text("F7005Manager v5.1 · 远程优先 Tailscale / VPN 或 HTTPS 反代")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .scrollContentBackground(.hidden).background(AppBackground())
        .navigationTitle("设置")
        .refreshable { await s.refreshAll() }
        .confirmationDialog("确定重启路由器？", isPresented: $confirmReboot) {
            Button("重启", role: .destructive) { Task { await s.reboot() } }
            Button("取消", role: .cancel) {}
        }
        .confirmationDialog("恢复出厂将清除全部配置，确定？", isPresented: $confirmFactory) {
            Button("恢复出厂", role: .destructive) {
                Task { await s.action("api/system/factory-reset", [:], ok: "已发起恢复出厂") } }
            Button("取消", role: .cancel) {}
        }
    }
}

// MARK: - Root
struct ContentView: View {
    @StateObject private var store = Store()
    var body: some View {
        TabView {
            NavigationStack { HomeView() }
                .tabItem { Label("首页", systemImage: "house.fill") }
            NavigationStack { DevicesView() }
                .tabItem { Label("设备", systemImage: "iphone.gen3") }
            NavigationStack { MeshView() }
                .tabItem { Label("Mesh", systemImage: "antenna.radiowaves.left.and.right") }
            NavigationStack { SettingsView() }
                .tabItem { Label("设置", systemImage: "gearshape.fill") }
        }
        .tint(Theme.accent)
        .environmentObject(store)
        .task {
            if !store.password.isEmpty { await store.connect() }
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                if store.connected { await store.refreshAll() }
            }
        }
    }
}
@main
struct F7005ManagerApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}
