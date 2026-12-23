import SwiftUI
import Security

// MARK: - Keychain
enum Keychain {
    static func save(_ value: String, key: String) {
        let data = Data(value.utf8)
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrAccount as String: key]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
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
    for k in keys { if let v = d[k] as? Bool { return v } }
    return def
}
func jnum(_ d: JSONDict, _ keys: [String]) -> Double {
    for k in keys { if let v = d[k] as? NSNumber { return v.doubleValue } }
    return 0
}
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
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    private func request(_ method: String, _ path: String, body: JSONDict? = nil) async throws -> (JSONDict, HTTPURLResponse) {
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
        return (obj, http)
    }

    func health() async -> Bool {
        (try? await request("GET", "api/healthz")) != nil
    }
    func login(user: String, pass: String) async throws {
        let (obj, _) = try await request("POST", "api/auth/login",
                                         body: ["username": user, "password": pass])
        csrf = jstr(obj, ["csrf_token"])
    }
    func get(_ path: String) async throws -> JSONDict { try await request("GET", path).0 }
    @discardableResult
    func post(_ path: String, _ body: JSONDict) async throws -> JSONDict {
        try await request("POST", path, body: body).0
    }
}

// MARK: - Store
@MainActor
final class Store: ObservableObject {
    @Published var lanURL = UserDefaults.standard.string(forKey: "lanURL") ?? "http://192.168.31.1"
    @Published var remoteURL = UserDefaults.standard.string(forKey: "remoteURL") ?? ""
    @Published var mode = UserDefaults.standard.string(forKey: "mode") ?? "auto" // auto/lan/remote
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
        saveSettings()
        busy = true; error = ""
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
                if await !api.health() { continue }
            }
            do {
                try await api.login(user: username, pass: password)
                activeBase = u.absoluteString
                connected = true
                await refreshAll()
                return
            } catch {
                self.error = error.localizedDescription
            }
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
        overview = await ov ?? overview
        nat = await nt ?? nat
        firewall = await fw ?? firewall
        if let c = await cl {
            clients = (c["clients"] as? [JSONDict]) ?? findArrays(c).first ?? clients
        }
        mesh = await ms ?? mesh
    }

    func toggleNAT(_ r: JSONDict, enabled: Bool) async {
        do {
            _ = try await api.post("api/security/nat", [
                "action": "edit", "id": jstr(r, ["id", "name"]),
                "old_name": jstr(r, ["name", "id"]), "name": jstr(r, ["name", "id"]),
                "src": jstr(r, ["src"]).isEmpty ? "wan" : jstr(r, ["src"]),
                "dest": jstr(r, ["dest"]).isEmpty ? "lan" : jstr(r, ["dest"]),
                "proto": jstr(r, ["proto"]).isEmpty ? "tcp" : jstr(r, ["proto"]),
                "src_dport": jstr(r, ["src_dport"]), "dest_ip": jstr(r, ["dest_ip"]),
                "dest_port": jstr(r, ["dest_port", "src_dport"]), "enabled": enabled])
            nat = (try? await api.get("api/security/nat")) ?? nat
        } catch { self.error = error.localizedDescription }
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

    func reboot() async {
        do { _ = try await api.post("api/system/reboot", [:]) }
        catch { self.error = error.localizedDescription }
    }
}

// MARK: - Views
struct Row: View {
    let k: String; let v: String
    var body: some View {
        HStack { Text(k).foregroundStyle(.secondary); Spacer(); Text(v).fontWeight(.medium) }
    }
}

struct OverviewView: View {
    @EnvironmentObject var s: Store
    var body: some View {
        List {
            Section("状态") {
                Row(k: "连接", v: s.connected ? "已连接" : "未连接")
                Row(k: "地址", v: s.activeBase)
                Row(k: "WAN IP", v: jstr(s.nat, ["wan_ip"]).isEmpty ? "--" : jstr(s.nat, ["wan_ip"]))
                Row(k: "WAN 类型", v: ["public": "公网", "cgnat": "运营商大内网", "private": "内网（双层 NAT）", "unknown": "未知"][jstr(s.nat, ["wan_kind"])] ?? "--")
                Row(k: "终端", v: "\(s.clients.filter { jbool($0, ["online"], def: true) }.count) 在线 / \(s.clients.count)")
                Row(k: "硬件流卸载", v: jbool(s.firewall, ["flow_offloading_hw"]) ? "开" : "关")
                Row(k: "软件流卸载", v: jbool(s.firewall, ["flow_offloading"]) ? "开" : "关")
            }
            if let npu = s.overview["npu_live"] as? JSONDict, !npu.isEmpty {
                Section("NPU") {
                    ForEach(Array(npu.keys).sorted(), id: \.self) { k in
                        Row(k: k, v: "\(npu[k] ?? "")")
                    }
                }
            }
            if let mem = s.overview["memory"] as? JSONDict {
                Section("内存") {
                    ForEach(Array(mem.keys).sorted(), id: \.self) { k in
                        Row(k: k, v: "\(mem[k] ?? "")")
                    }
                }
            }
        }
        .navigationTitle("总览")
        .refreshable { await s.refreshAll() }
    }
}

struct ClientsView: View {
    @EnvironmentObject var s: Store
    var body: some View {
        List(s.clients.indices, id: \.self) { i in
            let c = s.clients[i]
            VStack(alignment: .leading, spacing: 2) {
                Text(jstr(c, ["hostname", "name", "dhcp_hostname"]).isEmpty ? jstr(c, ["ip"]) : jstr(c, ["hostname", "name", "dhcp_hostname"]))
                    .fontWeight(.medium)
                Text("\(jstr(c, ["ip"])) · \(jstr(c, ["access_type", "interface"])) · \(jbool(c, ["online"], def: true) ? "在线" : "离线")")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .navigationTitle("终端")
        .refreshable { await s.refreshAll() }
    }
}

struct MeshView: View {
    @EnvironmentObject var s: Store
    @State private var msg = ""
    var nodes: [JSONDict] {
        let arrays = findArrays(s.mesh)
        return arrays.max(by: { $0.count < $1.count }) ?? []
    }
    var body: some View {
        List {
            if !msg.isEmpty { Text(msg).font(.caption) }
            ForEach(nodes.indices, id: \.self) { i in
                let n = nodes[i]
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(jstr(n, ["name", "hostname", "model", "room"]).isEmpty ? jstr(n, ["ip", "host"]) : jstr(n, ["name", "hostname", "model", "room"]))
                            .fontWeight(.medium)
                        Text("\(jstr(n, ["ip", "host"])) · \(jstr(n, ["status", "state", "role"]))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("纳管") { Task { msg = await s.adopt(n) } }
                        .buttonStyle(.bordered)
                }
            }
        }
        .navigationTitle("Mesh")
        .refreshable { await s.refreshAll() }
    }
}

struct NATView: View {
    @EnvironmentObject var s: Store
    var rules: [JSONDict] { (s.nat["redirects"] as? [JSONDict]) ?? [] }
    var body: some View {
        List {
            if !jstr(s.nat, ["wan_ip"]).isEmpty {
                Row(k: "WAN", v: "\(jstr(s.nat, ["wan_ip"]))（\(jstr(s.nat, ["wan_kind"]))）")
            }
            ForEach(rules.indices, id: \.self) { i in
                let r = rules[i]
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(jstr(r, ["name", "id"])).fontWeight(.medium)
                        Text("\(jstr(r, ["proto"]).uppercased()) \(jstr(r, ["src_dport"])) → \(jstr(r, ["dest_ip"])):\(jstr(r, ["dest_port", "src_dport"]))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { jbool(r, ["enabled"], def: true) },
                        set: { v in Task { await s.toggleNAT(r, enabled: v) } }))
                        .labelsHidden()
                }
            }
        }
        .navigationTitle("端口转发")
        .refreshable { await s.refreshAll() }
    }
}

struct SettingsView: View {
    @EnvironmentObject var s: Store
    @State private var pass = ""
    @State private var confirmReboot = false
    var body: some View {
        Form {
            Section("服务器") {
                TextField("局域网地址", text: $s.lanURL)
                    .autocapitalization(.none).keyboardType(.URL)
                TextField("远程地址（HTTPS/VPN）", text: $s.remoteURL)
                    .autocapitalization(.none).keyboardType(.URL)
                Picker("连接方式", selection: $s.mode) {
                    Text("自动").tag("auto"); Text("局域网").tag("lan"); Text("远程").tag("remote")
                }
                Toggle("允许自签证书（有风险）", isOn: $s.allowSelfSigned)
            }
            Section("登录") {
                TextField("用户名", text: $s.username).autocapitalization(.none)
                SecureField("密码", text: $pass)
                Button(s.busy ? "连接中…" : "连接") {
                    if !pass.isEmpty { s.password = pass }
                    Task { await s.connect() }
                }.disabled(s.busy)
                if !s.error.isEmpty { Text(s.error).foregroundStyle(.red).font(.caption) }
                Text(s.connected ? "已连接 \(s.activeBase)" : "未连接").font(.caption)
            }
            Section("系统") {
                Button("重启路由器", role: .destructive) { confirmReboot = true }
                    .disabled(!s.connected)
            }
            Section {
                Text("远程管理优先用 Tailscale/VPN 或 HTTPS 反代，不要把后台 HTTP 直接暴露到公网。密码只存本机钥匙串。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .navigationTitle("设置")
        .confirmationDialog("确定重启路由器？", isPresented: $confirmReboot) {
            Button("重启", role: .destructive) { Task { await s.reboot() } }
            Button("取消", role: .cancel) {}
        }
    }
}

struct ContentView: View {
    @StateObject private var store = Store()
    var body: some View {
        TabView {
            NavigationStack { OverviewView() }
                .tabItem { Label("总览", systemImage: "gauge") }
            NavigationStack { ClientsView() }
                .tabItem { Label("终端", systemImage: "iphone") }
            NavigationStack { MeshView() }
                .tabItem { Label("Mesh", systemImage: "antenna.radiowaves.left.and.right") }
            NavigationStack { NATView() }
                .tabItem { Label("转发", systemImage: "arrow.left.arrow.right") }
            NavigationStack { SettingsView() }
                .tabItem { Label("设置", systemImage: "gearshape") }
        }
        .environmentObject(store)
        .task { if !store.password.isEmpty { await store.connect() } }
    }
}

@main
struct F7005ManagerApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}
