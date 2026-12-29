import SwiftUI
import CryptoKit
import SafariServices

struct CloudDevice: Identifiable { let id: String, name: String, token: String }
struct WebPage: Identifiable { let id = UUID(); let url: URL }

struct SafariView: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> SFSafariViewController { SFSafariViewController(url: url) }
    func updateUIViewController(_ c: SFSafariViewController, context: Context) {}
}

@MainActor
final class Cloud: ObservableObject {
    @Published var message = ""
    @Published var devices: [CloudDevice] = []
    @Published var page: WebPage?
    @Published var qr: URL?
    @Published var busy = false

    private let session = URLSession(configuration: .ephemeral)
    private let agent = String((0..<18).map { _ in "abcdefghijklmnopqrstuvwxyz".randomElement()! })
        + "-ABCDEABCDEABC APP/com.xiaomi.mihome APPV/10.5.201"

    private func encode(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn:
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"))!
    }
    private func query(_ p: [(String, String)]) -> String {
        p.map { "\($0.0)=\(encode($0.1))" }.joined(separator: "&")
    }
    private func json(_ d: Data) throws -> [String: Any] {
        let text = String(decoding: d, as: UTF8.self).replacingOccurrences(of: "&&&START&&&", with: "")
        guard let j = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
        else { throw Fail("Xiaomi trả về dữ liệu lạ") }
        return j
    }
    private func get(_ url: String, timeout: Double = 30) async throws -> Data {
        guard let u = URL(string: url) else { throw Fail("Địa chỉ không hợp lệ") }
        var r = URLRequest(url: u, timeoutInterval: timeout)
        r.setValue(agent, forHTTPHeaderField: "User-Agent")
        return try await session.data(for: r).0
    }

    func login(region: String) async {
        busy = true
        devices = []
        defer { busy = false; page = nil; qr = nil }
        do {
            message = "Đang tạo phiên đăng nhập…"
            let start = try json(try await get("https://account.xiaomi.com/longPolling/loginUrl?" + query([
                ("_qrsize", "480"), ("qs", "%3Fsid%3Dxiaomiio%26_json%3Dtrue"),
                ("callback", "https://sts.api.io.mi.com/sts"), ("_hasLogo", "false"),
                ("sid", "xiaomiio"), ("serviceParam", ""), ("_locale", "vi_VN"),
                ("_dc", "\(Int(Date().timeIntervalSince1970 * 1000))")])))
            guard let lp = start["lp"] as? String, let link = start["loginUrl"] as? String,
                  let url = URL(string: link) else { throw Fail("Không lấy được link đăng nhập") }
            qr = (start["qr"] as? String).flatMap { URL(string: $0) }
            page = WebPage(url: url)
            message = "Đăng nhập trong trang vừa mở, hoặc quét QR bằng máy khác"

            let deadline = Date().addingTimeInterval(300)
            var result: [String: Any]?
            while result == nil {
                guard Date() < deadline else { throw Fail("Hết thời gian đăng nhập") }
                if let d = try? await get(lp, timeout: 60), let j = try? json(d), j["ssecurity"] != nil { result = j }
                else { try await Task.sleep(nanoseconds: 1_000_000_000) }
            }
            page = nil
            guard let r = result, let ssecurity = r["ssecurity"] as? String, let user = r["userId"],
                  let location = r["location"] as? String else { throw Fail("Thiếu thông tin đăng nhập") }
            _ = try await get(location)
            guard let token = session.configuration.httpCookieStorage?.cookies?
                .first(where: { $0.name == "serviceToken" })?.value else { throw Fail("Không lấy được serviceToken") }

            message = "Đang tìm sạc…"
            for reg in [region] + ["cn", "sg", "de", "us", "ru", "tw", "i2"].filter({ $0 != region }) {
                devices = (try? await list(reg, "\(user)", token, ssecurity)) ?? []
                if !devices.isEmpty { break }
            }
            message = devices.isEmpty ? "Không thấy sạc CUKTECH trong tài khoản" : "Chọn sạc để lấy token"
        } catch {
            message = error.localizedDescription
        }
    }

    private func rc4(_ key: Bytes, _ data: Bytes) -> Bytes {
        var s = Bytes(0...255), j = 0
        for i in 0..<256 {
            j = (j + Int(s[i]) + Int(key[i % key.count])) & 255
            s.swapAt(i, j)
        }
        var i = 0
        j = 0
        func step() -> UInt8 {
            i = (i + 1) & 255
            j = (j + Int(s[i])) & 255
            s.swapAt(i, j)
            return s[(Int(s[i]) + Int(s[j])) & 255]
        }
        for _ in 0..<1024 { _ = step() }
        return data.map { $0 ^ step() }
    }

    private func list(_ region: String, _ user: String, _ token: String, _ ssecurity: String) async throws -> [CloudDevice] {
        let host = region == "cn" ? "api.io.mi.com" : "\(region).api.io.mi.com"
        var nonceBytes = (0..<8).map { _ in UInt8.random(in: 0...255) }
        let minutes = UInt32(Date().timeIntervalSince1970 / 60)
        nonceBytes += [24, 16, 8, 0].map { UInt8(minutes >> $0 & 255) }
        let nonce = Data(nonceBytes).base64EncodedString()
        guard let secret = Data(base64Encoded: ssecurity) else { throw Fail("ssecurity lỗi") }
        let signed = Data(SHA256.hash(data: secret + Data(nonceBytes)))
        let key = Bytes(signed)

        func sign(_ p: [(String, String)]) -> String {
            let parts = ["POST", "/home/device_list"] + p.map { "\($0.0)=\($0.1)" } + [signed.base64EncodedString()]
            return Data(Insecure.SHA1.hash(data: Data(parts.joined(separator: "&").utf8))).base64EncodedString()
        }
        var params = [("data", "{\"getVirtualModel\":false,\"getHuamiDevices\":0}")]
        params.append(("rc4_hash__", sign(params)))
        params = params.map { ($0.0, Data(rc4(key, Bytes($0.1.utf8))).base64EncodedString()) }
        params.append(("signature", sign(params)))
        params += [("ssecurity", ssecurity), ("_nonce", nonce)]

        var r = URLRequest(url: URL(string: "https://\(host)/app/home/device_list?" + query(params))!)
        r.httpMethod = "POST"
        r.httpShouldHandleCookies = false
        for (k, v) in ["User-Agent": agent, "Content-Type": "application/x-www-form-urlencoded",
                       "x-xiaomi-protocal-flag-cli": "PROTOCAL-HTTP2", "MIOT-ENCRYPT-ALGORITHM": "ENCRYPT-RC4",
                       "Accept-Encoding": "identity",
                       "Cookie": "userId=\(user); yetAnotherServiceToken=\(token); serviceToken=\(token); locale=en_GB; timezone=GMT+08:00; is_daylight=0; dst_offset=0; channel=MI_APP_STORE"] {
            r.setValue(v, forHTTPHeaderField: k)
        }
        let body = try await session.data(for: r).0
        guard let sealed = Data(base64Encoded: String(decoding: body, as: UTF8.self)) else { throw Fail("Lỗi máy chủ") }
        let res = try json(Data(rc4(key, Bytes(sealed))))
        let items = (res["result"] as? [String: Any])?["list"] as? [[String: Any]] ?? []
        return items.compactMap { d in
            let model = d["model"] as? String ?? "", name = d["name"] as? String ?? ""
            guard model.contains("njcuk") || name.lowercased().contains("cuktech"),
                  let did = d["did"] as? String, let t = d["token"] as? String, !t.isEmpty else { return nil }
            return CloudDevice(id: did, name: name, token: t)
        }
    }
}

struct CloudSection: View {
    @Binding var token: String
    @StateObject private var cloud = Cloud()
    @AppStorage("region") private var region = "cn"

    var body: some View {
        Section("Tài khoản Xiaomi") {
            Picker("Khu vực", selection: $region) {
                ForEach(["cn", "sg", "de", "us", "ru", "tw", "i2"], id: \.self) { Text($0.uppercased()) }
            }
            Button("Đăng nhập và lấy token") { Task { await cloud.login(region: region) } }
                .disabled(cloud.busy)
            if !cloud.message.isEmpty { Text(cloud.message).font(.caption) }
            if let qr = cloud.qr {
                AsyncImage(url: qr) { $0.resizable().scaledToFit() } placeholder: { ProgressView() }
                    .frame(maxHeight: 220)
            }
            ForEach(cloud.devices) { d in
                Button(d.token == token ? "✓ \(d.name)" : d.name) { token = d.token }
            }
        }
        .sheet(item: $cloud.page) { SafariView(url: $0.url) }
    }
}
