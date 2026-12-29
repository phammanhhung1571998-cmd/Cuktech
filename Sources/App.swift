import SwiftUI
import CoreBluetooth
import CryptoKit
import CommonCrypto

@main
struct CuktechApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

typealias Bytes = [UInt8]
struct Fail: LocalizedError { let errorDescription: String?; init(_ s: String) { errorDescription = s } }

// AES-128-CCM, nonce 12 byte, tag 4 byte
enum CCM {
    static func block(_ key: Bytes, _ input: Bytes) -> Bytes {
        var out = Bytes(repeating: 0, count: 16)
        var n = 0
        CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                key, 16, nil, input, 16, &out, 16, &n)
        return out
    }
    static func ctr(_ key: Bytes, _ nonce: Bytes, _ data: Bytes) -> Bytes {
        var out = data
        for i in data.indices {
            let c = i / 16 + 1
            if i % 16 == 0 {
                let s = block(key, [2] + nonce + [UInt8(c >> 16 & 255), UInt8(c >> 8 & 255), UInt8(c & 255)])
                for j in i..<min(i + 16, data.count) { out[j] ^= s[j - i] }
            }
        }
        return out
    }
    static func tag(_ key: Bytes, _ nonce: Bytes, _ plain: Bytes) -> Bytes {
        let n = plain.count
        var x = block(key, [0x0A] + nonce + [UInt8(n >> 16 & 255), UInt8(n >> 8 & 255), UInt8(n & 255)])
        for start in stride(from: 0, to: n, by: 16) {
            for j in start..<min(start + 16, n) { x[j - start] ^= plain[j] }
            x = block(key, x)
        }
        let s0 = block(key, [2] + nonce + [0, 0, 0])
        return (0..<4).map { x[$0] ^ s0[$0] }
    }
}

struct Port: Identifiable {
    let id: Int
    var volt = 0.0, amp = 0.0
    var on = true
    var name: String { ["C1", "C2", "C3", "A"][id] }
}

@MainActor
final class Charger: NSObject, ObservableObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    @Published var status = "Chưa kết nối"
    @Published var devices: [CBPeripheral] = []
    @Published var ports = (0..<4).map { Port(id: $0) }
    @Published var ready = false

    private var central: CBCentralManager!
    private var device: CBPeripheral?
    private var chars: [String: CBCharacteristic] = [:]
    private var inbox: [String: [Bytes]] = [:]
    private var notifying = 0
    private var session: Task<Void, Never>?
    private var keys: (dev: Bytes, app: Bytes, devIv: Bytes, appIv: Bytes) = ([], [], [], [])
    private var sendCount: UInt32 = 0, recvHi: UInt32 = 0, recvLo: UInt32 = 0
    private var tid = 0, version = 2
    private var pendingMask: UInt8?

    override init() {
        super.init()
        central = CBCentralManager(delegate: self, queue: .main)
    }

    func scan() {
        guard central.state == .poweredOn else { status = "Hãy bật Bluetooth"; return }
        stop()
        devices = []
        central.scanForPeripherals(withServices: nil)
        status = "Đang quét…"
    }

    func stop() {
        session?.cancel()
        ready = false
        pendingMask = nil
        if let d = device { central.cancelPeripheralConnection(d) }
        device = nil
    }

    func connect(_ p: CBPeripheral, token: String) {
        let hex = Array(token.filter { $0.isHexDigit })
        guard hex.count == 24 || hex.count == 32 else { status = "Token phải gồm 24 hoặc 32 ký tự hex"; return }
        let key = stride(from: 0, to: hex.count, by: 2).map { UInt8(String(hex[$0...$0 + 1]), radix: 16)! }
        stop()
        central.stopScan()
        device = p
        chars = [:]
        inbox = [:]
        notifying = 0
        sendCount = 0; recvHi = 0; recvLo = 0; tid = 0; version = 2
        p.delegate = self
        status = "Đang kết nối…"
        central.connect(p)
        session = Task {
            do { try await run(key) }
            catch is CancellationError {}
            catch {
                status = error.localizedDescription
                ready = false
                central.cancelPeripheralConnection(p)
            }
        }
    }

    func toggle(_ i: Int) {
        var mask: UInt8 = 0
        for p in ports where (p.id == i ? !p.on : p.on) { mask |= 1 << p.id }
        pendingMask = mask
    }

    private func wait(_ what: String, _ cond: () -> Bool) async throws {
        for _ in 0..<400 {
            if cond() { return }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        throw Fail("Quá thời gian chờ: \(what)")
    }

    private func next(_ c: String) async throws -> Bytes {
        try await wait("phản hồi \(c)") { !(inbox[c] ?? []).isEmpty }
        return inbox[c]!.removeFirst()
    }

    private func write(_ c: String, _ b: Bytes) async throws {
        guard let ch = chars[c], let d = device, d.state == .connected else { throw Fail("Mất kết nối") }
        d.writeValue(Data(b), for: ch, type: .withoutResponse)
        try await Task.sleep(nanoseconds: 30_000_000)
    }

    private func expectAck(_ c: String, _ code: UInt8) async throws {
        while true {
            let p = try await next(c)
            if p.count >= 4, p[0] == 0, p[1] == 0, p[2] == 1, p[3] == code { return }
        }
    }

    private func send(_ c: String, _ type: UInt8, _ data: Bytes) async throws {
        let count = (data.count + 17) / 18
        try await write(c, [0, 0, 0, type, UInt8(count), 0])
        try await expectAck(c, 1)
        for i in 0..<count {
            try await write(c, [UInt8(i + 1), 0] + data[i * 18..<min(i * 18 + 18, data.count)])
        }
        try await expectAck(c, 0)
    }

    private func receive(_ c: String) async throws -> (type: UInt8, data: Bytes) {
        var p = try await next(c)
        while !(p.count >= 4 && p[0] == 0 && p[1] == 0 && (p[2] == 0 || p[2] == 2)) { p = try await next(c) }
        if p[2] == 2 {
            try await write(c, [0, 0, 3, 0])
            return (p[3], Bytes(p.dropFirst(4)))
        }
        guard p.count >= 6 else { throw Fail("Gói mở đầu lỗi") }
        let type = p[3], count = Int(p[4]) | Int(p[5]) << 8
        try await write(c, [0, 0, 1, 1])
        var parts: [Int: Bytes] = [:]
        while parts.count < count {
            let f = try await next(c)
            if f.count > 2 { parts[Int(f[0]) | Int(f[1]) << 8] = Bytes(f.dropFirst(2)) }
        }
        try await write(c, [0, 0, 1, 0])
        return (type, parts.keys.sorted().flatMap { parts[$0]! })
    }

    private func login(_ token: Bytes) async throws {
        let mine = (0..<16).map { _ in UInt8.random(in: 0...255) }
        try await write("0010", [0x24, 0, 0, 0])
        try await send("0019", 0x0B, mine)
        let theirs = try await receive("0019").data
        let confirm = try await receive("0019").data
        let okm = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: token), salt: mine + theirs,
                                         info: Data("mible-login-info".utf8), outputByteCount: 64)
            .withUnsafeBytes { Bytes($0) }
        keys = (Bytes(okm[0..<16]), Bytes(okm[16..<32]), Bytes(okm[32..<36]), Bytes(okm[36..<40]))
        func mac(_ k: Bytes, _ d: Bytes) -> Bytes { Bytes(HMAC<SHA256>.authenticationCode(for: d, using: SymmetricKey(data: k))) }
        guard mac(keys.dev, theirs + mine) == confirm else { throw Fail("Sai token") }
        try await send("0019", 0x0A, mac(keys.app, mine + theirs))
        let r = try await next("0010")
        guard r.first == 0x21 else { throw Fail("Sạc từ chối đăng nhập") }
    }

    private func nonce(_ iv: Bytes, _ n: UInt32) -> Bytes {
        iv + [0, 0, 0, 0] + (0..<4).map { UInt8(n >> (8 * $0) & 255) }
    }

    private func frame(_ opcode: UInt8, _ body: Bytes) -> Bytes {
        tid = tid % 65534 + 1
        let h = version << 12 | (body.count + 5)
        return [UInt8(h & 255), UInt8(h >> 8), UInt8(tid & 255), UInt8(tid >> 8), opcode] + body
    }

    private func request(_ opcode: UInt8, _ body: Bytes) async throws {
        let plain = frame(opcode, body)
        let n = sendCount
        sendCount += 1
        let sealed = CCM.ctr(keys.app, nonce(keys.appIv, n), plain) + CCM.tag(keys.app, nonce(keys.appIv, n), plain)
        try await send("001A", 0, [UInt8(n & 255), UInt8(n >> 8 & 255)] + sealed)
        while true {
            let d = try await receive("001B").data
            guard d.count > 6 else { continue }
            let lo = UInt32(d[0]) | UInt32(d[1]) << 8
            if lo < recvLo && recvLo - lo > 32768 { recvHi += 1 }
            recvLo = lo
            let iv = nonce(keys.devIv, recvHi << 16 | lo)
            let text = CCM.ctr(keys.dev, iv, Bytes(d[2..<d.count - 4]))
            guard CCM.tag(keys.dev, iv, text) == Bytes(d.suffix(4)), text.count >= 5 else { throw Fail("Giải mã thất bại") }
            apply(text)
            if Int(text[2]) | Int(text[3]) << 8 == tid || text[4] == 240 { version = Int(text[1] >> 4); return }
        }
    }

    // opcode 3 = trả lời đọc (có mã trạng thái), 4 = sạc tự báo thay đổi
    private func apply(_ f: Bytes) {
        guard f[4] == 3 || f[4] == 4, f.count > 6 else { return }
        var i = 6
        while i + (f[4] == 3 ? 7 : 5) <= f.count {
            let siid = f[i], piid = Int(f[i + 1]) | Int(f[i + 2]) << 8
            i += 3
            if f[4] == 3 {
                let code = Int(f[i]) | Int(f[i + 1]) << 8
                i += 2
                if code != 0 { continue }
            }
            let len = Int(f[i]) | Int(f[i + 1] & 0x0F) << 8
            i += 2
            guard i + len <= f.count else { return }
            let v = f[i..<i + len].reversed().reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
            i += len
            guard siid == 2 else { continue }
            if (1...4).contains(piid) {
                ports[piid - 1].volt = Double(v >> 24 & 255) / 10
                ports[piid - 1].amp = Double(v >> 16 & 255) / 10
            } else if piid == 16 {
                for k in 0..<4 { ports[k].on = v >> k & 1 == 1 }
            }
        }
    }

    private func run(_ token: Bytes) async throws {
        try await wait("kết nối") { notifying >= 4 }
        status = "Đang đăng nhập…"
        try await login(token)
        status = "Đang đồng bộ…"
        try await request(240, [])
        let read: Bytes = [5] + [1, 2, 3, 4, 16].flatMap { [2, UInt8($0), 0] }
        while !Task.isCancelled {
            if let m = pendingMask {
                pendingMask = nil
                // siid 2, piid 16, kiểu UINT8 dài 1
                try await request(0, [1, 2, 16, 0, 1, 0x10, m])
            }
            try await request(2, read)
            ready = true
            status = "Đã kết nối"
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
    }

    func centralManagerDidUpdateState(_ c: CBCentralManager) {
        if c.state == .poweredOn { scan() }
    }
    func centralManager(_ c: CBCentralManager, didDiscover p: CBPeripheral,
                        advertisementData ad: [String: Any], rssi: NSNumber) {
        if p.name?.hasPrefix("njcuk") == true && !devices.contains(p) { devices.append(p) }
    }
    func centralManager(_ c: CBCentralManager, didConnect p: CBPeripheral) {
        p.discoverServices([CBUUID(string: "FE95")])
    }
    func centralManager(_ c: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error: Error?) {
        guard p == device else { return }
        session?.cancel()
        ready = false
        status = "Đã ngắt kết nối"
    }
    func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
        p.services?.forEach { p.discoverCharacteristics(nil, for: $0) }
    }
    func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error: Error?) {
        for ch in s.characteristics ?? [] where ["0010", "0019", "001A", "001B"].contains(ch.uuid.uuidString) {
            chars[ch.uuid.uuidString] = ch
            p.setNotifyValue(true, for: ch)
        }
    }
    func peripheral(_ p: CBPeripheral, didUpdateNotificationStateFor ch: CBCharacteristic, error: Error?) {
        if error == nil { notifying += 1 }
    }
    func peripheral(_ p: CBPeripheral, didUpdateValueFor ch: CBCharacteristic, error: Error?) {
        if let v = ch.value { inbox[ch.uuid.uuidString, default: []].append(Bytes(v)) }
    }
}

struct ContentView: View {
    @StateObject private var charger = Charger()
    @AppStorage("token") private var token = ""

    var body: some View {
        NavigationStack {
            List {
                CloudSection(token: $token)
                Section("BLE Token") {
                    SecureField("24 ký tự hex", text: $token)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section(charger.status) {
                    ForEach(charger.devices, id: \.identifier) { p in
                        Button("Kết nối \(p.name ?? "sạc")") { charger.connect(p, token: token) }
                    }
                }
                if charger.ready {
                    Section(String(format: "Tổng %.1f W", charger.ports.reduce(0) { $0 + $1.volt * $1.amp })) {
                        ForEach(charger.ports) { p in
                            Toggle(isOn: Binding(get: { p.on }, set: { _ in charger.toggle(p.id) })) {
                                VStack(alignment: .leading) {
                                    Text("\(p.name): \(p.volt * p.amp, specifier: "%.1f") W").font(.headline)
                                    Text("\(p.volt, specifier: "%.1f") V · \(p.amp, specifier: "%.1f") A").font(.caption)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Cuktech")
            .toolbar { Button("Quét") { charger.scan() } }
        }
    }
}
