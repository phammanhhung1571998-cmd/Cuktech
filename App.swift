import SwiftUI
import CoreBluetooth

@main
struct CuktechApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

final class BLE: NSObject, ObservableObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    @Published var devices: [CBPeripheral] = []
    @Published var xiaomi: Set<UUID> = []
    @Published var log: [String] = []
    private var central: CBCentralManager!

    override init() {
        super.init()
        central = CBCentralManager(delegate: self, queue: .main)
    }

    func scan() {
        guard central.state == .poweredOn else { add("Hãy bật Bluetooth"); return }
        devices = []
        xiaomi = []
        central.scanForPeripherals(withServices: nil)
        add("Đang quét…")
    }

    func connect(_ p: CBPeripheral) {
        central.stopScan()
        p.delegate = self
        central.connect(p)
        add("Đang kết nối \(p.name ?? "?")")
    }

    private func add(_ s: String) { log.append(s) }

    func centralManagerDidUpdateState(_ c: CBCentralManager) {
        if c.state == .poweredOn { scan() }
    }

    func centralManager(_ c: CBCentralManager, didDiscover p: CBPeripheral,
                        advertisementData ad: [String: Any], rssi: NSNumber) {
        guard p.name != nil else { return }
        let data = ad[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data]
        if data?[CBUUID(string: "FE95")] != nil { xiaomi.insert(p.identifier) }
        if !devices.contains(p) { devices.append(p) }
    }

    func centralManager(_ c: CBCentralManager, didConnect p: CBPeripheral) {
        add("Đã kết nối")
        p.discoverServices(nil)
    }

    func centralManager(_ c: CBCentralManager, didFailToConnect p: CBPeripheral, error: Error?) {
        add("Lỗi: \(error?.localizedDescription ?? "không rõ")")
    }

    func centralManager(_ c: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error: Error?) {
        add("Đã ngắt kết nối")
    }

    func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
        p.services?.forEach { p.discoverCharacteristics(nil, for: $0) }
    }

    func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error: Error?) {
        for ch in s.characteristics ?? [] {
            add("\(s.uuid) / \(ch.uuid) [\(ch.properties.rawValue)]")
            if ch.properties.contains(.read) { p.readValue(for: ch) }
            if ch.properties.contains(.notify) { p.setNotifyValue(true, for: ch) }
        }
    }

    func peripheral(_ p: CBPeripheral, didUpdateValueFor ch: CBCharacteristic, error: Error?) {
        guard let v = ch.value else { return }
        add("\(ch.uuid) = " + v.map { String(format: "%02x", $0) }.joined())
    }
}

struct ContentView: View {
    @StateObject private var ble = BLE()

    var body: some View {
        NavigationStack {
            List {
                Section("Thiết bị") {
                    ForEach(ble.devices, id: \.identifier) { p in
                        Button((p.name ?? "?") + (ble.xiaomi.contains(p.identifier) ? " • Xiaomi" : "")) {
                            ble.connect(p)
                        }
                    }
                }
                Section("Nhật ký") {
                    ForEach(Array(ble.log.enumerated()), id: \.offset) { item in
                        Text(item.element).font(.caption.monospaced())
                    }
                }
            }
            .navigationTitle("Cuktech")
            .toolbar {
                Button("Quét") { ble.scan() }
                ShareLink("Gửi log", item: ble.log.joined(separator: "\n"))
            }
        }
    }
}
