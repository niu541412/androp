// SPDX-License-Identifier: GPL-3.0-only

import AppKit
import CoreImage
import Security
import SwiftUI

@MainActor
private final class XiaomiEnrollment: ObservableObject {
    @Published private(set) var expiry: Date?
    @Published private(set) var qr: NSImage?
    @Published private(set) var status = ""
    @Published private(set) var running = false

    private var child: Process?
    private var output: FileHandle?
    private var buffer = Data()
    private var runID = UUID()

    private var keychainQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "com.takeruf.anDrop") + ".xiaomi.lyra",
         kSecAttrAccount as String: "device-identity-v1",
         kSecAttrSynchronizable as String: false]
    }

    func load() {
        var query = keychainQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let code = SecItemCopyMatching(query as CFDictionary, &result)
        if code == errSecItemNotFound { expiry = nil; return }
        guard code == errSecSuccess, let data = result as? Data,
              let identity = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let until = identity["expiresAt"] as? Double, until.isFinite else {
            expiry = nil
            status = L("Could not read the Xiaomi certificate from Keychain.", "无法从钥匙串读取小米证书。")
            return
        }
        expiry = Date(timeIntervalSince1970: until)
    }

    private func save(_ identity: [String: Any]) -> Bool {
        guard identity["version"] as? Int == 1, identity["deviceType"] as? Int == 14,
              let until = identity["expiresAt"] as? Double, until.isFinite,
              Date(timeIntervalSince1970: until) > Date(),
              ["accountID", "did", "accountCertificate", "deviceCertificate", "privateKey"]
                .allSatisfy({ key in
                    guard let field = identity[key] as? String else { return false }
                    return !field.isEmpty && field.utf8.count <= 65_536
                }),
              let data = try? JSONSerialization.data(withJSONObject: identity) else { return false }
        let changes: [String: Any] = [kSecValueData as String: data]
        var add = keychainQuery
        add[kSecAttrLabel as String] = "anDrop Xiaomi Lyra Device Certificate"
        add[kSecValueData as String] = data
        let result = SecItemAdd(add as CFDictionary, nil)
        let code = result == errSecDuplicateItem
            ? SecItemUpdate(keychainQuery as CFDictionary, changes as CFDictionary)
            : result
        guard code == errSecSuccess else { return false }
        expiry = Date(timeIntervalSince1970: until)
        return true
    }

    func remove() {
        cancel()
        let code = SecItemDelete(keychainQuery as CFDictionary)
        if code == errSecSuccess || code == errSecItemNotFound {
            expiry = nil
            status = L("Xiaomi certificate removed.", "已移除小米证书。")
        } else {
            status = L("Could not remove the Xiaomi certificate from Keychain.", "无法从钥匙串移除小米证书。")
        }
    }

    func start() {
        cancel()
        guard let resources = Bundle.main.resourceURL else { return }
        let process = Process()
        process.executableURL = resources.appendingPathComponent("Engine/anDropEngine")
        process.arguments = ["--xiaomi-enroll"]
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        let pipe = Pipe()
        process.standardOutput = pipe
        let reader = pipe.fileHandleForReading
        let id = runID
        reader.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            DispatchQueue.main.async { [weak self] in self?.consume(data, run: id) }
        }
        output = reader
        child = process
        status = L("Requesting a Xiaomi sign-in QR code…", "正在获取小米账号登录二维码…")
        running = true
        do { try process.run() } catch {
            finish(L("Could not start Xiaomi setup.", "无法启动小米设备添加流程。"))
        }
    }

    func cancel() {
        runID = UUID()
        output?.readabilityHandler = nil
        output = nil
        if let child, child.isRunning { child.terminate() }
        child = nil
        buffer.removeAll()
        qr = nil
        running = false
    }

    private func finish(_ message: String) {
        cancel()
        status = message
    }

    private func consume(_ data: Data, run: UUID) {
        guard run == runID, running else { return }
        guard !data.isEmpty, buffer.count + data.count <= 512 * 1024 else {
            finish(L("Xiaomi setup ended. Try again to obtain a new QR code.", "小米设备添加已结束，可以重试获取新二维码。"))
            return
        }
        buffer.append(data)
        while let end = buffer.firstIndex(of: 10) {
            let row = Data(buffer.prefix(upTo: end))
            buffer.removeSubrange(...end)
            guard let event = try? JSONSerialization.jsonObject(with: row) as? [String: Any],
                  let state = event["state"] as? String else { continue }
            switch state {
            case "qr":
                guard let value = event["url"] as? String, let image = qrImage(value) else {
                    finish(L("Could not display the Xiaomi QR code.", "无法显示小米账号二维码。")); return
                }
                qr = image
                status = L("Scan with your Xiaomi phone and approve sign-in on the phone.", "请使用小米手机扫码，并在手机上确认登录。")
            case "authorized", "account_certificate", "device_certificate":
                qr = nil
                status = L("Requesting the device certificate…", "正在申请设备证书…")
            case "complete":
                let stored = (event["identity"] as? [String: Any]).map(save) ?? false
                finish(stored
                       ? L("Xiaomi certificate saved to this Mac’s Keychain.", "小米证书已保存到这台 Mac 的钥匙串。")
                       : L("Could not save the Xiaomi certificate to Keychain.", "无法将小米证书保存到钥匙串。"))
                return
            case "failed":
                if let code = event["code"] as? Int {
                    finish(L("Xiaomi rejected setup (\(code)). Try again.", "小米服务拒绝了本次请求（\(code)），请重试。"))
                } else {
                    finish(L("Xiaomi setup could not be completed. Try again.", "未能完成小米设备添加，请重试。"))
                }
                return
            default: break
            }
        }
    }

    private func qrImage(_ value: String) -> NSImage? {
        guard value.utf8.count <= 2_048,
              let url = URLComponents(string: value), url.scheme == "https",
              let host = url.host?.lowercased(),
              host == "account.xiaomi.com" || host.hasSuffix(".account.xiaomi.com"),
              url.user == nil, url.password == nil, url.port == nil || url.port == 443,
              let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(value.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let image = filter.outputImage,
              let cgImage = CIContext().createCGImage(image, from: image.extent) else { return nil }
        return NSImage(cgImage: cgImage, size: .zero)
    }
}

struct XiaomiEnrollmentView: View {
    @StateObject private var enrollment = XiaomiEnrollment()
    @Environment(\.dismiss) private var dismiss
    @State private var confirmingRemoval = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(L("Add Xiaomi Device", "添加小米设备")).font(.headline)
            Text(L("Use the same Xiaomi account as your phone. The device certificate and private key are stored in this Mac’s Keychain.",
                   "请使用手机上的同一个小米账号。设备证书和私钥保存在这台 Mac 的钥匙串。"))
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            if let expires = enrollment.expiry {
                TimelineView(.periodic(from: .now, by: 30)) { context in
                    if expires <= context.date {
                        Label(L("The Xiaomi certificate has expired. Scan again to renew it.", "小米证书已过期，请重新扫码更新。"),
                              systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                    } else {
                        Text(L("Certificate valid through \(expires.formatted())", "证书有效期至 \(expires.formatted())"))
                            .foregroundStyle(.secondary)
                    }
                }.font(.callout)
            }
            if let qr = enrollment.qr {
                Image(nsImage: qr).interpolation(.none).resizable().frame(width: 212, height: 212)
                    .padding(16).background(.white).frame(maxWidth: .infinity)
                    .accessibilityLabel(L("Xiaomi sign-in QR code", "小米账号登录二维码"))
            } else if enrollment.running {
                ProgressView().controlSize(.small)
            }
            if !enrollment.status.isEmpty { Text(enrollment.status).font(.callout) }
            Text(L("This step only obtains a certificate. Xiaomi transfers still use the existing confirmation rules.",
                   "此处用于获取证书，当前小米传输仍沿用原有确认规则。"))
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                if enrollment.expiry != nil {
                    Button(L("Remove Certificate", "移除证书")) { confirmingRemoval = true }
                        .disabled(enrollment.running)
                }
                Spacer()
                if enrollment.running {
                    Button(L("Cancel", "取消")) { enrollment.cancel() }
                } else {
                    Button(enrollment.expiry == nil ? L("Show QR Code", "显示二维码") : L("Renew", "更新证书")) {
                        enrollment.start()
                    }
                }
                Button(L("Done", "完成")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20).frame(width: 440)
        .onAppear { enrollment.load() }
        .onDisappear { enrollment.cancel() }
        .alert(L("Remove the Xiaomi certificate?", "移除小米证书？"), isPresented: $confirmingRemoval) {
            Button(L("Cancel", "取消"), role: .cancel) {}
            Button(L("Remove", "移除"), role: .destructive) { enrollment.remove() }
        }
    }
}
