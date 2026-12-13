import Foundation
import Combine
import SwiftUI

struct ManagedProfile: Decodable, Identifiable {
    let id: String
    let name: String
    let host: String
    let updated: UInt64
}

private struct DashboardSnapshot: Decodable {
    let busy: Bool
    let note: String
    let profiles: [ManagedProfile]
}

@MainActor final class DashboardEnrollment: ObservableObject {
    @Published var link = ""
    @Published var selected = ""
    @Published private(set) var profiles: [ManagedProfile] = []
    @Published private(set) var note = ""
    @Published private(set) var busy = false
    private var started = false
    private var cached = Data()

    private var location: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("FireTunnel/Subscriptions", isDirectory: true)
    }

    func restoreIfPresent() {
        if let location, FileManager.default.fileExists(atPath: location.appendingPathComponent("enrollment-v1.bin").path) {
            start()
        }
    }

    func start() {
        guard !started, let location else { return }
        let status = location.path.withCString { path in
            "FireTunnel macOS".withCString { name in ft_enroll_init(path, name) }
        }
        started = status == 0
        if !started { note = "Не удалось запустить хранилище подписок." }
        poll()
    }

    func poll() {
        guard started else { return }
        let need = ft_enroll_snapshot(nil, 0)
        guard need > 1, need <= 65536 else { return }
        var bytes = [UInt8](repeating: 0, count: need)
        let actual = bytes.withUnsafeMutableBufferPointer { ptr in ft_enroll_snapshot(ptr.baseAddress, ptr.count) }
        guard actual == need else { return }
        let data = Data(bytes.dropLast())
        guard data != cached, let value = try? JSONDecoder().decode(DashboardSnapshot.self, from: data) else { return }
        cached = data
        busy = value.busy
        note = value.note
        profiles = value.profiles
        if !profiles.contains(where: { $0.id == selected }) { selected = profiles.first?.id ?? "" }
    }

    func add() {
        start()
        let url = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !url.utf8.contains(0) else { note = "Некорректная ссылка из кабинета."; return }
        let result = url.withCString { ft_enroll_add($0) }
        if result == 0 { link = "" }
        feedback(result, "Запрашиваю профиль из кабинета…")
    }

    func operate(_ op: Int32) {
        guard !selected.isEmpty, !busy else { return }
        let r = selected.withCString { ft_enroll_profile($0, op, 1081) }
        feedback(r, op == 1 ? "Удаляю локальную копию…" : "Проверяю профиль…")
    }

    private func feedback(_ result: Int32, _ pending: String) {
        switch result {
        case 0: busy = true; note = pending
        case -1: note = "Нужна корректная ссылка HTTPS или firetunnel://enroll."
        case -5: note = "Запрос уже выполняется."
        default: note = "Хранилище или ядро недоступно."
        }
    }
}

struct EnrollmentSheet: View {
    @ObservedObject var model: DashboardEnrollment
    let tunnelBusy: Bool
    let willConnect: (ManagedProfile) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 15) {
            Text("Профили из кабинета").font(.title2.weight(.semibold))
            Text("Привязка отправляет ID этой установки на сервер по указанной ссылке. Вводи ссылку из своего кабинета.")
                .font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                SecureField("firetunnel://enroll?url=… или HTTPS", text: $model.link)
                    .accessibilityLabel("Ссылка для привязки устройства")
                Button("Привязать", action: model.add)
                    .disabled(model.busy || model.link.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            Divider()
            Picker("Профиль", selection: $model.selected) {
                if model.profiles.isEmpty { Text("Нет профилей").tag("") }
                ForEach(model.profiles) { p in
                    Text("\(p.name) · \(p.host)").tag(p.id)
                }
            }
            HStack {
                Button("Обновить") { model.operate(0) }
                Button("Удалить локально") { model.operate(1) }
                Spacer()
                Button("Подключить") {
                    if let profile = model.profiles.first(where: { $0.id == model.selected }) { willConnect(profile) }
                    model.operate(2)
                }.disabled(tunnelBusy)
            }
            .disabled(model.busy || model.selected.isEmpty)
            HStack(spacing: 8) {
                if model.busy { ProgressView().controlSize(.small) }
                Text(model.note).font(.footnote).foregroundStyle(.secondary)
                Spacer()
                Button("Закрыть") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            .frame(minHeight: 34)
        }
        .padding(24).frame(width: 520)
        .onAppear { model.start(); model.poll() }
    }
}
