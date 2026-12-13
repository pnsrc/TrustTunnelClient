import AppKit
import Combine
import Network
import SwiftUI

enum LinkState: Equatable {
    case idle, connecting, online, stopping, failed(String)

    init(_ raw: Int32) {
        switch raw {
        case 0: self = .idle
        case 1: self = .connecting
        case 2: self = .online
        case 3: self = .stopping
        case -1: self = .failed("Проверь адрес, порт и данные выбранного профиля.")
        case -2: self = .failed("Порт 1081 занят другим приложением.")
        case -3: self = .failed("Сервер не ответил вовремя. Проверь настройки профиля.")
        case -6: self = .failed("TrustTunnel отклонил логин или пароль.")
        case -7: self = .failed("Не удалось проверить TLS. Проверь домен, SNI и доверенный PEM.")
        default: self = .failed("Туннель не отвечает. Проверь адрес и попробуй снова.")
        }
    }

    var busy: Bool { self == .connecting || self == .online || self == .stopping }
    var spinning: Bool { self == .connecting || self == .stopping }
    var title: String {
        switch self {
        case .idle: "Готов к подключению"
        case .connecting: "Проверяем подключение"
        case .online: "Соединение установлено"
        case .stopping: "Отключаемся"
        case .failed: "Не удалось подключиться"
        }
    }
    var detail: String {
        switch self {
        case .idle: "Настрой сервер, затем открой туннель."
        case .connecting: "Ожидаем подтверждение от сервера."
        case .online: "Прокси слушает 127.0.0.1:1081."
        case .stopping: "Закрываем сеанс и локальный порт."
        case .failed(let reason): reason
        }
    }

    var tint: Color {
        switch self {
        case .idle: .secondary
        case .online: Color(red: 0.20, green: 0.82, blue: 0.57)
        case .connecting, .stopping: .orange
        case .failed: .red
        }
    }
    var action: String {
        switch self {
        case .idle, .failed: "Подключить"
        case .connecting: "Отменить"
        case .online: "Отключить"
        case .stopping: "Отключение…"
        }
    }

}

@MainActor final class TunnelModel: ObservableObject {
    @Published var endpoint = ""
    @Published var key = ""
    @Published var context = ""
    @Published var isTrust = false
    @Published var username = ""
    @Published var hostname = ""
    @Published var sni = ""
    @Published var pemPath = ""
    @Published private(set) var link: LinkState = .idle
    @Published private(set) var networkState: LinkState = .idle
    private var localError = false

    func poll() {
        let v = LinkState(ft_status())
        if v != networkState {
            networkState = v
            if !localError || v.busy {
                localError = false
                link = v
            }
        }
    }

    func toggle() {
        if networkState.busy {
            ft_stop()
            localError = false
            link = .stopping
            networkState = .stopping
            return
        }
        let host = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        let ctx = context.trimmingCharacters(in: .whitespacesAndNewlines)
        let keyValid = key.utf8.count == 64 && key.utf8.allSatisfy {
            (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
        }
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let fields = [host, ctx, user, key, hostname, sni, pemPath]
        guard !host.isEmpty, host.contains(":"),
              (isTrust ? (!user.isEmpty && !key.isEmpty) : keyValid),
              fields.allSatisfy({ !$0.utf8.contains(0) }) else {
            localError = true
            link = LinkState(-1)
            return
        }

        let result: Int32
        if isTrust {
            let inferred = host.lastIndex(of: ":").map {
                String(host[..<$0]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            } ?? ""
            let certName = hostname.trimmingCharacters(in: .whitespacesAndNewlines)
            let name = certName.isEmpty ? inferred : certName
            let serverName = sni.trimmingCharacters(in: .whitespacesAndNewlines)
            let ca: String
            do { ca = try readPublicPem(pemPath) } catch {
                localError = true
                link = .failed("Не удалось прочитать публичный PEM-сертификат (до 64 КБ).")
                return
            }
            result = host.withCString { exit in
                name.withCString { cert in
                    serverName.withCString { customSNI in
                        user.withCString { login in
                            key.withCString { password in
                                ca.withCString { pem in
                                    ft_start_trusttunnel(exit, cert, customSNI, login, password, pem, 1081)
                                }
                            }
                        }
                    }
                }
            }
        } else {
            result = host.withCString { exit in
                key.withCString { secret in
                    ctx.withCString { ctx in ft_start(exit, secret, ctx, 1081) }
                }
            }
        }
        localError = result != 0
        if result == 0 {
            key = ""
            networkState = .connecting
            link = .connecting
            poll()
        } else {
            link = LinkState(result)
        }
    }

    private func readPublicPem(_ path: String) throws -> String {
        let path = path.trimmingCharacters(in: .whitespacesAndNewlines)
        if path.isEmpty { return "" }
        let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: 65537) ?? Data()
        guard data.count <= 65536, let pem = String(data: data, encoding: .utf8),
              pem.contains("-----BEGIN CERTIFICATE-----"),
              !pem.contains("PRIVATE KEY"), !pem.utf8.contains(0) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return pem
    }

    func dismissErrorOnEdit() {
        if localError {
            localError = false
            link = networkState.busy ? networkState : .idle
        }
    }
}

private struct NativeGlass: ViewModifier {
    let tint: Color
    var interactive = false
    var circle = false

    @ViewBuilder func body(content: Content) -> some View {
        if #available(macOS 26, *) {
            if circle {
                content.glassEffect(.regular.tint(tint).interactive(interactive), in: .circle)
            } else {
                content.glassEffect(.regular.tint(tint).interactive(interactive), in: .capsule)
            }
        } else if circle {
            content.background(.regularMaterial, in: Circle())
                .background(tint.opacity(0.65), in: Circle())
                .overlay(Circle().strokeBorder(.white.opacity(0.16), lineWidth: 1))
        } else {
            content.background(.regularMaterial, in: Capsule())
                .background(tint.opacity(0.65), in: Capsule())
                .overlay(Capsule().strokeBorder(.white.opacity(0.16), lineWidth: 1))
        }
    }
}

private struct DesignButton: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.80 : 1)
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.97 : 1)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: configuration.isPressed)
    }
}

enum DashboardLayout {
    static func isSplit(_ width: CGFloat) -> Bool { width >= 700 }
}

private enum DashboardTheme: String, CaseIterable, Identifiable {
    case glass, dark, light
    var id: String { rawValue }
    var name: String {
        switch self {
        case .glass: "Стекло"
        case .dark: "Тёмная"
        case .light: "Светлая"
        }
    }

    var scheme: ColorScheme { self == .light ? .light : .dark }
}

private enum ProfileChoice: Hashable {
    case manual
    case managed(String)
}

private enum DashboardPanel: String, Identifiable {
    case enrollment, settings, connections, logs
    var id: String { rawValue }
}

private struct SessionEvent: Identifiable {
    let id = UUID()
    let time = Date()
    let state: LinkState
}

/// Measures a single user-selected TCP handshake, not ICMP or VPN speed.
@MainActor private final class EndpointProbe: ObservableObject {
    @Published private(set) var result: String?
    @Published private(set) var pending = false
    private var connection: NWConnection?
    private var timeout: Task<Void, Never>?
    private var generation = UUID()

    func measure(_ endpoint: String) {
        clear()
        let input = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let separator = input.lastIndex(of: ":"),
              let number = UInt16(input[input.index(after: separator)...]),
              number > 0, let port = NWEndpoint.Port(rawValue: number) else {
            result = "Нужен адрес:порт"
            return
        }
        let host = String(input[..<separator]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard !host.isEmpty, !host.utf8.contains(0) else {
            result = "Нужен адрес:порт"
            return
        }

        let ticket = generation
        let start = ContinuousClock.now
        let probe = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tcp)
        connection = probe
        pending = true
        probe.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                let duration = (ContinuousClock.now - start).components
                let milliseconds = Int(duration.seconds * 1000 + duration.attoseconds / 1_000_000_000_000_000)
                Task { @MainActor in self?.finish("TCP \(max(1, milliseconds)) мс", ticket: ticket) }
            case .failed:
                Task { @MainActor in self?.finish("Нет ответа", ticket: ticket) }
            default: break
            }
        }
        probe.start(queue: .global(qos: .utility))
        timeout = Task { [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard !Task.isCancelled else { return }
            self?.finish("Нет ответа", ticket: ticket)
        }
    }

    private func finish(_ message: String, ticket: UUID) {
        guard generation == ticket else { return }
        clear()
        result = message
    }

    func clear() {
        generation = UUID()
        timeout?.cancel()
        timeout = nil
        connection?.cancel()
        connection = nil
        pending = false
        result = nil
    }
}

struct Dashboard: View {
    @ObservedObject var model: TunnelModel
    @StateObject private var enrollment = DashboardEnrollment()
    @StateObject private var probe = EndpointProbe()
    @AppStorage("dashboard-appearance") private var theme: DashboardTheme = .glass
    @State private var advanced = false
    @State private var copied = false
    @State private var selected: ProfileChoice = .manual
    @State private var activeChoice: ProfileChoice?
    @State private var activeTitle = ""
    @State private var compactDetail = false
    @State private var panel: DashboardPanel?
    @State private var sessionStart: Date?
    @State private var events: [SessionEvent] = []
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let sky = Color.accentColor
    private let secondary = Color.secondary
    private let small = Font.system(size: 11, weight: .semibold, design: .monospaced)
    private let timer = Timer.publish(every: 0.25, on: .main, in: .common).autoconnect()

    var body: some View {
        GeometryReader { geo in
            let wide = DashboardLayout.isSplit(geo.size.width)
            VStack(spacing: 0) {
                banner(wide: wide)
                Divider()
                if wide {
                    HStack(spacing: 0) {
                        sidebar.frame(width: 278)
                        Divider()
                        detail
                    }
                } else if compactDetail {
                    detail
                } else {
                    sidebar
                }
                Divider()
                footer
            }
            .background {
                if theme == .glass {
                    Rectangle().fill(.ultraThinMaterial)
                } else {
                    Rectangle().fill(theme == .dark ? Color(white: 0.045) : Color(white: 0.96))
                }
            }
        }
        .ignoresSafeArea(.container, edges: .top)
        .frame(minWidth: 400, minHeight: 480)
        .preferredColorScheme(theme.scheme)
        .environment(\.colorScheme, theme.scheme)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.18), value: compactDetail)
        .onAppear { enrollment.restoreIfPresent() }
        .onDisappear { probe.clear() }
        .onReceive(timer) { _ in
            model.poll()
            enrollment.poll()
        }
        .onChange(of: model.endpoint) { _, _ in probe.clear() }
        .onChange(of: model.link) { _, state in
            events.append(SessionEvent(state: state))
            if events.count > 40 { events.removeFirst() }
            if state == .online { sessionStart = .now }
            else if !state.busy { sessionStart = nil }
        }
        .onChange(of: enrollment.profiles.map(\.id)) { _, ids in
            if case let .managed(id) = selected, !ids.contains(id) { selected = .manual }
        }
        .sheet(item: $panel) { item in
            switch item {
            case .enrollment:
                EnrollmentSheet(model: enrollment, tunnelBusy: model.networkState.busy) { profile in
                    select(.managed(profile.id))
                    activeChoice = .managed(profile.id)
                    activeTitle = profile.name
                }
            case .settings:
                panelFrame("Настройки") {
                    Picker("Оформление", selection: $theme) {
                        ForEach(DashboardTheme.allCases) { mode in Text(mode.name).tag(mode) }
                    }.pickerStyle(.segmented)
                    ScrollView { configuration.padding(1) }.frame(maxHeight: 415)
                }
            case .connections:
                panelFrame("Соединение") {
                    VStack(alignment: .leading, spacing: 12) {
                        LabeledContent("Состояние", value: model.link.title)
                        if !activeTitle.isEmpty, model.networkState.busy {
                            LabeledContent("Профиль", value: activeTitle)
                        }
                        LabeledContent("Режим", value: "Локальный SOCKS5 · TCP")
                        LabeledContent("Адрес", value: "127.0.0.1:1081")
                        if let sessionStart, model.networkState == .online {
                            LabeledContent("Время соединения") { Text(sessionStart, style: .timer).monospacedDigit() }
                        }
                    }.font(.callout)
                }
            case .logs:
                panelFrame("Журнал сеанса") {
                    if events.isEmpty {
                        Text("Здесь появятся изменения состояния подключения.").foregroundStyle(secondary)
                    } else {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 10) {
                                ForEach(events.reversed()) { event in
                                    HStack(alignment: .top, spacing: 12) {
                                        Text(event.time, style: .time).font(small).foregroundStyle(secondary)
                                        Circle().fill(event.state.tint).frame(width: 6, height: 6).padding(.top, 4)
                                        VStack(alignment: .leading, spacing: 3) {
                                            Text(event.state.title).font(.callout.weight(.medium))
                                            if case .failed(let reason) = event.state {
                                                Text(reason).font(.caption).foregroundStyle(secondary)
                                            }
                                        }
                                        Spacer()
                                    }
                                }
                            }.frame(maxWidth: .infinity, alignment: .leading)
                        }.frame(height: 228)
                    }
                }
            }
        }
    }

    func panelFrame<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 17) {
            HStack {
                Text(title).font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
                Spacer()
                Button("Закрыть") { panel = nil }.keyboardShortcut(.cancelAction)
            }
            content()
        }
        .padding(22)
        .frame(width: 390)
    }

    func banner(wide: Bool) -> some View {
        ZStack {
            Text("FireTunnel").font(.system(size: 13, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
                .allowsHitTesting(false)
            HStack(spacing: 6) {
                if !wide && compactDetail {
                    iconButton("chevron.left", title: "К профилям") { compactDetail = false }
                }
                Spacer()
                iconButton("globe", title: "Соединение") { panel = .connections }
                iconButton("text.alignleft", title: "Журнал сеанса") { panel = .logs }
                iconButton("gearshape", title: "Настройки") { panel = .settings }
            }
            .padding(.leading, 86)
            .padding(.trailing, 12)
        }
        .frame(height: 49)
    }

    func iconButton(_ symbol: String, title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(.primary)
                .frame(width: 28, height: 28)
                .contentShape(Circle())
        }
        .buttonStyle(DesignButton())
        .help(title)
        .accessibilityLabel(title)
    }

    var sidebar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("ПРОФИЛИ").font(small).tracking(0.9).foregroundStyle(secondary)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                iconButton("plus", title: "Привязать подписку") { panel = .enrollment }
            }
            ScrollView {
                VStack(spacing: 6) {
                    profileRow(.manual, title: "Ручной профиль", subtitle: manualAddress, timing: probe.result)
                    ForEach(enrollment.profiles) { profile in
                        profileRow(.managed(profile.id), title: profile.name, subtitle: profile.host)
                    }
                }.padding(1)
            }
            Divider()
            HStack {
                Button { panel = .enrollment } label: {
                    Label("Кабинет", systemImage: "person.crop.circle")
                }.help("Привязать, обновить или удалить локальный профиль")
                Spacer()
                Button { probe.measure(model.endpoint) } label: {
                    if probe.pending {
                        ProgressView().controlSize(.small).frame(width: 23, height: 16)
                    } else {
                        Image(systemName: "waveform.path")
                    }
                }
                .disabled(probe.pending || model.endpoint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .help("Измерить TCP до ручного сервера")
                .accessibilityLabel("Замер TCP ручного профиля")
            }.font(.system(size: 12, weight: .medium))
        }
        .padding(13)
        .background(.primary.opacity(theme == .light ? 0.035 : 0.028))
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    var manualAddress: String {
        model.endpoint.isEmpty ? "Настроить сервер" : model.endpoint
    }

    private func profileRow(_ choice: ProfileChoice, title: String, subtitle: String, timing: String? = nil) -> some View {
        let isSelected = selected == choice
        let isActive = activeChoice == choice && model.networkState.busy
        let tint = isActive ? model.link.tint : .secondary
        return Button {
            select(choice)
        } label: {
            HStack(spacing: 9) {
                Circle().fill(tint.opacity(isActive ? 1 : 0.45)).frame(width: 7, height: 7)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                    Text(subtitle).font(.system(size: 10, design: .monospaced)).foregroundStyle(secondary).lineLimit(1)
                }.frame(maxWidth: .infinity, alignment: .leading)
                if let timing {
                    Text(timing).font(.system(size: 9, design: .monospaced)).foregroundStyle(secondary)
                        .lineLimit(1).minimumScaleFactor(0.75)
                }
                Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold))
                    .foregroundStyle(secondary)
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .background(isActive ? tint.opacity(0.12) : .primary.opacity(isSelected ? 0.065 : 0),
                        in: RoundedRectangle(cornerRadius: 8))
            .overlay {
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(isActive ? tint.opacity(0.35) : .primary.opacity(isSelected ? 0.10 : 0), lineWidth: 1)
                    .allowsHitTesting(false)
            }
            .contentShape(RoundedRectangle(cornerRadius: 8))
        }.buttonStyle(DesignButton())
        .accessibilityAddTraits(isSelected ? [.isSelected] : [])
    }

    private func select(_ choice: ProfileChoice) {
        if selected != choice && !model.networkState.busy { model.dismissErrorOnEdit() }
        selected = choice
        if case .managed(let id) = choice { enrollment.selected = id }
        compactDetail = true
    }

    private var currentProfile: ManagedProfile? {
        guard case let .managed(id) = selected else { return nil }
        return enrollment.profiles.first(where: { $0.id == id })
    }

    private var differentActiveProfile: Bool {
        model.networkState.busy && activeChoice != nil && selected != activeChoice
    }

    private var visibleState: LinkState {
        if differentActiveProfile || (activeChoice != nil && selected != activeChoice) { return .idle }
        if case .managed = selected, enrollment.busy, activeChoice == selected, !model.networkState.busy {
            return .connecting
        }
        return model.link
    }

    var detail: some View {
        let state = visibleState
        return ScrollView {
            VStack(spacing: 17) {
                Button(action: toggle) {
                    ZStack {
                        Circle().fill(state.tint.opacity(state == .idle ? 0.035 : 0.11))
                        if theme == .glass {
                            Image(systemName: "power")
                                .font(.system(size: 47, weight: .light))
                                .foregroundStyle(state.tint)
                                .frame(width: 142, height: 142)
                                .modifier(NativeGlass(tint: state.tint.opacity(0.12), interactive: true, circle: true))
                        } else {
                            Image(systemName: "power").font(.system(size: 47, weight: .light))
                                .foregroundStyle(state.tint)
                        }
                        Circle().strokeBorder(state.tint.opacity(state == .idle ? 0.40 : 0.75), lineWidth: 1.5)
                        if state.spinning {
                            ProgressView().controlSize(.mini).tint(state.tint).offset(y: 46)
                        }
                    }
                    .frame(width: 142, height: 142)
                    .shadow(color: state == .online ? state.tint.opacity(0.27) : .clear, radius: 25)
                    .contentShape(Circle())
                }
                .buttonStyle(DesignButton())
                .disabled(differentActiveProfile || state == .stopping ||
                          (currentProfile != nil && enrollment.busy && !model.networkState.busy))
                .keyboardShortcut(.return, modifiers: [.command])
                .accessibilityLabel(state.action)
                .help(state.action)

                VStack(spacing: 6) {
                    Text(state.title).font(.system(size: 19, weight: .semibold))
                        .foregroundStyle(state == .idle ? .primary : state.tint)
                        .accessibilityAddTraits(.isHeader)
                    Text(currentProfile?.host ?? manualAddress)
                        .font(.system(size: 11, design: .monospaced)).foregroundStyle(secondary)
                        .lineLimit(1).truncationMode(.middle)
                    if differentActiveProfile, let activeChoice {
                        Button("Перейти к активному профилю") { select(activeChoice) }
                            .buttonStyle(.link)
                    } else if case .failed(let reason) = state {
                        Text(reason).font(.callout).foregroundStyle(secondary)
                    } else if case .managed = selected, !enrollment.note.isEmpty {
                        Text(enrollment.note).font(.caption).foregroundStyle(secondary)
                    }
                }.multilineTextAlignment(.center)

                if state == .online, let sessionStart {
                    VStack(spacing: 7) {
                        LabeledContent("Время соединения") { Text(sessionStart, style: .timer).monospacedDigit() }
                        LabeledContent("Локальный SOCKS5", value: "127.0.0.1:1081")
                    }.font(.callout).padding(10)
                        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text("ПРОФИЛЬ").font(small).tracking(0.9).foregroundStyle(secondary)
                    if let profile = currentProfile {
                        LabeledContent("Название", value: profile.name)
                        LabeledContent("Сервер кабинета", value: profile.host)
                        LabeledContent("Протокол", value: "TrustTunnel / HTTP/2")
                        Button("Открыть кабинет") { panel = .enrollment }.buttonStyle(.link)
                    } else {
                        LabeledContent("Сервер", value: model.endpoint.isEmpty ? "Не указан" : model.endpoint)
                        LabeledContent("Протокол", value: model.isTrust ? "TrustTunnel / HTTP/2" : "OpenFlux Direct")
                        Button("Настроить профиль") { panel = .settings }.buttonStyle(.link)
                    }
                }.font(.callout).padding(13)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.primary.opacity(0.042), in: RoundedRectangle(cornerRadius: 10))
            }
            .frame(maxWidth: 340)
            .padding(.horizontal, 24)
            .padding(.top, 33)
            .padding(.bottom, 24)
            .frame(maxWidth: .infinity)
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.18), value: state)
    }

    private func toggle() {
        if model.networkState.busy { model.toggle(); return }
        if let profile = currentProfile {
            guard !enrollment.busy else { return }
            activeChoice = .managed(profile.id)
            activeTitle = profile.name
            enrollment.selected = profile.id
            enrollment.operate(2)
        } else {
            activeChoice = .manual
            activeTitle = "Ручной профиль"
            model.toggle()
        }
    }

    var footer: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.triangle.branch")
            Text("SOCKS5 · Не системный VPN").lineLimit(1)
            Spacer()
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString("127.0.0.1:1081", forType: .string)
                copied = true
                Task { @MainActor in
                    try? await Task.sleep(for: .seconds(2))
                    copied = false
                }
            } label: {
                Label(copied ? "Скопировано" : "127.0.0.1:1081",
                      systemImage: copied ? "checkmark" : "document.on.document").font(small)
            }.buttonStyle(.borderless)
                .help("Скопировать адрес SOCKS5")
                .accessibilityLabel("Скопировать адрес SOCKS5")
        }
        .font(.system(size: 11)).foregroundStyle(secondary)
        .padding(.horizontal, 13).padding(.vertical, 8)
    }

    var configuration: some View {
        VStack(alignment: .leading, spacing: 15) {
            HStack(spacing: 9) {
                Image(systemName: "slider.horizontal.3")
                    .font(.system(size: 15, weight: .semibold)).foregroundStyle(sky)
                Text("Ручной профиль").font(.system(size: 17, weight: .semibold)).foregroundStyle(.primary)
                Spacer()
            }.accessibilityAddTraits(.isHeader)
            Text(model.isTrust ? "Укажи адрес и учётные данные TrustTunnel." : "Возьми адрес и ключ из настроек своего сервера OpenFlux.")
                .font(.system(size: 12)).foregroundStyle(secondary)
                .fixedSize(horizontal: false, vertical: true)

            Picker("Протокол", selection: $model.isTrust) {
                Text("OpenFlux Direct").tag(false)
                Text("TrustTunnel").tag(true)
            }
            .pickerStyle(.segmented)
            .onChange(of: model.isTrust) { _,_ in
                model.key = ""
                model.dismissErrorOnEdit()
            }
            input("СЕРВЕР", icon: "server.rack") {
                TextField("example.org:443", text: $model.endpoint)
                    .textFieldStyle(.plain)
                    .accessibilityLabel("Адрес сервера")
                    .onChange(of: model.endpoint) { _,_ in model.dismissErrorOnEdit() }
            }
            if model.isTrust {
                input("ИМЯ ПОЛЬЗОВАТЕЛЯ", icon: "person") {
                    TextField("Логин", text: $model.username)
                        .textFieldStyle(.plain)
                        .onChange(of: model.username) { _,_ in model.dismissErrorOnEdit() }
                }
            }
            input(model.isTrust ? "ПАРОЛЬ" : "КЛЮЧ", icon: "key.horizontal") {
                SecureField(model.isTrust ? "Пароль сервера" : "64 hex-символа", text: $model.key)
                    .textFieldStyle(.plain)
                    .accessibilityLabel(model.isTrust ? "Пароль сервера" : "Общий ключ")
                    .onChange(of: model.key) { _,_ in model.dismissErrorOnEdit() }
            }
            Divider().overlay(.white.opacity(0.08))
            DisclosureGroup(isExpanded: $advanced) {
                VStack(spacing: 10) {
                    if model.isTrust {
                        input("ДОМЕН СЕРТИФИКАТА", icon: "checkmark.shield") {
                            TextField("По умолчанию как в адресе", text: $model.hostname).textFieldStyle(.plain)
                        }
                        input("СВОЙ SNI", icon: "tag") {
                            TextField("По умолчанию как в сертификате", text: $model.sni).textFieldStyle(.plain)
                        }
                        input("ПУБЛИЧНЫЙ PEM", icon: "doc.badge.gearshape") {
                            TextField("Путь к файлу (необязательно)", text: $model.pemPath).textFieldStyle(.plain)
                        }
                    } else {
                        input("КОНТЕКСТ СЕССИИ", icon: "tag") {
                            TextField("Необязательно", text: $model.context).textFieldStyle(.plain)
                        }
                    }
                }.padding(.top, 12)
            } label: {
                Label("Дополнительно", systemImage: "ellipsis.circle")
                    .font(.system(size: 12, weight: .medium))
            }.tint(secondary)
        }
        .disabled(model.networkState.busy)
        .padding(23)
        .background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 16))
        .overlay {
            RoundedRectangle(cornerRadius: 16).strokeBorder(.primary.opacity(0.08), lineWidth: 1)
                .allowsHitTesting(false)
        }
    }

    func input<F: View>(_ label: String, icon: String, @ViewBuilder content: () -> F) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(label).font(small).tracking(1.05).foregroundStyle(secondary)
                .accessibilityHidden(true)
            HStack(spacing: 10) {
                Image(systemName: icon).foregroundStyle(sky.opacity(0.72)).frame(width: 18)
                content().font(.system(size: 13, weight: .regular, design: .monospaced))
                    .foregroundStyle(.primary)
            }.padding(.horizontal, 12).frame(height: 39)
                .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.primary.opacity(0.12), lineWidth: 1).allowsHitTesting(false))
        }
    }

}

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow!
    private let model = TunnelModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        let args = CommandLine.arguments
        if args.contains("--trusttunnel") { model.isTrust = true }
        let view = NSHostingView(rootView: Dashboard(model: model))
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 864, height: 622),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                          backing: .buffered, defer: false)
        window.title = "FireTunnel"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.toolbar = nil
        window.isMovableByWindowBackground = true
        window.backgroundColor = .windowBackgroundColor
        window.contentMinSize = NSSize(width: 400, height: 480)
        window.contentView = view
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
        if args.contains("--smoke-test") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) {
                self.verifyWindow()
                guard DashboardLayout.isSplit(self.window.contentView?.bounds.width ?? 0) else { exit(4) }
                self.window.setContentSize(NSSize(width: 420, height: 560))
                self.window.contentView?.layoutSubtreeIfNeeded()
                self.verifyWindow()
                guard !DashboardLayout.isSplit(self.window.contentView?.bounds.width ?? 0) else { exit(5) }
                print("FIRETUNNEL_LIQUID_GLASS_WINDOW_OK")
                fflush(stdout)
                NSApp.terminate(nil)
            }
        } else if let i = args.firstIndex(of: "--capture"), args.indices.contains(i+1) {
            if args.contains("--narrow") { window.setContentSize(NSSize(width: 420, height: 560)) }
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                self.verifyWindow()
                self.capture(path: args[i+1])
                NSApp.terminate(nil)
            }
        }
    }

    private func verifyWindow() {
        guard window.isVisible, window.contentView?.bounds.width ?? 0 >= 400,
              ft_status() == 0,
              ft_start_trusttunnel(nil, nil, nil, nil, nil, nil, 1081) == -1,
              ft_enroll_snapshot(nil, 0) > 0 else {
            fputs("Window or initial Rust engine state was invalid\n", stderr)
            exit(2)
        }
    }

    private func capture(path: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        process.arguments = ["-x", "-o", "-l", String(window.windowNumber), path]
        let errPipe = Pipe()
        process.standardError = errPipe
        do {
            try process.run()
            process.waitUntilExit()
            if process.terminationStatus == 0,
               let data = try? Data(contentsOf: URL(fileURLWithPath: path)), data.count > 30_000 {
                print("FIRETUNNEL_WINDOWSERVER_CAPTURE")
                return
            }
        } catch { }
        guard let view = window.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds)
        else { fputs("No native view bitmap\n", stderr); exit(3) }
        view.layoutSubtreeIfNeeded()
        view.cacheDisplay(in: view.bounds, to: rep)
        guard let png = rep.representation(using: .png, properties: [:]),
              (try? png.write(to: URL(fileURLWithPath: path), options: .atomic)) != nil
        else { fputs("Native view PNG failed\n", stderr); exit(3) }
        print("FIRETUNNEL_APPKIT_VIEW_CAPTURE (content only)")
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ notification: Notification) { ft_stop() }
}

@main struct FireTunnel {
    @MainActor static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) { app.run() }
    }
}
