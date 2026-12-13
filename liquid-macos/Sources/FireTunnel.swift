import AppKit
import Combine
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
        case .idle: Color(red: 0.30, green: 0.77, blue: 1)
        case .online: Color(red: 0.34, green: 1, blue: 0.79)
        case .connecting, .stopping: Color(red: 0.50, green: 0.80, blue: 1)
        case .failed: Color(red: 1, green: 0.58, blue: 0.62)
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
    var symbol: String {
        switch self {
        case .idle: "bolt.shield"
        case .connecting, .stopping: "bolt.horizontal.circle"
        case .online: "checkmark.shield.fill"
        case .failed: "exclamationmark.shield"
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
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.80 : 1)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(.easeOut(duration: 0.14), value: configuration.isPressed)
    }
}

private struct Starfield: View {
    var body: some View {
        Canvas { ctx, s in
            let rows = Int(s.height / 26) + 1
            let cols = Int(s.width / 26) + 1
            for row in 0..<rows {
                for col in 0..<cols {
                    let opacity = ((row * 17 + col * 29) % 21 == 0) ? 0.33 : 0.12
                    let point = CGRect(x: Double(col * 26 + 9), y: Double(row * 26 + 12), width: 1.4, height: 1.4)
                    ctx.fill(Path(ellipseIn: point), with: .color(.cyan.opacity(opacity)))
                }
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

private struct Atmosphere: View {
    var body: some View {
        GeometryReader { geo in
            ZStack {
                LinearGradient(colors: [Color(red: 0.022, green: 0.041, blue: 0.089),
                                        Color(red: 0.036, green: 0.090, blue: 0.152),
                                        Color(red: 0.026, green: 0.047, blue: 0.11)],
                               startPoint: .topLeading, endPoint: .bottomTrailing)
                RadialGradient(colors: [Color(red: 0.08, green: 0.57, blue: 0.59).opacity(0.37), .clear],
                               center: UnitPoint(x: 0.27, y: 0.46), startRadius: 10, endRadius: 375)
                RadialGradient(colors: [Color(red: 0.34, green: 0.28, blue: 0.82).opacity(0.29), .clear],
                               center: UnitPoint(x: 0.92, y: 0.08), startRadius: 20, endRadius: 460)
                Starfield().opacity(geo.size.width < 850 ? 0.4 : 0.84)
                LinearGradient(colors: [.clear, .black.opacity(0.37)], startPoint: .center, endPoint: .bottom)
            }
        }
        .ignoresSafeArea()
    }
}

private struct Orb: View {
    var link: LinkState

    var body: some View {
        ZStack {
            Circle().fill(RadialGradient(colors: [link.tint.opacity(0.34), .clear], center: .center,
                                        startRadius: 13, endRadius: 131))
                .frame(width: 268, height: 268)
            ForEach([268.0, 240.0, 213.0], id: \.self) { size in
                Circle().strokeBorder(link.tint.opacity(0.14), lineWidth: 1)
                    .frame(width: size, height: size)
            }
            Circle().trim(from: 0, to: 0.22)
                .stroke(AngularGradient(colors: [.clear, link.tint.opacity(0.92), .white.opacity(0.85)],
                                        center: .center, startAngle: .degrees(12), endAngle: .degrees(70)),
                        style: StrokeStyle(lineWidth: 2, lineCap: .round))
                .rotationEffect(.degrees(-40))
                .frame(width: 239, height: 239)
            Circle().fill(link.tint.opacity(0.92)).frame(width: 5, height: 5)
                .shadow(color: link.tint, radius: 7).offset(x: -99, y: 89)
            Circle().fill(.white.opacity(0.76)).frame(width: 3, height: 3)
                .shadow(color: link.tint, radius: 7).offset(x: 86, y: -76)
            Image(systemName: link.symbol)
                .font(.system(size: 53, weight: .light))
                .foregroundStyle(.white, link.tint)
                .contentTransition(.symbolEffect(.replace))
                .frame(width: 139, height: 139)
                .modifier(NativeGlass(tint: link.tint.opacity(0.34), circle: true))
                .overlay(Circle().strokeBorder(link.tint.opacity(0.19), lineWidth: 1))
                .shadow(color: link.tint.opacity(0.22), radius: 23, x: 0, y: 6)
        }
        .accessibilityHidden(true)
    }
}

struct Dashboard: View {
    @ObservedObject var model: TunnelModel
    @State private var advanced = false
    @State private var copied = false
    @StateObject private var enrollment = DashboardEnrollment()
    @State private var showEnrollment = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let sky = Color(red: 0.44, green: 0.91, blue: 1.00)
    private let secondary = Color(red: 0.64, green: 0.75, blue: 0.86)
    private let small = Font.system(size: 11, weight: .semibold, design: .monospaced)
    private let timer = Timer.publish(every: 0.20, on: .main, in: .common).autoconnect()

    var body: some View {
        ZStack {
            Atmosphere()
            VStack(spacing: 0) {
                banner
                HStack(alignment: .center, spacing: 46) {
                    hero.frame(maxWidth: .infinity)
                    ScrollView(showsIndicators: false) { configuration.padding(.vertical, 12) }
                        .frame(width: 346, height: model.isTrust ? 418 : 372)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(.horizontal, 45)
                bottomBar
            }
        }
        .frame(minWidth: 850, minHeight: 575)
        .preferredColorScheme(.dark)
        .onAppear { enrollment.restoreIfPresent() }
        .onReceive(timer) { _ in
            model.poll()
            if showEnrollment { enrollment.poll() }
        }
        .sheet(isPresented: $showEnrollment) {
            EnrollmentSheet(model: enrollment, tunnelBusy: model.networkState.busy)
        }
    }

    var banner: some View {
        HStack(spacing: 11) {
            ZStack {
                RoundedRectangle(cornerRadius: 11)
                    .fill(LinearGradient(colors: [sky.opacity(0.24), .indigo.opacity(0.14)],
                                         startPoint: .topLeading, endPoint: .bottomTrailing))
                RoundedRectangle(cornerRadius: 11).strokeBorder(sky.opacity(0.33), lineWidth: 1)
                Image(systemName: "bolt.circle.fill").font(.system(size: 20, weight: .light)).foregroundStyle(sky)
            }.frame(width: 36, height: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text("FireTunnel").font(.system(size: 18, weight: .semibold, design: .rounded)).foregroundStyle(.white)
                Text("NATIVE DESKTOP").font(.system(size: 8, weight: .semibold, design: .monospaced))
                    .tracking(2.1).foregroundStyle(secondary)
            }
            Spacer()
            Button { showEnrollment = true } label: {
                Label("Кабинет", systemImage: "person.crop.circle")
                    .font(.system(size: 12, weight: .semibold)).foregroundStyle(.white)
                    .padding(.horizontal, 12).padding(.vertical, 8)
                    .modifier(NativeGlass(tint: sky.opacity(0.13), interactive: true))
            }.buttonStyle(DesignButton())
            HStack(spacing: 7) {
                Image(systemName: "point.3.connected.trianglepath.dotted").foregroundStyle(sky)
                Text(model.isTrust ? "TRUSTTUNNEL / HTTP/2" : "OPENFLUX DIRECT").font(small).tracking(0.8)
            }.foregroundStyle(.white.opacity(0.9)).padding(.horizontal, 14).padding(.vertical, 9)
                .modifier(NativeGlass(tint: sky.opacity(0.14)))
        }.padding(.horizontal, 33).padding(.top, 34).padding(.bottom, 11)
    }

    var hero: some View {
        VStack(spacing: 8) {
            Orb(link: model.link).frame(height: 236)
            HStack(spacing: 7) {
                Circle().fill(model.link.tint).frame(width: 6, height: 6)
                    .shadow(color: model.link.tint.opacity(0.85), radius: 5)
                Text(model.link == .online ? "ПРОКСИ АКТИВЕН" : "ЛОКАЛЬНЫЙ SOCKS5")
                    .font(small).tracking(1.7)
            }.foregroundStyle(model.link.tint)
            Text(model.link.title)
                .font(.system(size: 27, weight: .semibold, design: .rounded))
                .minimumScaleFactor(0.60)
                .lineLimit(1).foregroundStyle(.white)
                .accessibilityAddTraits(.isHeader)
            Text(model.link.detail)
                .font(.system(size: 13))
                .foregroundStyle(secondary).multilineTextAlignment(.center)
                .frame(minHeight: 32)
                .fixedSize(horizontal: false, vertical: true)
            connectionControl.padding(.top, 7)
        }
        .padding(.bottom, 5)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.22), value: model.link)
    }

    @ViewBuilder var connectionControl: some View {
        if #available(macOS 26, *) {
            GlassEffectContainer(spacing: 15) { actionButton }
        } else { actionButton }
    }

    var actionButton: some View {
        Button(action: model.toggle) {
            HStack(spacing: 10) {
                if model.link.spinning {
                    ProgressView().controlSize(.small).tint(.white)
                } else {
                    Image(systemName: model.link == .online ? "stop.fill" : "power")
                        .font(.system(size: 15, weight: .semibold))
                }
                Text(model.link.action).font(.system(size: 15, weight: .semibold))
            }
            .foregroundStyle(.white)
            .frame(width: 194, height: 44)
            .modifier(NativeGlass(tint: model.link.tint.opacity(0.45), interactive: true))
            .contentShape(Capsule())
        }
        .buttonStyle(DesignButton())
        .disabled(model.networkState == .stopping)
        .keyboardShortcut(.return, modifiers: [.command])
    }

    var configuration: some View {
        VStack(alignment: .leading, spacing: 15) {
            HStack(spacing: 9) {
                Image(systemName: "slider.horizontal.3")
                    .font(.system(size: 15, weight: .semibold)).foregroundStyle(sky)
                Text("Подключение").font(.system(size: 17, weight: .semibold)).foregroundStyle(.white)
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
        .background {
            RoundedRectangle(cornerRadius: 23)
                .fill(Color(red: 0.081, green: 0.141, blue: 0.232).opacity(0.86))
        }
        .overlay {
            RoundedRectangle(cornerRadius: 23)
                .strokeBorder(LinearGradient(colors: [sky.opacity(0.22), .white.opacity(0.04), .white.opacity(0.12)],
                                             startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 1)
                .allowsHitTesting(false)
        }
        .shadow(color: .black.opacity(0.36), radius: 24, x: 0, y: 14)
    }

    func input<F: View>(_ label: String, icon: String, @ViewBuilder content: () -> F) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(label).font(small).tracking(1.05).foregroundStyle(secondary)
                .accessibilityHidden(true)
            HStack(spacing: 10) {
                Image(systemName: icon).foregroundStyle(sky.opacity(0.72)).frame(width: 18)
                content().font(.system(size: 13, weight: .regular, design: .monospaced))
                    .foregroundStyle(.white)
            }.padding(.horizontal, 12).frame(height: 39)
                .background(.black.opacity(0.21), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.white.opacity(0.12), lineWidth: 1).allowsHitTesting(false))
        }
    }

    var bottomBar: some View {
        HStack(spacing: 13) {
            HStack(spacing: 7) {
                Image(systemName: "arrow.triangle.branch").foregroundStyle(sky.opacity(0.83))
                Text(model.isTrust ? "TCP · DNS через сервер" : "TCP/IPv4").font(small).foregroundStyle(.white.opacity(0.85))
            }
            Rectangle().fill(.white.opacity(0.17)).frame(width: 1, height: 13)
            Text("Не системный VPN").font(.system(size: 11)).foregroundStyle(secondary)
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
                HStack(spacing: 7) {
                    Image(systemName: copied ? "checkmark" : "document.on.document")
                        .font(.system(size: 10, weight: .semibold))
                    Text(copied ? "Скопировано" : "127.0.0.1:1081").font(small)
                }.foregroundStyle(sky).padding(.horizontal, 11).padding(.vertical, 6)
                    .background(sky.opacity(0.08), in: Capsule())
                    .overlay(Capsule().strokeBorder(sky.opacity(0.18), lineWidth: 1).allowsHitTesting(false))
            }.buttonStyle(DesignButton()).accessibilityLabel("Скопировать адрес SOCKS5")
        }.padding(.horizontal, 34).padding(.bottom, 17).padding(.top, 11)
    }
}

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow!
    private let model = TunnelModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        let args = CommandLine.arguments
        if args.contains("--trusttunnel") { model.isTrust = true }
        let view = NSHostingView(rootView: Dashboard(model: model))
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 930, height: 607),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                          backing: .buffered, defer: false)
        window.title = "FireTunnel"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.appearance = NSAppearance(named: .darkAqua)
        window.toolbar = nil
        window.isMovableByWindowBackground = true
        window.backgroundColor = NSColor(red: 0.025, green: 0.052, blue: 0.096, alpha: 1)
        window.contentMinSize = NSSize(width: 850, height: 575)
        window.contentView = view
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
        if args.contains("--smoke-test") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) {
                self.verifyWindow()
                print("FIRETUNNEL_LIQUID_GLASS_WINDOW_OK")
                fflush(stdout)
                NSApp.terminate(nil)
            }
        } else if let i = args.firstIndex(of: "--capture"), args.indices.contains(i+1) {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                self.verifyWindow()
                self.capture(path: args[i+1])
                NSApp.terminate(nil)
            }
        }
    }

    private func verifyWindow() {
        guard window.isVisible, window.contentView?.bounds.width ?? 0 >= 850,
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
