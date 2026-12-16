// Ventana de aprobación al estilo de 1Password: app que pide → Bitwarden, qué se pide,
// detalle plegable con el contenido, y Touch ID integrado. Con el vault bloqueado pide
// la contraseña maestra, que también cuenta como aprobación.
import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

private let approvalLock = NSLock()

/// Bloquea el hilo del socket hasta que el usuario aprueba o rechaza.
func requestApproval(_ approval: Approval) -> Bool {
    #if DEBUG
    // Solo para test.sh; el binario release no lee esta variable.
    if let answer = env["FINGERWARD_TEST_APPROVE"] { return answer == "1" }
    #endif
    approvalLock.lock(); defer { approvalLock.unlock() } // una ventana a la vez
    if Vault.shared.isRemembered(approval.rememberKey) { return true }

    let done = DispatchSemaphore(value: 0)
    var approved = false
    var remember = false
    DispatchQueue.main.async {
        ApprovalWindow.present(approval) { ok, keep in
            approved = ok
            remember = keep
            done.signal()
        }
    }
    done.wait()
    if approved, remember { Vault.shared.remember(approval.rememberKey) }
    return approved
}

// MARK: - Modelo

final class ApprovalModel: ObservableObject {
    let approval: Approval
    @Published var context = LAContext() // se renueva si macOS cancela Touch ID
    @Published var paused = false        // Touch ID en pausa: la ventana perdió el foco
    @Published var locked: Bool          // pide la contraseña maestra
    @Published var touchIDUnlock: Bool   // bloqueado, pero Touch ID puede abrir las llaves guardadas
    @Published var password = ""
    @Published var busy = false
    @Published var error: String?
    @Published var expanded = false
    @Published var remember = false
    var reject: () -> Void = {}
    var unlock: () -> Void = {}
    var usePassword: () -> Void = {}
    var resume: () -> Void = {}

    init(_ approval: Approval) {
        self.approval = approval
        let isUnlocked = Vault.shared.isUnlocked
        let biometrics = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        let canUseTouchID = !isUnlocked && biometrics && Enclave.canUnlock
        touchIDUnlock = canUseTouchID
        locked = !isUnlocked && !canUseTouchID
    }
}

// MARK: - Vista

private let bitwardenApp = "/Applications/Bitwarden.app"

struct ApprovalView: View {
    @ObservedObject var model: ApprovalModel
    private var a: Approval { model.approval }

    var body: some View {
        VStack(spacing: 18) {
            Text(t("Authorize access to Bitwarden"))
                .font(.system(size: 17, weight: .semibold))

            VStack(spacing: 10) {
                HStack(spacing: 0) {
                    AppIcon(path: a.appPath, fallback: "terminal.fill")
                    Connector()
                    AppIcon(path: FileManager.default.fileExists(atPath: bitwardenApp) ? bitwardenApp : nil,
                            fallback: "key.fill")
                }
                boldArgs(a.action.sentence, a.appName, a.keyName, a.action.namespace)
                    .font(.system(size: 13))
                    .multilineTextAlignment(.center)
            }

            details

            if !model.locked {
                Toggle(t("Remember for %@ until lock", a.appName), isOn: $model.remember)
                    .toggleStyle(.checkbox)
                    .font(.system(size: 12))
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            footer
        }
        .padding(.horizontal, 24)
        .padding(.top, 28)
        .padding(.bottom, 20)
        .frame(width: 440)
        .background(VibrancyBackground().ignoresSafeArea())
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.15)) { model.expanded.toggle() }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(.degrees(model.expanded ? 90 : 0))
                    Image(systemName: a.symbol)
                        .font(.system(size: 18))
                        .foregroundStyle(.secondary)
                    Text(a.summary)
                        .font(.system(size: 13, weight: .medium))
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 4)
                    if let verified = a.verified {
                        Image(systemName: verified ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(verified ? .green : .orange)
                            .help(verified ? t("Content verified: this is exactly what gets signed")
                                           : t("Could not verify the content"))
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if model.expanded {
                Divider()
                ScrollView {
                    Text(a.body)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                }
                .frame(height: 190)
            }
        }
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.04)))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.primary.opacity(0.12)))
    }

    @ViewBuilder private var footer: some View {
        if model.locked {
            VStack(alignment: .leading, spacing: 10) {
                SecureField(t("Bitwarden master password"), text: $model.password)
                    .textFieldStyle(.roundedBorder)
                    .disabled(model.busy)
                    .onSubmit { model.unlock() }
                if let error = model.error {
                    Text(error).font(.system(size: 11)).foregroundStyle(.red)
                }
                HStack {
                    Button(t("Deny")) { model.reject() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    if model.busy { ProgressView().controlSize(.small) }
                    Button(t("Unlock and authorize")) { model.unlock() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.password.isEmpty || model.busy)
                }
            }
        } else {
            HStack {
                Button(t("Deny")) { model.reject() }.keyboardShortcut(.cancelAction)
                if model.touchIDUnlock {
                    Button(t("Use password")) { model.usePassword() }
                        .buttonStyle(.link)
                        .font(.system(size: 12))
                }
                Spacer()
                if model.paused {
                    Button { model.resume() } label: { boldArgs(t("Continue with %@"), "Touch ID") }
                        .buttonStyle(.link)
                        .font(.system(size: 13))
                } else {
                    boldArgs(model.touchIDUnlock ? t("Unlock with %@") : t("Authorize with %@"), "Touch ID")
                        .font(.system(size: 13))
                }
                TouchIDView(context: model.context)
                    .id(ObjectIdentifier(model.context)) // nuevo sensor con cada contexto
                    .frame(width: 30, height: 30)
            }
        }
    }
}

/// Texto traducido con sus argumentos (%@, %1$@, %2$@…) en negrita, en el orden que pida cada idioma.
private func boldArgs(_ format: String, _ args: String...) -> Text {
    var text = Text(verbatim: "")
    var rest = Substring(format)
    var next = 0 // para los %@ sin número
    while let hole = rest.range(of: #"%(\d\$)?@"#, options: .regularExpression) {
        let index = rest[hole].dropFirst().first?.wholeNumberValue.map { $0 - 1 } ?? next
        next += 1
        text = text + Text(verbatim: String(rest[..<hole.lowerBound]))
            + Text(verbatim: args.indices.contains(index) ? args[index] : "").bold()
        rest = rest[hole.upperBound...]
    }
    return text + Text(verbatim: String(rest))
}

private struct AppIcon: View {
    let path: String?
    let fallback: String

    var body: some View {
        Group {
            if let path {
                Image(nsImage: NSWorkspace.shared.icon(forFile: path)).resizable()
            } else {
                Image(systemName: fallback)
                    .font(.system(size: 26))
                    .foregroundStyle(.secondary)
                    .frame(width: 56, height: 56)
                    .background(RoundedRectangle(cornerRadius: 12).fill(Color.primary.opacity(0.08)))
            }
        }
        .frame(width: 56, height: 56)
    }
}

private struct Connector: View {
    var body: some View {
        HStack(spacing: 0) {
            Rectangle().fill(Color.secondary.opacity(0.5)).frame(width: 18, height: 1)
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 14))
                .foregroundStyle(.white, .green)
            Rectangle().fill(Color.secondary.opacity(0.5)).frame(width: 18, height: 1)
        }
    }
}

/// Fondo translúcido con vibrancy, como los paneles del sistema.
struct VibrancyBackground: NSViewRepresentable {
    func makeNSView(context _: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .hudWindow
        view.blendingMode = .behindWindow
        view.state = .active // translúcido también cuando la ventana no tiene el foco
        return view
    }
    func updateNSView(_: NSVisualEffectView, context _: Context) {}
}

private struct TouchIDView: NSViewRepresentable {
    let context: LAContext
    func makeNSView(context _: Context) -> LAAuthenticationView { LAAuthenticationView(context: context, controlSize: .small) }
    func updateNSView(_: LAAuthenticationView, context _: Context) {}
    // Sin esto SwiftUI usa el tamaño intrínseco del sensor, que es mayor y se sale de la ventana.
    func sizeThatFits(_: ProposedViewSize, nsView _: LAAuthenticationView, context _: Context) -> CGSize? {
        CGSize(width: 30, height: 30)
    }
}

// MARK: - Ventana

/// Desde macOS 14 la activación es cooperativa: una app en segundo plano puede no recibir el foco
/// aunque lo pida. Se pide igual y la ventana se pone delante de todas, tenga o no el foco.
func bringToFront(_ window: NSWindow) {
    if #available(macOS 14, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
    window.makeKeyAndOrderFront(nil)
    window.orderFrontRegardless()
}

final class ApprovalWindow: NSObject, NSWindowDelegate {
    private static var current: ApprovalWindow?
    private static let timeout: TimeInterval = 120

    private let model: ApprovalModel
    private let completion: (Bool, Bool) -> Void
    private let panel: NSPanel
    private var timer: Timer?
    private var finished = false

    static func present(_ approval: Approval, completion: @escaping (_ approved: Bool, _ remember: Bool) -> Void) {
        let window = ApprovalWindow(approval, completion)
        current = window
        window.show()
    }

    private init(_ approval: Approval, _ completion: @escaping (Bool, Bool) -> Void) {
        model = ApprovalModel(approval)
        self.completion = completion
        panel = NSPanel(contentRect: .zero, styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
        super.init()

        panel.titlebarAppearsTransparent = true
        panel.titleVisibility = .hidden
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            panel.standardWindowButton(button)?.isHidden = true
        }
        panel.isMovableByWindowBackground = true
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.level = .floating
        panel.hidesOnDeactivate = false // si otra app toma el foco, la ventana sigue visible
        panel.isReleasedWhenClosed = false
        panel.delegate = self

        let hosting = NSHostingController(rootView: ApprovalView(model: model))
        hosting.sizingOptions = [.preferredContentSize] // la ventana crece al desplegar el detalle
        panel.contentViewController = hosting

        model.reject = { [weak self] in self?.finish(false) }
        model.unlock = { [weak self] in self?.unlock() }
        model.usePassword = { [weak self] in self?.switchToPassword(error: nil) }
        model.resume = { [weak self] in self?.resumeTouchID() }
    }

    private func show() {
        panel.center()
        bringToFront(panel)
        timer = Timer.scheduledTimer(withTimeInterval: Self.timeout, repeats: false) { [weak self] _ in self?.finish(false) }
        if !model.locked {
            // Tras el primer layout, para que el sensor ya esté en la ventana.
            DispatchQueue.main.async { self.startTouchID() }
        }
    }

    private func startTouchID() {
        // Con biometría el sensor se muestra dentro de la ventana.
        // Sin ella (tapa cerrada) macOS pide la contraseña del Mac en su propio diálogo.
        let context = model.context
        let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        context.evaluatePolicy(policy, localizedReason: model.approval.touchIDReason) { ok, error in
            DispatchQueue.main.async {
                if self.finished || self.model.locked || context !== self.model.context { return }
                guard ok else {
                    let code = (error as? LAError)?.code
                    log("Touch ID sin aprobación (\(code.map { "\($0.rawValue)" } ?? "?")): \(error?.localizedDescription ?? "?")")
                    // Solo es rechazo lo que hace la persona: cancelar o fallar la huella. Lo demás
                    // (la ventana sin foco, el sistema, otra autenticación) pausa y se retoma al volver a ella.
                    switch code {
                    case .userCancel?, .authenticationFailed?: return self.finish(false)
                    default: return self.pauseTouchID()
                    }
                }
                guard self.model.touchIDUnlock else { return self.finish(true) }
                do {
                    try Vault.shared.unlockWithTouchID(context: context)
                    self.finish(true)
                } catch {
                    log("Touch ID no pudo abrir las llaves guardadas: \(error)")
                    self.switchToPassword(error: t("Touch ID could not open the saved keys. Use the master password."))
                }
            }
        }
    }

    private func pauseTouchID() {
        model.context.invalidate()
        model.context = LAContext()
        model.paused = true // se retoma al volver a la ventana o con "Continuar con Touch ID"
    }

    private func resumeTouchID() {
        guard model.paused, !finished, !model.locked else { return }
        model.paused = false
        DispatchQueue.main.async { self.startTouchID() } // tras crear el nuevo sensor
    }

    func windowDidBecomeKey(_ notification: Notification) { resumeTouchID() }

    private func switchToPassword(error: String?) {
        model.touchIDUnlock = false
        model.locked = true
        model.error = error
        model.context.invalidate()
    }

    private func unlock() {
        let password = model.password
        guard !password.isEmpty, !model.busy else { return }
        model.busy = true
        model.error = nil
        DispatchQueue.global().async {
            do {
                try Vault.shared.unlock(password: password)
                DispatchQueue.main.async { self.finish(true) }
            } catch {
                DispatchQueue.main.async {
                    self.model.busy = false
                    self.model.password = ""
                    self.model.error = error.localizedDescription
                }
            }
        }
    }

    func windowWillClose(_ notification: Notification) { finish(false) }

    private func finish(_ approved: Bool) {
        guard !finished else { return }
        finished = true
        timer?.invalidate()
        model.context.invalidate()
        panel.delegate = nil
        panel.close()
        Self.current = nil
        completion(approved, model.remember)
    }
}
