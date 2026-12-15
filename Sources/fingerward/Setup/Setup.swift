// Configuración: cada paso se comprueba al abrir la ventana y se arregla con un botón.
// Se abre sola mientras ssh no use Fingerward, y siempre desde el icono de la barra de menú.
import AppKit
import SwiftUI

// MARK: - Pasos

private let begin = "# fingerward", end = "# /fingerward"

/// La ruta del socket con ~ (ssh) o $HOME (shell), para que el bloque sirva aunque cambie el usuario.
private func socket(home homeWord: String) -> String {
    listenPath.hasPrefix(home + "/") ? homeWord + listenPath.dropFirst(home.count) : listenPath
}
var sshBlock: String { "Host *\n  IdentityAgent \"\(socket(home: "~"))\"" }
var shellLine: String { "export SSH_AUTH_SOCK=\"\(socket(home: "$HOME"))\"" }

/// Añade `block` entre marcadores, una sola vez, guardando antes una copia del archivo.
/// `atTop`: en ~/.ssh/config gana el primer valor, así que el bloque va al principio.
func addBlock(_ block: String, to path: String, atTop: Bool) throws {
    // Si existe y no se puede leer (permisos, no es texto) se falla: reescribirlo borraría su contenido.
    let current = FileManager.default.fileExists(atPath: path) ? try String(contentsOfFile: path, encoding: .utf8) : ""
    if current.components(separatedBy: "\n").contains(begin) { return }
    if !current.isEmpty { try current.write(toFile: path + ".fingerward-backup", atomically: true, encoding: .utf8) }
    try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                            withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let marked = "\(begin)\n\(block)\n\(end)\n"
    let text = atTop ? marked + (current.isEmpty ? "" : "\n" + current)
                     : current + (current.isEmpty || current.hasSuffix("\n") ? "" : "\n") + "\n" + marked
    // No atómico: si el archivo es un enlace (dotfiles), se escribe el destino y el enlace sigue.
    try text.write(toFile: path, atomically: false, encoding: .utf8)
}

/// Alguna línea activa del archivo menciona las dos palabras.
private func mentions(_ path: String, _ a: String, _ b: String) -> Bool {
    ((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(separator: "\n").contains { line in
        let l = line.trimmingCharacters(in: .whitespaces)
        return !l.hasPrefix("#") && l.localizedCaseInsensitiveContains(a) && l.contains(b)
    }
}

var sshConfigPath: String { "\(home)/.ssh/config" }
func sshConfigured() -> Bool { mentions(sshConfigPath, "IdentityAgent", "fingerward.sock") }

/// Perfil del shell del usuario. ponytail: zsh y bash; con otros se muestra la línea para copiar.
var shellProfile: String? {
    switch (String(cString: getpwuid(getuid()).pointee.pw_shell) as NSString).lastPathComponent {
    case "zsh": return "\(home)/.zshrc"
    case "bash": return "\(home)/.bash_profile"
    default: return nil
    }
}
func shellConfigured() -> Bool { shellProfile.map { mentions($0, "SSH_AUTH_SOCK", "fingerward.sock") } ?? false }

private func run(_ path: String, _ args: [String]) -> String {
    let process = Process(), out = Pipe()
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = args
    process.standardOutput = out
    process.standardError = FileHandle.nullDevice
    guard (try? process.run()) != nil else { return "" }
    let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    process.waitUntilExit()
    return text.trimmingCharacters(in: .whitespacesAndNewlines)
}

private func gitConfig(_ args: String...) -> String { run("/usr/bin/git", ["config", "--global"] + args) }

func publicKeyLine(_ key: VaultKey) -> String { "ssh-ed25519 " + Data(key.blob).base64EncodedString() }

/// Llave con la que git firma los commits, si es una de las del vault.
func gitSigningKey(_ keys: [VaultKey]) -> VaultKey? {
    guard gitConfig("gpg.format") == "ssh", gitConfig("commit.gpgsign") == "true" else { return nil }
    let configured = gitConfig("user.signingkey")
    return keys.first { configured == "key::" + publicKeyLine($0) }
}

func setGitSigningKey(_ key: VaultKey) {
    _ = gitConfig("gpg.format", "ssh")
    _ = gitConfig("user.signingkey", "key::" + publicKeyLine(key))
    _ = gitConfig("commit.gpgsign", "true")
}

/// El agente SSH de la app de Bitwarden firma sin pasar por Fingerward: hay que apagarlo.
func bitwardenAgentRunning() -> Bool {
    ["\(home)/.bitwarden-ssh-agent.sock",
     "\(home)/Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock"].contains { path in
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        defer { close(fd) }
        var addr = unixAddr(path)
        return withSockaddr(&addr) { connect(fd, $0, $1) } == 0 // un socket viejo sin nadie detrás no cuenta
    }
}

/// nil = bw no está; "" = sin sesión; si no, el correo de la cuenta.
func bwAccount() -> String? {
    guard findBW() != nil else { return nil }
    let json = (try? Vault.shared.bw(["status"])).flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]
    guard let status = json?["status"] as? String, status != "unauthenticated" else { return "" }
    return json?["userEmail"] as? String ?? "?"
}

// MARK: - Ventana

final class SetupModel: ObservableObject {
    @Published var bw: String?? = .none // .none = comprobando
    @Published var ssh = sshConfigured()
    @Published var shell = shellConfigured()
    @Published var keys: [VaultKey] = []
    @Published var signingKey: VaultKey?
    @Published var chosenKey = 0
    @Published var bitwardenAgent = false
    @Published var error: String?

    func refresh() {
        DispatchQueue.global().async {
            let bw = bwAccount(), keys = Vault.shared.identities()
            let signing = gitSigningKey(keys), agent = bitwardenAgentRunning()
            DispatchQueue.main.async {
                (self.bw, self.keys, self.signingKey, self.bitwardenAgent) = (.some(bw), keys, signing, agent)
                self.ssh = sshConfigured()
                self.shell = shellConfigured()
            }
        }
    }

    func fix(_ action: () throws -> Void) {
        do { try action(); error = nil } catch { self.error = error.localizedDescription }
        refresh()
    }
}

private func copy(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}

struct SetupView: View {
    @ObservedObject var model: SetupModel
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(t("Set up Fingerward")).font(.system(size: 17, weight: .semibold))
            bwStep
            Step(done: model.ssh, title: t("SSH uses Fingerward"),
                 detail: model.ssh ? "~/.ssh/config" : t("Adds IdentityAgent to ~/.ssh/config. A backup is kept.")) {
                Button(t("Fix")) { model.fix { try addBlock(sshBlock, to: sshConfigPath, atTop: true) } }
            }
            shellStep
            gitStep
            if model.bitwardenAgent {
                Step(done: false, warning: true, title: t("Bitwarden's SSH agent is on"),
                     detail: t("Turn it off in Bitwarden → Settings → SSH agent, so nothing signs without Fingerward.")) {}
            }
            if let error = model.error { Text(error).font(.system(size: 11)).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button(t("Done"), action: close).keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 520)
        .background(VibrancyBackground().ignoresSafeArea())
    }

    @ViewBuilder private var bwStep: some View {
        switch model.bw {
        case .none:
            Step(done: false, title: "Bitwarden CLI", detail: "…") {}
        case .some(.none):
            let command = "brew install bitwarden-cli"
            Step(done: false, title: "Bitwarden CLI", detail: t("Install it in Terminal: %@", command)) {
                Button(t("Copy")) { copy(command) }
            }
        case .some(.some(let account)) where account.isEmpty:
            Step(done: false, title: "Bitwarden CLI", detail: t("Log in in Terminal: %@", "bw login")) {
                Button(t("Copy")) { copy("bw login") }
            }
        case .some(.some(let account)):
            Step(done: true, title: "Bitwarden CLI", detail: t("Logged in as %@", account)) {}
        }
    }

    @ViewBuilder private var shellStep: some View {
        if let profile = shellProfile {
            let name = "~/" + (profile as NSString).lastPathComponent
            Step(done: model.shell, title: t("Terminal and signed commits"),
                 detail: model.shell ? name : t("Adds SSH_AUTH_SOCK to %@. Open a new terminal afterwards.", name)) {
                Button(t("Fix")) { model.fix { try addBlock(shellLine, to: profile, atTop: false) } }
            }
        } else {
            Step(done: false, title: t("Terminal and signed commits"),
                 detail: t("Add this line to your shell profile: %@", shellLine)) {
                Button(t("Copy")) { copy(shellLine) }
            }
        }
    }

    @ViewBuilder private var gitStep: some View {
        let title = t("Sign git commits (optional)")
        if let key = model.signingKey {
            Step(done: true, title: title, detail: t("Signing with %@", key.name)) {}
        } else if model.keys.isEmpty {
            Step(done: false, title: title,
                 detail: t("Your keys appear after the first unlock. Run %@ in Terminal.", "ssh -T git@github.com")) {}
        } else {
            Step(done: false, title: title, detail: t("Choose the key git signs with.")) {
                Picker("", selection: $model.chosenKey) {
                    ForEach(model.keys.indices, id: \.self) { Text(model.keys[$0].name).tag($0) }
                }
                .labelsHidden()
                .frame(width: 140)
                Button(t("Fix")) {
                    model.fix { setGitSigningKey(model.keys[min(model.chosenKey, model.keys.count - 1)]) }
                }
            }
        }
    }
}

private struct Step<Fix: View>: View {
    let done: Bool
    var warning = false
    let title: String
    let detail: String
    @ViewBuilder let fix: () -> Fix

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: done ? "checkmark.circle.fill" : warning ? "exclamationmark.triangle.fill" : "circle.dashed")
                .font(.system(size: 18))
                .foregroundStyle(done ? .green : warning ? .orange : .secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 13, weight: .medium))
                Text(detail).font(.system(size: 11)).foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if !done { fix() }
        }
    }
}

final class SetupWindow: NSObject, NSWindowDelegate {
    private static var current: SetupWindow?
    private let window: NSWindow
    private let model = SetupModel()

    static func show() {
        if current == nil { current = SetupWindow() }
        NSApp.activate(ignoringOtherApps: true)
        current?.window.makeKeyAndOrderFront(nil)
    }

    private override init() {
        window = NSWindow(contentRect: .zero, styleMask: [.titled, .closable, .fullSizeContentView],
                          backing: .buffered, defer: false)
        super.init()
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = true
        window.isReleasedWhenClosed = false
        window.delegate = self
        let hosting = NSHostingController(rootView: SetupView(model: model) { [weak self] in self?.window.close() })
        hosting.sizingOptions = [.preferredContentSize]
        window.contentViewController = hosting
        window.center()
    }

    // Al volver a la ventana (p. ej. tras `bw login` en la terminal) se comprueba todo de nuevo.
    func windowDidBecomeKey(_ notification: Notification) { model.refresh() }
    func windowWillClose(_ notification: Notification) { Self.current = nil }
}

// MARK: - Barra de menú

final class StatusMenu: NSObject {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)

    override init() {
        super.init()
        item.button?.image = NSImage(systemSymbolName: "touchid", accessibilityDescription: "Fingerward")
        let menu = NSMenu()
        for (title, action) in [(t("Set Up Fingerward…"), #selector(setUp)), (t("Lock Now"), #selector(lockNow))] {
            menu.addItem(withTitle: title, action: action, keyEquivalent: "").target = self
        }
        item.menu = menu
    }

    @objc private func setUp() { SetupWindow.show() }
    @objc private func lockNow() { Vault.shared.lockVault() }
}

#if DEBUG
/// test.sh: los bloques se añaden una sola vez, donde corresponde y con copia del original.
func setupSelfTest() -> Bool {
    let ssh = sshConfigPath, profile = "\(home)/.zshrc"
    let original = "Host viejo\n  User yo\n"
    try? FileManager.default.createDirectory(atPath: "\(home)/.ssh", withIntermediateDirectories: true)
    try? original.write(toFile: ssh, atomically: true, encoding: .utf8)
    try? "alias l=ls".write(toFile: profile, atomically: true, encoding: .utf8)
    for _ in 0..<2 {
        try? addBlock(sshBlock, to: ssh, atTop: true)
        try? addBlock(shellLine, to: profile, atTop: false)
    }
    let config = (try? String(contentsOfFile: ssh, encoding: .utf8)) ?? ""
    let rc = (try? String(contentsOfFile: profile, encoding: .utf8)) ?? ""
    return config.hasPrefix(begin + "\nHost *\n") && config.hasSuffix(original)
        && config.components(separatedBy: begin + "\n").count == 2 && mentions(ssh, "IdentityAgent", "fingerward.sock")
        && rc.hasPrefix("alias l=ls\n\n" + begin) && rc.components(separatedBy: begin + "\n").count == 2
        && mentions(profile, "SSH_AUTH_SOCK", "fingerward.sock")
        && (try? String(contentsOfFile: ssh + ".fingerward-backup", encoding: .utf8)) == original
        && gitSigningTest()
}

/// git firma con la llave elegida y se reconoce como configurado.
private func gitSigningTest() -> Bool {
    let keys = [VaultKey(name: "a", blob: [1, 2], signer: nil), VaultKey(name: "b", blob: [3, 4], signer: nil)]
    guard gitSigningKey(keys) == nil else { return false }
    setGitSigningKey(keys[1])
    return gitSigningKey(keys)?.name == "b"
}
#endif
