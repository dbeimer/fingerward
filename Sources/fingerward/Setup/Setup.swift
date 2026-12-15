// Configuración: cada paso se comprueba al abrir la ventana. Los pendientes muestran el texto exacto
// para copiarlo, y los que editan archivos lo hacen también con un botón, como en 1Password.
// Se abre sola mientras ssh no use Fingerward, y siempre desde el icono de la barra de menú.
import AppKit
import CryptoKit
import SwiftUI

// MARK: - Pasos

private let begin = "# fingerward", end = "# /fingerward"

/// La ruta del socket con ~ (ssh) o $HOME (shell), para que el bloque sirva aunque cambie el usuario.
private func socket(home homeWord: String) -> String {
    listenPath.hasPrefix(home + "/") ? homeWord + listenPath.dropFirst(home.count) : listenPath
}
var sshBlock: String { "Host *\n  IdentityAgent \"\(socket(home: "~"))\"" }
var shellLine: String { "export SSH_AUTH_SOCK=\"\(socket(home: "$HOME"))\"" }

/// El bloque tal como queda en el archivo, que es también lo que se muestra para copiar.
func marked(_ block: String) -> String { "\(begin)\n\(block)\n\(end)" }

/// Añade `block` entre marcadores, una sola vez, guardando antes una copia del archivo.
/// `atTop`: en ~/.ssh/config gana el primer valor, así que el bloque va al principio.
func addBlock(_ block: String, to path: String, atTop: Bool) throws {
    // Si existe y no se puede leer (permisos, no es texto) se falla: reescribirlo borraría su contenido.
    let current = FileManager.default.fileExists(atPath: path) ? try String(contentsOfFile: path, encoding: .utf8) : ""
    if current.components(separatedBy: "\n").contains(begin) { return }
    if !current.isEmpty { try current.write(toFile: path + ".fingerward-backup", atomically: true, encoding: .utf8) }
    try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                            withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let marked = marked(block) + "\n"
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

/// Como `ssh-keygen -l`: SHA256 de la llave pública en base64, sin relleno.
func fingerprint(_ blob: [UInt8]) -> String {
    "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
}

func publicKeyLine(_ key: VaultKey) -> String { "ssh-ed25519 " + Data(key.blob).base64EncodedString() }

/// Llave con la que git firma los commits, si es una de las del vault.
func gitSigningKey(_ keys: [VaultKey]) -> VaultKey? {
    guard gitConfig("gpg.format") == "ssh", gitConfig("commit.gpgsign") == "true" else { return nil }
    let configured = gitConfig("user.signingkey")
    return keys.first { configured == "key::" + publicKeyLine($0) }
}

/// Los mismos comandos que ejecuta `setGitSigningKey`, para copiarlos.
func gitCommands(_ key: VaultKey) -> String {
    """
    git config --global gpg.format ssh
    git config --global user.signingkey "key::\(publicKeyLine(key))"
    git config --global commit.gpgsign true
    """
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
    @Published var tab = 0 // 0 = configuración, 1 = llaves
    @Published var unlocked = Vault.shared.isUnlocked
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
                self.unlocked = Vault.shared.isUnlocked
            }
        }
    }

    func fix(_ action: () throws -> Void) {
        do { try action(); error = nil } catch { self.error = error.localizedDescription }
        refresh()
    }
}

struct SetupView: View {
    @ObservedObject var model: SetupModel
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Picker("", selection: $model.tab) {
                Text(t("Setup")).tag(0)
                Text(t("SSH Keys")).tag(1)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .frame(maxWidth: .infinity)
            .padding(.bottom, 16)
            if model.tab == 0 { setupTab } else { keysTab }
            if let error = model.error {
                Label(error, systemImage: "xmark.octagon.fill")
                    .font(.system(size: 11)).foregroundStyle(.red).padding(.top, 8)
            }
            HStack {
                Spacer()
                Button(t("Done"), action: close).keyboardShortcut(.defaultAction)
            }
            .padding(.top, 16)
        }
        .padding(24)
        .frame(width: 540)
        .background(VibrancyBackground().ignoresSafeArea())
        .animation(.easeInOut(duration: 0.2), value: model.ssh)
        .animation(.easeInOut(duration: 0.2), value: model.shell)
        .animation(.easeInOut(duration: 0.2), value: model.signingKey?.name)
    }

    @ViewBuilder private var setupTab: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(t("Set up Fingerward")).font(.system(size: 17, weight: .semibold))
            Text(t("Fingerward checks each step again whenever you come back to this window."))
                .font(.system(size: 12)).foregroundStyle(.secondary)
                .padding(.top, 4).padding(.bottom, 12)
            bwStep
            Divider()
            Step(done: model.ssh, title: t("SSH uses Fingerward"), detail: "~/.ssh/config") {
                Text(t("Add this at the top of %@:", "~/.ssh/config"))
                CodeBlock(code: marked(sshBlock))
                EditButton(note: t("A backup of the file is kept.")) {
                    model.fix { try addBlock(sshBlock, to: sshConfigPath, atTop: true) }
                }
            }
            Divider()
            shellStep
            Divider()
            gitStep
            if model.bitwardenAgent {
                Divider()
                Step(done: false, warning: true, title: t("Bitwarden's SSH agent is on"), detail: "") {
                    Text(t("Turn it off in Bitwarden → Settings → SSH agent, so nothing signs without Fingerward."))
                }
            }
        }
    }

    @ViewBuilder private var keysTab: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(t("SSH Keys")).font(.system(size: 17, weight: .semibold))
            Text(t("The keys from your Bitwarden vault that Fingerward offers to ssh and git."))
                .font(.system(size: 12)).foregroundStyle(.secondary)
                .padding(.top, 4).padding(.bottom, 12)
            HStack(spacing: 10) {
                Image(systemName: model.unlocked ? "lock.open.fill" : "lock.fill")
                    .font(.system(size: 13))
                    .foregroundStyle(model.unlocked ? .green : .secondary)
                    .frame(width: 16)
                Text(model.unlocked ? t("Unlocked: keys are in memory until you lock your Mac.")
                                    : t("Locked: the next signature asks for Touch ID or your master password."))
                    .font(.system(size: 12))
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                if model.unlocked {
                    Button(t("Lock Now")) { Vault.shared.lockVault(); model.refresh() }
                }
            }
            .padding(12)
            .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.05)))
            .padding(.bottom, 4)
            if model.keys.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Text(t("Your keys appear here after the first unlock. To unlock, run in Terminal:"))
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                    CodeBlock(code: "ssh -T git@github.com")
                }
                .padding(.vertical, 12)
            } else {
                ForEach(model.keys.indices, id: \.self) { i in
                    if i > 0 { Divider() }
                    KeyRow(key: model.keys[i], signing: model.signingKey?.blob == model.keys[i].blob)
                }
            }
            Divider().padding(.bottom, 10)
            Text(t("To offer a key only to some servers, add a custom field “hosts” to its item in Bitwarden, e.g. github.com. Only Ed25519 keys without a passphrase are supported; other keys are skipped."))
                .font(.system(size: 11)).foregroundStyle(.tertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder private var bwStep: some View {
        switch model.bw {
        case .none:
            Step(done: false, title: "Bitwarden CLI", detail: "") {
                ProgressView().controlSize(.small)
            }
        case .some(.none):
            Step(done: false, title: "Bitwarden CLI", detail: "") {
                Text(t("Fingerward reads your keys through it. Install it and log in, in Terminal:"))
                CodeBlock(code: "brew install bitwarden-cli\nbw login")
            }
        case .some(.some(let account)) where account.isEmpty:
            Step(done: false, title: "Bitwarden CLI", detail: "") {
                Text(t("Log in to Bitwarden in Terminal:"))
                CodeBlock(code: "bw login")
            }
        case .some(.some(let account)):
            Step(done: true, title: "Bitwarden CLI", detail: t("Logged in as %@", account)) {}
        }
    }

    @ViewBuilder private var shellStep: some View {
        let title = t("Terminal and signed commits")
        if let profile = shellProfile {
            let name = "~/" + (profile as NSString).lastPathComponent
            Step(done: model.shell, title: title, detail: name) {
                Text(t("Add this to %@, then open a new terminal:", name))
                CodeBlock(code: marked(shellLine))
                EditButton(note: t("A backup of the file is kept.")) {
                    model.fix { try addBlock(shellLine, to: profile, atTop: false) }
                }
            }
        } else {
            Step(done: false, title: title, detail: "") {
                Text(t("Add this to your shell profile, then open a new terminal:"))
                CodeBlock(code: shellLine)
            }
        }
    }

    @ViewBuilder private var gitStep: some View {
        let title = t("Sign git commits (optional)")
        if let key = model.signingKey {
            Step(done: true, title: title, detail: t("Signing with %@", key.name)) {}
        } else if model.keys.isEmpty {
            Step(done: false, title: title, detail: "") {
                Text(t("Your keys appear here after the first unlock. To unlock, run in Terminal:"))
                CodeBlock(code: "ssh -T git@github.com")
            }
        } else {
            let key = model.keys[min(model.chosenKey, model.keys.count - 1)]
            Step(done: false, title: title, detail: "") {
                Picker(t("Key:"), selection: $model.chosenKey) {
                    ForEach(model.keys.indices, id: \.self) { Text(model.keys[$0].name).tag($0) }
                }
                .fixedSize()
                CodeBlock(code: gitCommands(key))
                EditButton(note: t("Changes your global git configuration.")) {
                    model.fix { setGitSigningKey(key) }
                }
            }
        }
    }
}

/// Un paso: icono de estado, título y, si falta hacerlo, las instrucciones debajo.
private struct Step<Content: View>: View {
    let done: Bool
    var warning = false
    let title: String
    let detail: String
    @ViewBuilder let content: () -> Content

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: done ? "checkmark.circle.fill" : warning ? "exclamationmark.triangle.fill" : "circle.dashed")
                .font(.system(size: 16))
                .foregroundStyle(done ? .green : warning ? .orange : .secondary)
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline) {
                    Text(title).font(.system(size: 13, weight: .semibold))
                    Spacer()
                    if done { Text(detail).font(.system(size: 11)).foregroundStyle(.secondary) }
                }
                if !done {
                    VStack(alignment: .leading, spacing: 8, content: content)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(.vertical, 12)
    }
}

/// Texto para pegar: monoespaciado, seleccionable, con desplazamiento lateral y botón de copiar.
private struct CodeBlock: View {
    let code: String

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            ScrollView(.horizontal, showsIndicators: false) {
                Text(code)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .fixedSize()
                    .padding(.vertical, 10)
                    .padding(.leading, 12)
                    .padding(.trailing, 8)
            }
            CopyButton(text: code, title: t("Copy")).padding(6)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.05)))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.primary.opacity(0.1)))
    }
}

/// Copia `text` y durante un momento muestra "Copiado".
private struct CopyButton: View {
    let text: String
    let title: String
    @State private var copied = false

    var body: some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
            copied = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
        } label: {
            Label(copied ? t("Copied") : title, systemImage: copied ? "checkmark" : "doc.on.doc")
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(copied ? Color.green : Color.secondary)
                .padding(.horizontal, 8).padding(.vertical, 4)
                .background(Capsule().fill(Color.primary.opacity(0.07)))
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }
}

/// Una llave: nombre, huella, servidores a los que se ofrece y último uso.
private struct KeyRow: View {
    let key: VaultKey
    let signing: Bool

    private var lastUse: String {
        guard let date = Vault.shared.lastUse(of: key.blob) else { return t("Not used since Fingerward started") }
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = Locale(identifier: appLanguage)
        return t("Used %@", formatter.localizedString(for: date, relativeTo: Date()))
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "key.fill")
                .font(.system(size: 13))
                .foregroundStyle(.secondary)
                .frame(width: 28, height: 28)
                .background(RoundedRectangle(cornerRadius: 7).fill(Color.primary.opacity(0.07)))
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(key.name).font(.system(size: 13, weight: .semibold))
                    Tag(text: "ED25519", color: .secondary)
                    if signing { Tag(text: t("Git signing"), color: .accentColor) }
                }
                Text(fingerprint(key.blob))
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Group {
                    Label(key.hosts.isEmpty ? t("Any other server") : key.hosts.joined(separator: ", "),
                          systemImage: "server.rack")
                    Label(lastUse, systemImage: "clock")
                }
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            CopyButton(text: publicKeyLine(key), title: t("Copy public key"))
        }
        .padding(.vertical, 12)
    }
}

private struct Tag: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.system(size: 9.5, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 5).padding(.vertical, 1.5)
            .background(RoundedRectangle(cornerRadius: 4).fill(color.opacity(0.12)))
    }
}

/// "Editar automáticamente", con una nota a la izquierda sobre lo que toca.
private struct EditButton: View {
    let note: String
    let action: () -> Void

    var body: some View {
        HStack {
            Text(note).font(.system(size: 11)).foregroundStyle(.tertiary)
            Spacer()
            Button(t("Edit Automatically"), action: action).buttonStyle(.borderedProminent)
        }
    }
}

final class SetupWindow: NSObject, NSWindowDelegate {
    private static var current: SetupWindow?
    private let window: NSWindow
    private let model = SetupModel()

    static func show(tab: Int = 0) {
        if current == nil { current = SetupWindow() }
        current?.model.tab = tab
        current?.model.refresh() // también si la ventana se abre sin recibir el foco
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
        // A 16 pt y peso medio la huella se distingue; con el tamaño por defecto sus líneas se emborronan.
        let icon = NSImage(systemSymbolName: "touchid", accessibilityDescription: "Fingerward")?
            .withSymbolConfiguration(.init(pointSize: 16, weight: .medium))
        icon?.isTemplate = true // blanco o negro según la barra
        item.button?.image = icon
        let menu = NSMenu()
        for (title, action) in [(t("Set Up Fingerward…"), #selector(setUp)), (t("SSH Keys…"), #selector(showKeys)),
                                (t("Lock Now"), #selector(lockNow))] {
            menu.addItem(withTitle: title, action: action, keyEquivalent: "").target = self
        }
        item.menu = menu
    }

    @objc private func setUp() { SetupWindow.show() }
    @objc private func showKeys() { SetupWindow.show(tab: 1) }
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
        // Mismo resultado que `ssh-keygen -lf` sobre esta llave.
        && fingerprint([UInt8](Data(base64Encoded: "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl")!))
            == "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
}

/// git firma con la llave elegida y se reconoce como configurado.
private func gitSigningTest() -> Bool {
    let keys = [VaultKey(name: "a", blob: [1, 2], signer: nil), VaultKey(name: "b", blob: [3, 4], signer: nil)]
    guard gitSigningKey(keys) == nil else { return false }
    setGitSigningKey(keys[1])
    return gitSigningKey(keys)?.name == "b"
}
#endif
