// fingerward: agente SSH con las llaves de Bitwarden.
// Lee las llaves del vault con `bw`, las guarda solo en memoria y pide aprobación
// con Touch ID antes de cada firma, mostrando qué se firma.
import AppKit
import Darwin
import Foundation

let env = ProcessInfo.processInfo.environment
let home = env["HOME"] ?? FileManager.default.homeDirectoryForCurrentUser.path
let listenPath = env["FINGERWARD_SOCKET"] ?? "\(home)/.ssh/fingerward.sock"

func handle(_ client: Int32) {
    defer { close(client) }
    let pid = peerPid(client)
    while let request = readMessage(client) {
        switch request[0] {
        case Msg.requestIdentities:
            let destination = destinationNames(client: pid)
            let keys = keys(Vault.shared.identities(), for: destination)
            if let host = destination.first {
                log("llaves ofrecidas a \(host): \(keys.map(\.name).joined(separator: ", "))")
            }
            writeMessage(client, [Msg.identitiesAnswer] + u32(keys.count)
                + keys.flatMap { sshString($0.blob) + sshString($0.name) })
        case Msg.signRequest:
            writeMessage(client, sign(request, client: pid) ?? [Msg.failure])
        default:
            writeMessage(client, [Msg.failure]) // añadir/quitar llaves, extensiones: no soportado
        }
    }
}

func sign(_ request: [UInt8], client: pid_t) -> [UInt8]? {
    var r = Reader(bytes: request, pos: 1)
    guard let blob = r.string(), let data = r.string() else { return nil }
    guard let name = Vault.shared.name(of: blob) else {
        log("firma rechazada sin preguntar: llave que no está en el vault [\(processChain(client))]")
        return nil
    }
    let approval = describe(data: data, keyName: name, client: client)
    let approved = requestApproval(approval)
    log("\(approved ? "aprobado" : "rechazado"): \(approval.logTitle) desde \(approval.appName) (verificado: \(approval.verified.map { "\($0)" } ?? "n/a"))")
    guard approved, let signature = Vault.shared.sign(data, with: blob) else { return nil }
    return [Msg.signResponse] + sshString(signature)
}

func startServer() {
    signal(SIGPIPE, SIG_IGN)
    umask(0o077)
    unlink(listenPath)
    let server = socket(AF_UNIX, SOCK_STREAM, 0)
    var addr = unixAddr(listenPath)
    guard withSockaddr(&addr, { bind(server, $0, $1) }) == 0, listen(server, 16) == 0 else {
        log("no pude escuchar en \(listenPath): \(String(cString: strerror(errno)))")
        exit(1)
    }
    log("escuchando en \(listenPath)")
    Thread.detachNewThread {
        while true {
            let client = accept(server, nil, nil)
            if client >= 0 { Thread.detachNewThread { handle(client) } }
        }
    }
}

/// Como 1Password: las llaves privadas se borran de memoria al bloquear la pantalla o dormir.
func lockOnScreenLockAndSleep() {
    DistributedNotificationCenter.default().addObserver(
        forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { _ in Vault.shared.lockVault() }
    NSWorkspace.shared.notificationCenter.addObserver(
        forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in Vault.shared.lockVault() }
}

#if DEBUG
if CommandLine.arguments.contains("--selftest-enclave") { exit(enclaveSelfTest() ? 0 : 1) }
if CommandLine.arguments.contains("--selftest-hosts") { exit(hostsSelfTest() ? 0 : 1) }
if CommandLine.arguments.contains("--selftest-setup") { exit(setupSelfTest() ? 0 : 1) }
if CommandLine.arguments.contains("--selftest-remember") { rememberSelfTest() }
if CommandLine.arguments.contains("--selftest-l10n") { print(t("Remember for %@ until lock", "X")); exit(0) }
#endif

// Con --log (lo usa el LaunchAgent de /Library, que no puede escribir $HOME en el plist)
// el stderr va a ~/Library/Logs/fingerward.log.
if CommandLine.arguments.contains("--log") {
    let fd = open("\(home)/Library/Logs/fingerward.log", O_WRONLY | O_CREAT | O_APPEND, 0o600)
    if fd >= 0 { dup2(fd, 2); close(fd) }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory) // sin icono en el Dock
startServer()
lockOnScreenLockAndSleep()
let statusMenu = StatusMenu()
var firstRun = !sshConfigured() // mientras ssh no use Fingerward, el agente no sirve: se abre la configuración
#if DEBUG
if env["FINGERWARD_TEST_KEYS"] != nil { firstRun = false } // test.sh
if let tab = env["FINGERWARD_TEST_SETUP_TAB"].flatMap(Int.init) { // capturas
    firstRun = false
    DispatchQueue.main.asyncAfter(deadline: .now() + 2) { SetupWindow.show(tab: tab) } // tras la firma de prueba
}
#endif
if firstRun { DispatchQueue.main.async { SetupWindow.show() } }
app.run()
