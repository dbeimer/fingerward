// Llaves SSH del vault de Bitwarden, leídas con el CLI `bw` y guardadas solo en memoria.
import CryptoKit
import Foundation
import LocalAuthentication

struct VaultKey {
    let name: String
    let blob: [UInt8] // llave pública en formato de cable SSH
    let signer: Curve25519.Signing.PrivateKey?
    var hosts: [String] = [] // campo personalizado "hosts" del elemento en Bitwarden
}

enum VaultError: LocalizedError {
    case bw(String)
    case noKeys

    var errorDescription: String? {
        switch self {
        case .bw(let message): return message
        case .noKeys: return t("The vault has no Ed25519 SSH keys.")
        }
    }
}

final class Vault {
    static let shared = Vault()

    private let lock = NSLock()
    private var unlockedKeys: [VaultKey] = [] // con llave privada; vacío = bloqueado
    private var publicKeys: [VaultKey] = []   // sin llave privada; sobrevive al bloqueo
    private var remembered: Set<String> = []  // "recordar hasta bloquear": app + llave
    private var lastUsed: [[UInt8]: Date] = [:] // última firma de cada llave, desde que arrancó el agente
    private let cacheURL = URL(fileURLWithPath: "\(home)/.ssh/fingerward.keys.json")

    private init() {
        publicKeys = loadPublicCache()
        #if DEBUG
        // Solo para test.sh: llaves desde archivos, sin bw.
        if let paths = env["FINGERWARD_TEST_KEYS"] {
            let keys = paths.split(separator: ":").compactMap { path -> VaultKey? in
                guard let pem = try? String(contentsOfFile: String(path), encoding: .utf8) else { return nil }
                return parseOpenSSHEd25519(pem, name: (String(path) as NSString).lastPathComponent)
            }
            unlockedKeys = keys
            publicKeys = keys
        }
        #endif
    }

    var isUnlocked: Bool { lock.withLock { !unlockedKeys.isEmpty } }

    /// Llaves que se anuncian a ssh. Si está bloqueado, las de la caché pública.
    func identities() -> [VaultKey] { lock.withLock { publicKeys } }

    func name(of blob: [UInt8]) -> String? { lock.withLock { publicKeys.first { $0.blob == blob }?.name } }

    func sign(_ data: [UInt8], with blob: [UInt8]) -> [UInt8]? {
        guard let signer = lock.withLock({ unlockedKeys.first { $0.blob == blob }?.signer }),
              let signature = try? signer.signature(for: data) else { return nil }
        lock.withLock { lastUsed[blob] = Date() }
        return sshString("ssh-ed25519") + sshString([UInt8](signature))
    }

    func lastUse(of blob: [UInt8]) -> Date? { lock.withLock { lastUsed[blob] } }

    /// nil = la aprobación está recordada; si no, el motivo por el que hay que preguntar, para el log.
    func whyNotRemembered(_ key: String) -> String? {
        lock.withLock {
            if unlockedKeys.isEmpty { return "vault bloqueado" }
            if remembered.contains(key) { return nil }
            return remembered.isEmpty ? "nada recordado desde el último bloqueo"
                : "no recordada para «\(key)»; recordadas: \(remembered.sorted().joined(separator: ", "))"
        }
    }
    func remember(_ key: String) { lock.withLock { _ = remembered.insert(key) } }

    func lockVault() {
        let forgotten = lock.withLock {
            defer { unlockedKeys = []; remembered = [] }
            return remembered.count
        }
        log("vault bloqueado; aprobaciones recordadas que se olvidan: \(forgotten)")
    }

    /// Desbloquea con `bw`, copia las llaves SSH a memoria y vuelve a bloquear `bw`.
    func unlock(password: String) throws {
        // ponytail: la contraseña viaja por variable de entorno, es lo que bw acepta sin TTY.
        // Vive solo lo que dura `bw unlock` (unos segundos).
        let session = String(decoding: try bw(["unlock", "--raw", "--passwordenv", "FINGERWARD_PW"], extraEnv: ["FINGERWARD_PW": password]), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        defer { _ = try? bw(["lock"]) }
        _ = try? bw(["sync", "--session", session]) // sin red se usa la copia local
        let json = try bw(["list", "items", "--session", session])

        let items = (try? JSONSerialization.jsonObject(with: json)) as? [[String: Any]] ?? []
        let keys = items.compactMap { item -> VaultKey? in
            guard let ssh = item["sshKey"] as? [String: Any], let pem = ssh["privateKey"] as? String else { return nil }
            let name = item["name"] as? String ?? t("unnamed")
            guard var key = parseOpenSSHEd25519(pem, name: name) else {
                log("llave «\(name)» ignorada: solo se soporta Ed25519 sin cifrar")
                return nil
            }
            key.hosts = hostRules(item["fields"] as? [[String: Any]] ?? [])
            return key
        }
        guard !keys.isEmpty else { throw VaultError.noKeys }

        lock.withLock {
            unlockedKeys = keys
            publicKeys = keys.map { VaultKey(name: $0.name, blob: $0.blob, signer: nil, hosts: $0.hosts) }
        }
        savePublicCache(keys)
        do { try Enclave.save(keys) } catch { log("no pude guardar las llaves para Touch ID: \(error)") }
        log("vault desbloqueado: \(keys.count) llaves")
    }

    /// Recupera las llaves guardadas con el Secure Enclave. `context` ya autenticado con Touch ID.
    func unlockWithTouchID(context: LAContext) throws {
        let keys = try Enclave.load(context: context)
        guard !keys.isEmpty else { throw VaultError.noKeys }
        lock.withLock { unlockedKeys = keys }
        log("vault desbloqueado con Touch ID: \(keys.count) llaves")
    }

    func bw(_ args: [String], extraEnv: [String: String] = [:]) throws -> Data {
        guard let bwPath = findBW() else { throw VaultError.bw(t("bw is not installed. Run “brew install bitwarden-cli” in your terminal.")) }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: bwPath)
        process.arguments = args
        process.environment = ProcessInfo.processInfo.environment.merging(extraEnv) { $1 }
        let out = Pipe(), err = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = FileHandle.nullDevice
        do { try process.run() } catch { throw VaultError.bw(t("Could not run %1$@: %2$@", bwPath, error.localizedDescription)) }
        let output = out.fileHandleForReading.readDataToEndOfFile()
        let errors = err.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let message = String(decoding: errors.isEmpty ? output : errors, as: UTF8.self)
            log("bw \(args.first ?? ""): \(message)")
            throw VaultError.bw(friendlyBWError(message))
        }
        return output
    }

    private func savePublicCache(_ keys: [VaultKey]) {
        let entries = keys.map { ["name": $0.name, "key": Data($0.blob).base64EncodedString(), "hosts": $0.hosts.joined(separator: ",")] }
        if let data = try? JSONSerialization.data(withJSONObject: entries, options: .prettyPrinted) {
            try? data.write(to: cacheURL)
        }
    }

    private func loadPublicCache() -> [VaultKey] {
        guard let data = try? Data(contentsOf: cacheURL),
              let entries = try? JSONSerialization.jsonObject(with: data) as? [[String: String]] else { return [] }
        return entries.compactMap { entry in
            guard let name = entry["name"], let key = entry["key"], let blob = Data(base64Encoded: key) else { return nil }
            let hosts = entry["hosts"].map { $0.split(separator: ",").map(String.init) } ?? []
            return VaultKey(name: name, blob: [UInt8](blob), signer: nil, hosts: hosts)
        }
    }
}

/// bw de Homebrew (Apple Silicon o Intel), o el de FINGERWARD_BW. Se busca en cada uso: puede instalarse con el agente ya corriendo.
/// ponytail: rutas fijas; bw de npm u otra ruta → FINGERWARD_BW.
func findBW() -> String? {
    ([env["FINGERWARD_BW"]].compactMap { $0 } + ["/opt/homebrew/bin/bw", "/usr/local/bin/bw"])
        .first { FileManager.default.isExecutableFile(atPath: $0) }
}

/// bw devuelve varias líneas técnicas; en la ventana basta una frase que diga qué hacer.
func friendlyBWError(_ message: String) -> String {
    let lower = message.lowercased()
    if lower.contains("decryption") || lower.contains("invalid master password") {
        return t("Could not unlock. Check the password. If it is correct, the local copy of bw is out of date: run “bw logout” and “bw login” in your terminal.")
    }
    if lower.contains("not logged in") || lower.contains("you are not logged") {
        return t("bw is not logged in. Run “bw login” in your terminal.")
    }
    let lastLine = message.split(separator: "\n").last.map(String.init) ?? message
    return lastLine.trimmingCharacters(in: .whitespaces)
}

/// Lee una llave privada "openssh-key-v1" Ed25519 sin cifrar, que es como Bitwarden las guarda.
func parseOpenSSHEd25519(_ pem: String, name: String) -> VaultKey? {
    let base64 = pem.components(separatedBy: .newlines)
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .filter { !$0.isEmpty && !$0.hasPrefix("-----") }
        .joined()
    guard let data = Data(base64Encoded: base64) else { return nil }
    let bytes = [UInt8](data)
    let magic = Array("openssh-key-v1\0".utf8)
    guard bytes.starts(with: magic) else { return nil }

    var r = Reader(bytes: bytes, pos: magic.count)
    guard r.string() == Array("none".utf8), // cifrada con passphrase: no soportada
          r.string() != nil, r.string() != nil, // kdf y sus opciones
          r.u32() == 1,
          let publicBlob = r.string(),
          let privateBlock = r.string() else { return nil }

    var p = Reader(bytes: privateBlock, pos: 0)
    guard let check = p.u32(), p.u32() == check,
          p.string() == Array("ssh-ed25519".utf8),
          p.string() != nil, // pública repetida
          let secret = p.string(), secret.count == 64, // semilla (32) + pública (32)
          let signer = try? Curve25519.Signing.PrivateKey(rawRepresentation: secret[0..<32]) else { return nil }
    return VaultKey(name: name, blob: publicBlob, signer: signer)
}
