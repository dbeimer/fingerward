// Averigua qué se está firmando y quién lo pide, para mostrarlo en la ventana de aprobación.
import CryptoKit
import Darwin
import Foundation

struct Approval {
    let appName: String      // app que origina la petición: Terminal, Code, Ghostty…
    let appPath: String?     // bundle .app, para su icono
    let action: String       // "usar la llave", "firmar un commit con"…
    let keyName: String
    let symbol: String       // SF Symbol de la tarjeta de detalle
    let summary: String      // una línea: "push · github.com · user/repo.git"
    let verified: Bool?      // nil = no aplica, false = no se pudo comprobar el contenido
    let body: String         // detalle completo para el área de texto

    var title: String { "\(action) «\(keyName)»" }
    var rememberKey: String { (appPath ?? appName) + "|" + keyName }
}

// MARK: - Procesos

func peerPid(_ fd: Int32) -> pid_t {
    var pid: pid_t = 0
    var size = socklen_t(MemoryLayout<pid_t>.size)
    getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size)
    return pid
}

func parentPid(_ pid: pid_t) -> pid_t {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard pid > 0, sysctl(&mib, 4, &info, &size, nil, 0) == 0 else { return 0 }
    return info.kp_eproc.e_ppid
}

/// Ruta del ejecutable y argv, vía KERN_PROCARGS2: argc, ruta, relleno y luego los argumentos.
func processInfo(_ pid: pid_t) -> (path: String, args: [String]) {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard pid > 0, sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return ("", []) }
    var buf = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0 else { return ("", []) }
    let argc = Int(buf.withUnsafeBytes { $0.load(as: Int32.self) })
    var i = 4
    while i < size, buf[i] != 0 { i += 1 }
    let path = String(decoding: buf[4..<i], as: UTF8.self)
    while i < size, buf[i] == 0 { i += 1 }
    var args: [String] = []
    while args.count < argc, i < size {
        let start = i
        while i < size, buf[i] != 0 { i += 1 }
        args.append(String(decoding: buf[start..<i], as: UTF8.self))
        i += 1
    }
    return (path, args)
}

func processArgs(_ pid: pid_t) -> [String] { processInfo(pid).args }

func processName(_ pid: pid_t) -> String {
    processArgs(pid).first.map { ($0 as NSString).lastPathComponent } ?? "pid \(pid)"
}

func workingDirectory(_ pid: pid_t) -> String? {
    var info = proc_vnodepathinfo()
    let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
    let path = withUnsafeBytes(of: info.pvi_cdir.vip_path) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    if path.isEmpty { return nil }
    return path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
}

/// "ssh ← git ← zsh ← Terminal"
func processChain(_ pid: pid_t) -> String {
    var names: [String] = []
    var current = pid
    while current > 1, names.count < 5 {
        let args = processArgs(current)
        guard let first = args.first else { break } // proceso de otro usuario (login): fin de la cadena
        let name = (first as NSString).lastPathComponent
        names.append(name.hasPrefix("-") ? String(name.dropFirst()) : name) // "-zsh" = shell de login
        current = parentPid(current)
    }
    return names.joined(separator: " ← ")
}

/// Primera app (.app) entre los ancestros del proceso. Toma el bundle más externo,
/// así "Code Helper.app" dentro de "Visual Studio Code.app" cuenta como Code.
func requestingApp(_ pid: pid_t) -> (name: String, path: String?) {
    var current = pid
    var root = pid
    for _ in 0..<15 where current > 1 {
        let path = processInfo(current).path
        if let range = path.range(of: ".app/") {
            let bundle = String(path[..<range.lowerBound]) + ".app"
            return (appName(bundle), bundle)
        }
        root = current
        current = parentPid(current)
    }
    if let bundle = appMentioned(in: processArgs(root)) { return (appName(bundle), bundle) }
    return (processName(parentPid(pid)), nil)
}

func appName(_ bundle: String) -> String {
    Bundle(path: bundle)?.object(forInfoDictionaryKey: "CFBundleName") as? String
        ?? ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
}

/// Terminales que corren como servicio, sin .app entre los ancestros
/// (p. ej. `python -m eurus.terminals.host`): busca en /Applications una app cuyo
/// nombre aparezca como palabra en el comando del proceso raíz.
/// ponytail: heurística por nombre; si no coincide nada se muestra el proceso padre.
func appMentioned(in args: [String]) -> String? {
    let words = Set(args.joined(separator: " ").lowercased()
        .split { !$0.isLetter && !$0.isNumber }.map(String.init))
    let apps = (try? FileManager.default.contentsOfDirectory(atPath: "/Applications")) ?? []
    return apps.first { app in
        let name = (app as NSString).deletingPathExtension.lowercased().replacingOccurrences(of: " ", with: "")
        return app.hasSuffix(".app") && name.count >= 3 && words.contains(name)
    }.map { "/Applications/" + $0 }
}

/// Destino de un `ssh`: el primer argumento que no es opción ni valor de opción.
/// ponytail: heurística sobre argv; si falla solo se pierde el host en la ventana.
func sshTarget(_ args: [String]) -> (destination: String, host: String, command: String)? {
    let optionsWithValue = Set("BbcDEeFIiJLlmOoPpQRSWw")
    var i = 1
    while i < args.count {
        let arg = args[i]
        if arg == "--" { i += 1; break }
        guard arg.hasPrefix("-"), arg.count > 1 else { break }
        if arg.count == 2, optionsWithValue.contains(arg.last!) { i += 1 }
        i += 1
    }
    guard i < args.count else { return nil }
    let host = args[i].split(separator: "@").last.map(String.init) ?? args[i]
    return (args[i], host, args[(i + 1)...].joined(separator: " "))
}

// MARK: - Descripción

func describe(data: [UInt8], keyName: String, client: pid_t) -> Approval {
    let app = requestingApp(client)
    let parent = parentPid(client)
    let folder = workingDirectory(parent) ?? workingDirectory(client) ?? "?"
    let chain = processChain(client)

    if data.starts(with: Array("SSHSIG".utf8)) {
        return describeSignature(data, keyName: keyName, client: client, app: app, folder: folder, chain: chain)
    }

    // Autenticación SSH: el dato firmado no dice nada útil, así que se describe el comando.
    let target = sshTarget(processArgs(client))
    let host = target?.host ?? "?"
    let remote = target?.command ?? ""
    let repo = remote.split(separator: " ").last.map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "'\"")) } ?? ""
    let (symbol, summary): (String, String)
    if remote.contains("git-receive-pack") { (symbol, summary) = ("arrow.up.circle.fill", "push · \(host) · \(repo)") }
    else if remote.contains("git-upload-pack") { (symbol, summary) = ("arrow.down.circle.fill", "pull · \(host) · \(repo)") }
    else { (symbol, summary) = ("terminal.fill", target?.destination ?? host) }

    let command = processArgs(parent).joined(separator: " ")
    let body = """
    Comando:   \(command.isEmpty ? processName(parent) : command)
    Carpeta:   \(folder)
    Servidor:  \(host)
    Remoto:    \(remote.isEmpty ? "sesión interactiva" : remote)
    Procesos:  \(chain)
    """
    return Approval(appName: app.name, appPath: app.path, action: "usar la llave", keyName: keyName,
                    symbol: symbol, summary: summary, verified: nil, body: body)
}

/// Firma SSHSIG (git commit/tag, ssh-keygen -Y sign): el agente solo recibe el hash del contenido.
/// Se lee el archivo que ssh-keygen está firmando y se comprueba que su hash coincide.
private func describeSignature(_ data: [UInt8], keyName: String, client: pid_t,
                               app: (name: String, path: String?), folder: String, chain: String) -> Approval {
    var r = Reader(bytes: data, pos: 6)
    let namespace = r.string().map { String(decoding: $0, as: UTF8.self) } ?? "?"
    _ = r.string() // reservado
    let hashAlgorithm = r.string().map { String(decoding: $0, as: UTF8.self) } ?? "?"
    let expectedHash = r.string() ?? []

    var content: String?
    if let path = processArgs(client).last,
       let file = FileManager.default.contents(atPath: path), file.count <= 4 * 1024 * 1024 {
        let hash: [UInt8]
        switch hashAlgorithm {
        case "sha512": hash = Array(SHA512.hash(data: file))
        case "sha256": hash = Array(SHA256.hash(data: file))
        default: hash = []
        }
        if !hash.isEmpty, hash == expectedHash {
            content = String(data: file, encoding: .utf8) ?? "(contenido binario, \(file.count) bytes)"
        }
    }

    // Commit y tag: el mensaje va después de la primera línea vacía.
    let message = content?.components(separatedBy: "\n\n").dropFirst().first?
        .split(separator: "\n").first.map(String.init) ?? ""
    let isTag = content?.hasPrefix("object ") == true
    let action: String
    let summary: String
    if namespace == "git" {
        action = isTag ? "firmar un tag con" : "firmar un commit con"
        summary = message.isEmpty ? (folder as NSString).lastPathComponent : message
    } else {
        action = "firmar datos (\(namespace)) con"
        summary = (processArgs(client).last as NSString?)?.lastPathComponent ?? namespace
    }
    let body = "Carpeta:   \(folder)\nProcesos:  \(chain)\n\n"
        + (content ?? "No se pudo leer el contenido que se firma.\nHash \(hashAlgorithm): \(Data(expectedHash).base64EncodedString())")
    return Approval(appName: app.name, appPath: app.path, action: action, keyName: keyName,
                    symbol: "signature", summary: summary, verified: content != nil, body: body)
}
