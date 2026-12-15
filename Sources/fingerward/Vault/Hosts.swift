// Qué llaves se ofrecen a cada servidor, sin archivos ni bloques en ~/.ssh/config.
// La regla vive en Bitwarden: un campo personalizado "hosts" en el elemento de la llave SSH,
// con nombres o patrones separados por comas, p. ej. "github.com" o "203.0.113.10, *.example.com".
import Darwin
import Foundation

/// Reglas del campo "hosts" (o "host") de un elemento de Bitwarden.
func hostRules(_ fields: [[String: Any]]) -> [String] {
    fields
        .filter { ["hosts", "host"].contains(($0["name"] as? String)?.lowercased() ?? "") }
        .compactMap { $0["value"] as? String }
        .flatMap { $0.split { $0 == "," || $0.isWhitespace } }
        .map { $0.lowercased() }
}

/// Nombres con los que el cliente `ssh` identifica a su servidor: el destino tal como se escribió
/// y el HostName que resulta de ~/.ssh/config. Vacío si el cliente no es `ssh` (p. ej. firma de git).
func destinationNames(client: pid_t) -> [String] {
    let args = processArgs(client)
    guard let first = args.first, (first as NSString).lastPathComponent == "ssh",
          let target = sshTarget(args) else { return [] }
    var names = [target.host.lowercased()]
    if let resolved = resolvedHostName(target.host) { names.append(resolved) }
    return names
}

/// `ssh -G` aplica ~/.ssh/config y devuelve el HostName real de un alias.
private func resolvedHostName(_ host: String) -> String? {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
    process.arguments = ["-G", host]
    let out = Pipe()
    process.standardOutput = out
    process.standardError = FileHandle.nullDevice
    guard (try? process.run()) != nil else { return nil }
    let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    process.waitUntilExit()
    return text.split(separator: "\n").first { $0.hasPrefix("hostname ") }.map { String($0.dropFirst(9)).lowercased() }
}

/// Llaves cuyo campo "hosts" coincide con el servidor. Si ninguna coincide, solo las que no
/// tienen regla: una llave de GitHub nunca se ofrece a otro servidor.
func keys(_ all: [VaultKey], for destination: [String]) -> [VaultKey] {
    guard !destination.isEmpty else { return all }
    let matching = all.filter { key in
        key.hosts.contains { pattern in destination.contains { fnmatch(pattern, $0, 0) == 0 } }
    }
    return matching.isEmpty ? all.filter { $0.hosts.isEmpty } : matching
}

#if DEBUG
/// test.sh: reglas de selección por servidor.
func hostsSelfTest() -> Bool {
    let github = VaultKey(name: "github", blob: [1], signer: nil, hosts: ["github.com"])
    let vps = VaultKey(name: "vps", blob: [2], signer: nil, hosts: ["203.0.113.10", "*.example.com"])
    let general = VaultKey(name: "general", blob: [3], signer: nil)
    let all = [github, vps, general]
    let names: ([VaultKey]) -> [String] = { $0.map(\.name) }
    return names(keys(all, for: ["github.com"])) == ["github"]
        && names(keys(all, for: ["web.example.com"])) == ["vps"]
        && names(keys(all, for: ["myserver", "203.0.113.10"])) == ["vps"]   // alias resuelto
        && names(keys(all, for: ["otro.com"])) == ["general"]
        && names(keys(all, for: [])) == ["github", "vps", "general"]          // firma de git: todas
        && hostRules([["name": "Hosts", "value": "GitHub.com, 1.2.3.4"]]) == ["github.com", "1.2.3.4"]
}
#endif
