// "Desbloquear con Touch ID", como 1Password: tras desbloquear con la contraseña maestra,
// las llaves se guardan cifradas en disco con una llave del Secure Enclave que solo
// funciona con una huella registrada. Tras bloquear la pantalla basta Touch ID.
// Al reiniciar el Mac, o si cambian las huellas, se vuelve a pedir la contraseña maestra.
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication

enum Enclave {
    static var keyURL: URL { URL(fileURLWithPath: "\(home)/.ssh/fingerward.enclave") }
    static var vaultURL: URL { URL(fileURLWithPath: "\(home)/.ssh/fingerward.vault") }

    /// Hay llaves guardadas de este arranque del Mac y el Secure Enclave está disponible.
    static var canUnlock: Bool {
        guard SecureEnclave.isAvailable,
              FileManager.default.fileExists(atPath: keyURL.path),
              let data = try? Data(contentsOf: vaultURL),
              let file = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              file["boot"] as? Int == bootTime() else { return false }
        return true
    }

    static func save(_ keys: [VaultKey]) throws {
        let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl())
        let payload: [[String: String]] = keys.compactMap { key in
            key.signer.map { ["name": key.name, "blob": Data(key.blob).base64EncodedString(),
                              "seed": $0.rawRepresentation.base64EncodedString()] }
        }
        // ECIES: llave efímera + acuerdo con la llave del Enclave → AES-GCM.
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: enclaveKey.publicKey)
        let box = try AES.GCM.seal(try JSONSerialization.data(withJSONObject: payload),
                                   using: derive(secret, ephemeral.publicKey))
        let file: [String: Any] = [
            "boot": bootTime(),
            "ephemeral": ephemeral.publicKey.x963Representation.base64EncodedString(),
            "box": box.combined!.base64EncodedString(),
        ]
        try enclaveKey.dataRepresentation.write(to: keyURL, options: .atomic)
        try JSONSerialization.data(withJSONObject: file).write(to: vaultURL, options: .atomic)
        for url in [keyURL, vaultURL] { chmod(url.path, 0o600) }
    }

    /// `context` debe venir ya autenticado con Touch ID; así no se pide la huella dos veces.
    static func load(context: LAContext?) throws -> [VaultKey] {
        let keyData = try Data(contentsOf: keyURL)
        guard let file = try JSONSerialization.jsonObject(with: Data(contentsOf: vaultURL)) as? [String: Any],
              let ephemeralText = file["ephemeral"] as? String, let ephemeralData = Data(base64Encoded: ephemeralText),
              let boxText = file["box"] as? String, let boxData = Data(base64Encoded: boxText)
        else { throw VaultError.bw("Archivo de llaves guardadas dañado.") }

        let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: keyData, authenticationContext: context)
        let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralData)
        let secret = try enclaveKey.sharedSecretFromKeyAgreement(with: ephemeral)
        let plain = try AES.GCM.open(try AES.GCM.SealedBox(combined: boxData), using: derive(secret, ephemeral))

        let entries = try JSONSerialization.jsonObject(with: plain) as? [[String: String]] ?? []
        return entries.compactMap { entry in
            guard let name = entry["name"],
                  let blob = entry["blob"].flatMap({ Data(base64Encoded: $0) }),
                  let seed = entry["seed"].flatMap({ Data(base64Encoded: $0) }),
                  let signer = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else { return nil }
            return VaultKey(name: name, blob: [UInt8](blob), signer: signer)
        }
    }

    private static func accessControl() -> SecAccessControl {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage, .biometryCurrentSet]
        #if DEBUG
        if env["FINGERWARD_TEST_NO_BIOMETRY"] != nil { flags = [.privateKeyUsage] } // solo test.sh
        #endif
        return SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil)!
    }

    private static func derive(_ secret: SharedSecret, _ ephemeral: P256.KeyAgreement.PublicKey) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephemeral.x963Representation,
                                       sharedInfo: Data("fingerward v1".utf8), outputByteCount: 32)
    }

    private static func bootTime() -> Int {
        var boot = timeval()
        var size = MemoryLayout<timeval>.size
        sysctlbyname("kern.boottime", &boot, &size, nil, 0)
        return boot.tv_sec
    }
}

#if DEBUG
/// test.sh: guardar y recuperar llaves con el Secure Enclave real, sin biometría.
func enclaveSelfTest() -> Bool {
    let signer = Curve25519.Signing.PrivateKey()
    let blob = sshString("ssh-ed25519") + sshString([UInt8](signer.publicKey.rawRepresentation))
    do {
        try Enclave.save([VaultKey(name: "prueba", blob: blob, signer: signer)])
        guard Enclave.canUnlock, let loaded = try Enclave.load(context: nil).first,
              loaded.name == "prueba", loaded.blob == blob,
              let signature = try loaded.signer?.signature(for: Data("hola".utf8)),
              signer.publicKey.isValidSignature(signature, for: Data("hola".utf8)) else { return false }
        return true
    } catch {
        log("enclave: \(error)")
        return false
    }
}
#endif
