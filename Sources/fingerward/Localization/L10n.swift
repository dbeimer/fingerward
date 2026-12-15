// Traducción con el mecanismo nativo: un Localizable.strings por idioma (en.lproj, es.lproj…)
// en el bundle de recursos que SwiftPM deja junto al binario. La clave es el texto en inglés.
// Para agregar un idioma basta copiar en.lproj; ver "Languages" en el README.
import Foundation

/// Bundle de traducciones que SwiftPM deja junto al binario.
private let resources: Bundle? = {
    // ponytail: no se usa Bundle.module porque aborta el proceso si falta el bundle de recursos;
    // así un binario copiado solo sigue funcionando, en inglés (las claves).
    let executable = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
    let folders = [Bundle.main.bundleURL, executable.deletingLastPathComponent()]
    guard let resources = folders.lazy
        .compactMap({ Bundle(url: $0.appendingPathComponent("fingerward_fingerward.bundle")) }).first else {
        log("sin bundle de traducciones junto al binario: textos en inglés")
        return nil
    }
    return resources
}()

/// Idioma elegido: FINGERWARD_LANG si está, si no los idiomas del sistema en orden de preferencia.
/// Si ninguno está traducido, inglés. También se usa para formatear fechas.
let appLanguage: String = {
    guard let resources else { return "en" }
    let wanted = env["FINGERWARD_LANG"].map { [$0] } ?? Locale.preferredLanguages
    let available = ["en"] + resources.localizations.filter { $0 != "en" } // inglés primero: es el de reserva
    return Bundle.preferredLocalizations(from: available, forPreferences: wanted).first ?? "en"
}()

private let strings = resources?.path(forResource: appLanguage, ofType: "lproj").flatMap(Bundle.init(path:))

/// Texto traducido. `args` rellena los %@ y %1$@ de la traducción.
func t(_ key: String, _ args: CVarArg...) -> String {
    let text = strings?.localizedString(forKey: key, value: nil, table: nil) ?? key
    return args.isEmpty ? text : String(format: text, arguments: args)
}
