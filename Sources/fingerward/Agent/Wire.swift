// Sockets Unix y formato de mensajes del protocolo ssh-agent (draft-miller-ssh-agent).
import Darwin
import Foundation

enum Msg {
    static let failure: UInt8 = 5
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14
}

let maxMessage = 256 * 1024

func unixAddr(_ path: String) -> sockaddr_un {
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    precondition(bytes.count < MemoryLayout.size(ofValue: addr.sun_path), "ruta de socket demasiado larga: \(path)")
    withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes) }
    return addr
}

func withSockaddr<T>(_ addr: inout sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
    withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
}

func readExact(_ fd: Int32, _ count: Int) -> [UInt8]? {
    var buf = [UInt8](repeating: 0, count: count)
    var got = 0
    while got < count {
        let n = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, count - got) }
        if n <= 0 { return nil }
        got += n
    }
    return buf
}

func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
    var sent = 0
    while sent < bytes.count {
        let n = bytes.withUnsafeBytes { write(fd, $0.baseAddress! + sent, bytes.count - sent) }
        if n <= 0 { return false }
        sent += n
    }
    return true
}

func u32(_ n: Int) -> [UInt8] {
    [UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)]
}

func sshString(_ bytes: [UInt8]) -> [UInt8] { u32(bytes.count) + bytes }
func sshString(_ text: String) -> [UInt8] { sshString(Array(text.utf8)) }

/// Un mensaje: uint32 big-endian con la longitud y luego el cuerpo.
func readMessage(_ fd: Int32) -> [UInt8]? {
    guard let header = readExact(fd, 4) else { return nil }
    let length = header.reduce(0) { $0 << 8 | Int($1) }
    guard length > 0, length <= maxMessage else { return nil }
    return readExact(fd, length)
}

@discardableResult
func writeMessage(_ fd: Int32, _ body: [UInt8]) -> Bool {
    writeAll(fd, u32(body.count) + body)
}

struct Reader {
    let bytes: [UInt8]
    var pos: Int

    mutating func u32() -> Int? {
        guard pos + 4 <= bytes.count else { return nil }
        defer { pos += 4 }
        return bytes[pos..<pos + 4].reduce(0) { $0 << 8 | Int($1) }
    }

    mutating func string() -> [UInt8]? {
        guard let n = u32(), pos + n <= bytes.count else { return nil }
        defer { pos += n }
        return Array(bytes[pos..<pos + n])
    }
}

func log(_ message: String) {
    let time = Date().formatted(Date.ISO8601FormatStyle(timeZone: .current))
    let line = message.replacingOccurrences(of: "\n", with: " ") // los nombres de proceso vienen de fuera: una entrada, una línea
    FileHandle.standardError.write(Data("\(time) [fingerward] \(line)\n".utf8))
}
