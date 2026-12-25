import CryptoKit
import Darwin
import Foundation

public enum V2VaultTransferPackError: Error, Equatable, Sendable {
    case legacyVaultNotSupported
    case missingAccessEnvelope
    case missingObjectPool
    case entryIsNotRegularFile
    case entryTooLarge
    case tooManyEntries
    case notATransferPack
    case unsupportedVersion
    case invalidEntryCount
    case invalidEntryPath
    case entriesOutOfOrder
    case entryDigestMismatch
    case packDigestMismatch
    case missingTrailer
    case trailingBytes
    case truncated
    case destinationExists
    case readFailed
    case writeFailed
    case syncFailed
    case publishFailed
}

/// Copies a whole v2 vault into one `.hzpack` file and back, without decrypting
/// anything. Spec: Docs/V2-VAULT-TRANSFER-PACK.md; reference:
/// Scripts/vault_format_reference/hzpack.py.
///
/// The pack carries `vault.hanzala` and every opaque `objects/` file, whichever
/// access path owns it, so a concealed vault, its cover objects and its recovery
/// anchors travel with the visible one and the pack shows no more than the vault
/// directory already does. It stores no timestamps, permissions or other names.
///
/// The SHA-256 digests only detect a damaged or truncated file. They are not an
/// authenticity check: anyone can rebuild a pack with fresh digests. Authenticity
/// comes from the AEAD on every object, which `V2VaultSessionLifecycle
/// .verifyVaultIntegrity` checks after the new copy is unlocked.
public enum V2VaultTransferPack {
    public static let fileExtension = "hzpack"
    public static let version: UInt32 = 1
    public static let maximumEntryCount = 1_000_000
    public static let maximumEnvelopeByteCount = 1_048_576
    public static let maximumObjectByteCount = 8 + 24 + 16 + V2PoolObjectCodec.maximumPlaintextByteCount

    static let magic = Data("HZPACK01".utf8)
    static let trailerMagic = Data("HZPEND01".utf8)
    static let legacyIndexName = VaultLayout.encryptedIndexName
    static let poolPrefix = V2StorageLayout.poolDirectoryName + "/"
    static let copyChunkByteCount = 1024 * 1024

    public struct Progress: Equatable, Sendable {
        public let completedBytes: UInt64
        public let totalBytes: UInt64
    }

    /// The structure of a checked pack. It names no file and no access path.
    public struct Summary: Equatable, Sendable {
        public let entryCount: Int
        public let contentByteCount: UInt64
    }

    // MARK: - Export

    /// Writes a new pack at `destination`, which must not exist yet.
    ///
    /// Call it while the vault is unlocked and idle (no import, removal or
    /// password change running), so the pool cannot change during the copy.
    @discardableResult
    public static func export(
        vaultAt root: URL,
        to destination: URL,
        progress: ((Progress) -> Void)? = nil
    ) throws -> Summary {
        let entries = try collectEntries(in: root)
        let total = entries.reduce(UInt64(0)) { $0 + $1.size }
        let output = try OutputFile(creatingNew: destination)
        var keep = false
        defer {
            output.close()
            if !keep { unlink(destination.path) }
        }

        var whole = SHA256()
        func emit(_ data: Data) throws {
            whole.update(data: data)
            try output.write(data)
        }

        var header = magic
        header.appendBigEndian(version)
        header.appendBigEndian(UInt32(entries.count))
        try emit(header)

        var completed: UInt64 = 0
        for entry in entries {
            let input = try InputFile(openingRegularFileAt: entry.url)
            defer { input.close() }
            guard input.size == entry.size, entry.size <= limit(forPath: entry.path) else {
                throw V2VaultTransferPackError.entryTooLarge
            }
            let content = try input.readAll(limit: Int(entry.size))
            let name = Data(entry.path.utf8)
            var record = Data()
            record.appendBigEndian(UInt16(name.count))
            record.append(name)
            record.appendBigEndian(UInt64(content.count))
            record.append(Data(SHA256.hash(data: content)))
            try emit(record)
            try emit(content)
            completed += UInt64(content.count)
            progress?(Progress(completedBytes: completed, totalBytes: total))
        }

        try output.write(trailerMagic + Data(whole.finalize()))
        try output.sync()
        keep = true
        return Summary(entryCount: entries.count, contentByteCount: total)
    }

    // MARK: - Check and import

    /// Checks the whole pack without a password and without writing anything.
    @discardableResult
    public static func verify(packAt url: URL) throws -> Summary {
        try read(packAt: url, sink: nil)
    }

    /// Checks the whole pack, then writes it as a new vault directory at
    /// `destination`, which must not exist yet. Nothing appears at `destination`
    /// unless every entry and the trailer check out on the second read too.
    @discardableResult
    public static func importPack(
        at url: URL,
        asNewVaultAt destination: URL,
        progress: ((Progress) -> Void)? = nil
    ) throws -> Summary {
        let summary = try verify(packAt: url)
        guard !pathEntryExists(destination) else {
            throw V2VaultTransferPackError.destinationExists
        }

        let parent = destination.deletingLastPathComponent()
        let staging = parent.appendingPathComponent(".hanzala-transfer-stage-\(UUID().uuidString)", isDirectory: true)
        guard mkdir(staging.path, 0o700) == 0 else { throw V2VaultTransferPackError.writeFailed }
        var published = false
        defer { if !published { removeStaging(staging) } }

        let pool = staging.appendingPathComponent(V2StorageLayout.poolDirectoryName, isDirectory: true)
        guard mkdir(pool.path, 0o700) == 0 else { throw V2VaultTransferPackError.writeFailed }

        var completed: UInt64 = 0
        try read(packAt: url) { path, content in
            let target = staging.appendingPathComponent(path, isDirectory: false)
            let output = try OutputFile(creatingNew: target)
            defer { output.close() }
            try output.write(content)
            try output.sync()
            completed += UInt64(content.count)
            progress?(Progress(completedBytes: completed, totalBytes: summary.contentByteCount))
        }
        try syncDirectory(pool)
        try syncDirectory(staging)
        try publish(staging, as: destination)
        published = true
        try syncDirectory(parent)
        return summary
    }

    // MARK: - Reading

    @discardableResult
    static func read(packAt url: URL, sink: ((String, Data) throws -> Void)?) throws -> Summary {
        let input = try InputFile(openingRegularFileAt: url)
        defer { input.close() }
        var whole = SHA256()
        func take(_ count: Int, hashed: Bool = true) throws -> Data {
            let data = try input.read(exactly: count)
            if hashed { whole.update(data: data) }
            return data
        }

        let header = try take(magic.count + 8)
        guard header.prefix(magic.count) == magic else { throw V2VaultTransferPackError.notATransferPack }
        guard header.bigEndianUInt32(at: magic.count) == version else {
            throw V2VaultTransferPackError.unsupportedVersion
        }
        let count = Int(header.bigEndianUInt32(at: magic.count + 4))
        guard count >= 1, count <= maximumEntryCount else { throw V2VaultTransferPackError.invalidEntryCount }

        var previous: Data?
        var sawEnvelope = false
        var contentBytes: UInt64 = 0
        for _ in 0..<count {
            let nameLength = Int(try take(2).bigEndianUInt16(at: 0))
            guard (1...255).contains(nameLength) else { throw V2VaultTransferPackError.invalidEntryPath }
            let rawName = try take(nameLength)
            guard let path = String(data: rawName, encoding: .utf8) else {
                throw V2VaultTransferPackError.invalidEntryPath
            }
            let entryLimit = try validatedLimit(forPath: path)
            if let previous, !previous.lexicographicallyPrecedes(rawName) {
                throw V2VaultTransferPackError.entriesOutOfOrder
            }
            previous = rawName
            let sizeAndDigest = try take(40)
            let size = sizeAndDigest.bigEndianUInt64(at: 0)
            guard size <= UInt64(entryLimit) else { throw V2VaultTransferPackError.entryTooLarge }
            let content = try take(Int(size))
            guard Data(SHA256.hash(data: content)) == sizeAndDigest.subdata(in: 8..<40) else {
                throw V2VaultTransferPackError.entryDigestMismatch
            }
            if path == V2StorageLayout.accessEnvelopeName { sawEnvelope = true }
            contentBytes += size
            try sink?(path, content)
        }

        let trailer = try take(trailerMagic.count + 32, hashed: false)
        guard trailer.prefix(trailerMagic.count) == trailerMagic else {
            throw V2VaultTransferPackError.missingTrailer
        }
        guard trailer.suffix(32) == Data(whole.finalize()) else {
            throw V2VaultTransferPackError.packDigestMismatch
        }
        guard try input.isAtEnd() else { throw V2VaultTransferPackError.trailingBytes }
        guard sawEnvelope else { throw V2VaultTransferPackError.missingAccessEnvelope }
        return Summary(entryCount: count, contentByteCount: contentBytes)
    }

    // MARK: - Entries

    struct Entry {
        let path: String
        let url: URL
        let size: UInt64
    }

    static func collectEntries(in root: URL) throws -> [Entry] {
        guard !pathEntryExists(root.appendingPathComponent(legacyIndexName)) else {
            throw V2VaultTransferPackError.legacyVaultNotSupported
        }
        let envelope = V2StorageLayout.accessEnvelopeURL(in: root)
        guard let envelopeSize = regularFileSize(at: envelope) else {
            throw V2VaultTransferPackError.missingAccessEnvelope
        }
        let pool = V2StorageLayout.poolURL(in: root)
        guard isRealDirectory(pool) else { throw V2VaultTransferPackError.missingObjectPool }

        var entries = [Entry(path: V2StorageLayout.accessEnvelopeName, url: envelope, size: envelopeSize)]
        let names: [String]
        do {
            names = try FileManager.default.contentsOfDirectory(atPath: pool.path)
        } catch {
            throw V2VaultTransferPackError.readFailed
        }
        for name in names where V2OpaqueObjectName.isValid(name) {
            let url = V2StorageLayout.objectURL(named: name, in: root)
            guard let size = regularFileSize(at: url) else { throw V2VaultTransferPackError.entryIsNotRegularFile }
            entries.append(Entry(path: poolPrefix + name, url: url, size: size))
        }
        guard entries.count <= maximumEntryCount else { throw V2VaultTransferPackError.tooManyEntries }
        return entries.sorted { Data($0.path.utf8).lexicographicallyPrecedes(Data($1.path.utf8)) }
    }

    static func limit(forPath path: String) -> Int {
        (try? validatedLimit(forPath: path)) ?? 0
    }

    static func validatedLimit(forPath path: String) throws -> Int {
        if path == V2StorageLayout.accessEnvelopeName { return maximumEnvelopeByteCount }
        if path.hasPrefix(poolPrefix), V2OpaqueObjectName.isValid(String(path.dropFirst(poolPrefix.count))) {
            return maximumObjectByteCount
        }
        throw V2VaultTransferPackError.invalidEntryPath
    }

    // MARK: - File helpers

    private static func pathEntryExists(_ url: URL) -> Bool {
        var status = stat()
        return lstat(url.path, &status) == 0
    }

    private static func regularFileSize(at url: URL) -> UInt64? {
        var status = stat()
        guard lstat(url.path, &status) == 0, (status.st_mode & S_IFMT) == S_IFREG else { return nil }
        return UInt64(status.st_size)
    }

    private static func isRealDirectory(_ url: URL) -> Bool {
        var status = stat()
        return lstat(url.path, &status) == 0 && (status.st_mode & S_IFMT) == S_IFDIR
    }

    private static func syncDirectory(_ url: URL) throws {
        let descriptor = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard descriptor >= 0 else { throw V2VaultTransferPackError.syncFailed }
        defer { closeDescriptor(descriptor) }
        guard fsync(descriptor) == 0 else { throw V2VaultTransferPackError.syncFailed }
    }

    private static func publish(_ staging: URL, as destination: URL) throws {
        // RENAME_EXCL: never replace anything that appeared at the destination.
        guard renamex_np(staging.path, destination.path, UInt32(RENAME_EXCL)) == 0 else {
            throw errno == EEXIST
                ? V2VaultTransferPackError.destinationExists
                : V2VaultTransferPackError.publishFailed
        }
    }

    private static func removeStaging(_ staging: URL) {
        try? FileManager.default.removeItem(at: staging)
    }
}

// MARK: - Descriptor-backed files

private func closeDescriptor(_ descriptor: Int32) {
    _ = Darwin.close(descriptor)
}

private final class InputFile {
    private let descriptor: Int32
    let size: UInt64
    private var isClosed = false

    init(openingRegularFileAt url: URL) throws {
        let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW)
        guard descriptor >= 0 else { throw V2VaultTransferPackError.readFailed }
        var status = stat()
        guard fstat(descriptor, &status) == 0, (status.st_mode & S_IFMT) == S_IFREG else {
            closeDescriptor(descriptor)
            throw V2VaultTransferPackError.entryIsNotRegularFile
        }
        self.descriptor = descriptor
        self.size = UInt64(status.st_size)
    }

    func read(exactly count: Int) throws -> Data {
        var data = Data(count: count)
        var filled = 0
        while filled < count {
            let want = min(count - filled, V2VaultTransferPack.copyChunkByteCount)
            let got = data.withUnsafeMutableBytes { buffer -> Int in
                Darwin.read(descriptor, buffer.baseAddress!.advanced(by: filled), want)
            }
            if got < 0, errno == EINTR { continue }
            guard got > 0 else {
                throw got == 0 ? V2VaultTransferPackError.truncated : V2VaultTransferPackError.readFailed
            }
            filled += got
        }
        return data
    }

    func readAll(limit: Int) throws -> Data {
        try read(exactly: limit)
    }

    func isAtEnd() throws -> Bool {
        var byte: UInt8 = 0
        while true {
            let got = Darwin.read(descriptor, &byte, 1)
            if got < 0, errno == EINTR { continue }
            guard got >= 0 else { throw V2VaultTransferPackError.readFailed }
            return got == 0
        }
    }

    func close() {
        guard !isClosed else { return }
        isClosed = true
        closeDescriptor(descriptor)
    }
}

private final class OutputFile {
    private let descriptor: Int32
    private var isClosed = false

    init(creatingNew url: URL) throws {
        let descriptor = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else {
            throw errno == EEXIST
                ? V2VaultTransferPackError.destinationExists
                : V2VaultTransferPackError.writeFailed
        }
        self.descriptor = descriptor
    }

    func write(_ data: Data) throws {
        try data.withUnsafeBytes { buffer in
            var written = 0
            while written < buffer.count {
                let result = Darwin.write(descriptor, buffer.baseAddress!.advanced(by: written), buffer.count - written)
                if result < 0, errno == EINTR { continue }
                guard result > 0 else { throw V2VaultTransferPackError.writeFailed }
                written += result
            }
        }
    }

    func sync() throws {
        guard fsync(descriptor) == 0 else { throw V2VaultTransferPackError.syncFailed }
    }

    func close() {
        guard !isClosed else { return }
        isClosed = true
        closeDescriptor(descriptor)
    }
}

// MARK: - Big-endian helpers

private extension Data {
    mutating func appendBigEndian<T: FixedWidthInteger>(_ value: T) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }

    func bigEndianValue<T: FixedWidthInteger>(at offset: Int, as type: T.Type) -> T {
        var value: T = 0
        for byte in self[(startIndex + offset)..<(startIndex + offset + MemoryLayout<T>.size)] {
            value = (value << 8) | T(byte)
        }
        return value
    }

    func bigEndianUInt16(at offset: Int) -> UInt16 { bigEndianValue(at: offset, as: UInt16.self) }
    func bigEndianUInt32(at offset: Int) -> UInt32 { bigEndianValue(at: offset, as: UInt32.self) }
    func bigEndianUInt64(at offset: Int) -> UInt64 { bigEndianValue(at: offset, as: UInt64.self) }
}
