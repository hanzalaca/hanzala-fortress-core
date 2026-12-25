import XCTest
@testable import HanzalaomatorCore

/// The vault transfer pack (Docs/V2-VAULT-TRANSFER-PACK.md) and the whole-vault
/// integrity check, against the committed Python fixture.
final class V2VaultTransferPackTests: XCTestCase {
    /// Scripts/vault_format_reference/generate_fixture.py `PASSWORD`.
    private let fixturePassword = "correct horse battery staple"
    private let fileManager = FileManager.default
    private var scratch: URL!

    override func setUpWithError() throws {
        scratch = fileManager.temporaryDirectory.appendingPathComponent(
            "hanzala-transfer-pack-\(UUID().uuidString)",
            isDirectory: true
        )
        try fileManager.createDirectory(at: scratch, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? fileManager.removeItem(at: scratch)
    }

    // MARK: - Cross-language format

    func testPythonPackVerifiesAndSwiftExportIsByteIdentical() throws {
        let committed = try fixture("vault.hzpack")
        let summary = try V2VaultTransferPack.verify(packAt: committed)
        XCTAssertGreaterThan(summary.entryCount, 1)

        let exported = scratch.appendingPathComponent("swift.hzpack")
        let written = try V2VaultTransferPack.export(vaultAt: try fixture("vault"), to: exported)
        XCTAssertEqual(written, summary)
        XCTAssertEqual(try Data(contentsOf: exported), try Data(contentsOf: committed))
    }

    func testImportedVaultUnlocksAndIsIntact() throws {
        let restored = scratch.appendingPathComponent("restored", isDirectory: true)
        var lastProgress: V2VaultTransferPack.Progress?
        try V2VaultTransferPack.importPack(at: try fixture("vault.hzpack"), asNewVaultAt: restored) {
            lastProgress = $0
        }
        XCTAssertEqual(lastProgress?.completedBytes, lastProgress?.totalBytes)
        try assertSameFiles(restored, try fixture("vault"))

        let lifecycle = V2VaultSessionLifecycle()
        try lifecycle.open(at: restored, password: fixturePassword)
        defer { lifecycle.lock() }
        let report = try lifecycle.verifyVaultIntegrity()
        XCTAssertTrue(report.isIntact)
        XCTAssertEqual(report.checkedEntryCount, try lifecycle.listEntries().count)
        XCTAssertGreaterThan(report.checkedEntryCount, 0)
    }

    // MARK: - Damage is caught before anything is written

    func testFlippedByteIsRejectedAndNothingIsWritten() throws {
        var data = try Data(contentsOf: try fixture("vault.hzpack"))
        data[data.count / 2] ^= 0x01
        let broken = scratch.appendingPathComponent("broken.hzpack")
        try data.write(to: broken)

        XCTAssertThrowsError(try V2VaultTransferPack.verify(packAt: broken))
        let destination = scratch.appendingPathComponent("never", isDirectory: true)
        XCTAssertThrowsError(try V2VaultTransferPack.importPack(at: broken, asNewVaultAt: destination))
        XCTAssertFalse(fileManager.fileExists(atPath: destination.path))
        XCTAssertEqual(try stagingLeftovers(), [])
    }

    func testTruncatedPackIsRejected() throws {
        let data = try Data(contentsOf: try fixture("vault.hzpack"))
        let short = scratch.appendingPathComponent("short.hzpack")
        try data.prefix(data.count - 10).write(to: short)
        XCTAssertThrowsError(try V2VaultTransferPack.verify(packAt: short)) { error in
            XCTAssertEqual(error as? V2VaultTransferPackError, .truncated)
        }
    }

    func testTrailingBytesAreRejected() throws {
        var data = try Data(contentsOf: try fixture("vault.hzpack"))
        data.append(0)
        let long = scratch.appendingPathComponent("long.hzpack")
        try data.write(to: long)
        XCTAssertThrowsError(try V2VaultTransferPack.verify(packAt: long)) { error in
            XCTAssertEqual(error as? V2VaultTransferPackError, .trailingBytes)
        }
    }

    func testImportNeverReplacesAnExistingFolder() throws {
        let existing = scratch.appendingPathComponent("existing", isDirectory: true)
        try fileManager.createDirectory(at: existing, withIntermediateDirectories: false)
        XCTAssertThrowsError(
            try V2VaultTransferPack.importPack(at: try fixture("vault.hzpack"), asNewVaultAt: existing)
        ) { error in
            XCTAssertEqual(error as? V2VaultTransferPackError, .destinationExists)
        }
        XCTAssertEqual(try fileManager.contentsOfDirectory(atPath: existing.path), [])
    }

    // MARK: - Export rules

    func testExportSkipsStagingLeftoversAndRefusesLegacyVaults() throws {
        let vault = scratch.appendingPathComponent("vault", isDirectory: true)
        try fileManager.copyItem(at: try fixture("vault"), to: vault)
        let leftover = vault.appendingPathComponent("objects/.hanzala-v2-metadata-stage-X.tmp")
        try Data("partial".utf8).write(to: leftover)

        let pack = scratch.appendingPathComponent("with-leftover.hzpack")
        try V2VaultTransferPack.export(vaultAt: vault, to: pack)
        XCTAssertEqual(try Data(contentsOf: pack), try Data(contentsOf: try fixture("vault.hzpack")))

        try Data().write(to: vault.appendingPathComponent(VaultLayout.encryptedIndexName))
        XCTAssertThrowsError(
            try V2VaultTransferPack.export(vaultAt: vault, to: scratch.appendingPathComponent("legacy.hzpack"))
        ) { error in
            XCTAssertEqual(error as? V2VaultTransferPackError, .legacyVaultNotSupported)
        }
        XCTAssertFalse(fileManager.fileExists(atPath: scratch.appendingPathComponent("legacy.hzpack").path))
    }

    func testExportRefusesToOverwrite() throws {
        let pack = scratch.appendingPathComponent("taken.hzpack")
        try Data("mine".utf8).write(to: pack)
        XCTAssertThrowsError(try V2VaultTransferPack.export(vaultAt: try fixture("vault"), to: pack)) { error in
            XCTAssertEqual(error as? V2VaultTransferPackError, .destinationExists)
        }
        XCTAssertEqual(try Data(contentsOf: pack), Data("mine".utf8))
    }

    // MARK: - Integrity check

    func testIntegrityCheckNamesOnlyTheDamagedFile() throws {
        let vault = scratch.appendingPathComponent("vault", isDirectory: true)
        try fileManager.copyItem(at: try fixture("vault"), to: vault)

        let lifecycle = V2VaultSessionLifecycle()
        try lifecycle.open(at: vault, password: fixturePassword)
        defer { lifecycle.lock() }
        let entries = try lifecycle.listEntries()
        let victim = try XCTUnwrap(entries.first)

        let objectURL = V2StorageLayout.objectURL(named: victim.opaqueObjectName, in: vault)
        var sealed = try Data(contentsOf: objectURL)
        sealed[sealed.count - 1] ^= 0x01
        try sealed.write(to: objectURL)

        var steps: [Int] = []
        let report = try lifecycle.verifyVaultIntegrity { done, _ in steps.append(done) }
        XCTAssertEqual(report.damagedEntryIDs, [victim.id])
        XCTAssertEqual(report.checkedEntryCount, entries.count)
        XCTAssertEqual(steps, Array(1...entries.count))
    }

    func testIntegrityCheckNeedsAnUnlockedVault() {
        XCTAssertThrowsError(try V2VaultSessionLifecycle().verifyVaultIntegrity()) { error in
            XCTAssertEqual(error as? V2VaultSessionLifecycleError, .locked)
        }
    }

    // MARK: - Helpers

    private func fixture(_ name: String) throws -> URL {
        let fixtures = try XCTUnwrap(Bundle.module.url(forResource: "Fixtures", withExtension: nil))
        return fixtures
            .appendingPathComponent("v2-format-vectors", isDirectory: true)
            .appendingPathComponent(name)
    }

    private func stagingLeftovers() throws -> [String] {
        try fileManager.contentsOfDirectory(atPath: scratch.path)
            .filter { $0.hasPrefix(".hanzala-transfer-stage-") }
    }

    private func assertSameFiles(_ copy: URL, _ original: URL) throws {
        let expected = try fileManager.subpathsOfDirectory(atPath: original.path).sorted()
        XCTAssertEqual(try fileManager.subpathsOfDirectory(atPath: copy.path).sorted(), expected)
        for path in expected {
            var isDirectory: ObjCBool = false
            _ = fileManager.fileExists(atPath: original.appendingPathComponent(path).path, isDirectory: &isDirectory)
            if isDirectory.boolValue { continue }
            XCTAssertEqual(
                try Data(contentsOf: copy.appendingPathComponent(path)),
                try Data(contentsOf: original.appendingPathComponent(path)),
                path
            )
        }
    }
}
