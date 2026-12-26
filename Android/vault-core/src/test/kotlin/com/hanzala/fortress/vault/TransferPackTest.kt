package com.hanzala.fortress.vault

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import kotlin.io.path.createTempDirectory
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The `.hzpack` transfer pack and the integrity check, against the Python fixture. */
class TransferPackTest {
    private val fixture: Path = Paths.get(System.getProperty("hanzala.vectors.dir"))
    private val committedPack = fixture.resolve("vault.hzpack")
    private val fixtureVault = fixture.resolve("vault")
    private val password = Json.parseToJsonElement(Files.readString(fixture.resolve("vectors.json")))
        .jsonObject["fixtureVault"]!!.jsonObject["password"]!!.jsonPrimitive.content
    private val scratch: Path = createTempDirectory("hanzala-transfer-pack-")

    @AfterTest
    fun cleanUp() {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }

    @Test
    fun kotlinExportMatchesThePythonPackByteForByte() {
        val summary = TransferPack.verify(committedPack)
        val exported = scratch.resolve("kotlin.hzpack")
        assertEquals(summary, TransferPack.export(fixtureVault, exported))
        assertContentEquals(Files.readAllBytes(committedPack), Files.readAllBytes(exported))
    }

    @Test
    fun importedVaultUnlocksAndIsIntact() {
        val restored = scratch.resolve("restored")
        var last = 0L to -1L
        TransferPack.importPack(committedPack, restored) { done, total -> last = done to total }
        assertEquals(last.first, last.second)
        V2VaultReader(JvmSodium, restored).unlock(password).use { vault ->
            val report = vault.verifyIntegrity()
            assertTrue(report.isIntact)
            assertEquals(vault.entries.size, report.checkedEntryCount)
        }
    }

    @Test
    fun damagedPackIsRejectedAndNothingIsWritten() {
        val bytes = Files.readAllBytes(committedPack)
        bytes[bytes.size / 2] = (bytes[bytes.size / 2].toInt() xor 1).toByte()
        val broken = Files.write(scratch.resolve("broken.hzpack"), bytes)
        assertFailsWith<TransferPackException> { TransferPack.verify(broken) }
        val destination = scratch.resolve("never")
        assertFailsWith<TransferPackException> { TransferPack.importPack(broken, destination) }
        assertFalse(Files.exists(destination))
        Files.list(scratch).use { files -> assertTrue(files.noneMatch { it.fileName.toString().startsWith(".hanzala-transfer-stage-") }) }

        val short = Files.write(scratch.resolve("short.hzpack"), Files.readAllBytes(committedPack).copyOf(bytes.size - 10))
        assertFailsWith<TransferPackException> { TransferPack.verify(short) }
        val long = Files.write(scratch.resolve("long.hzpack"), Files.readAllBytes(committedPack) + byteArrayOf(0))
        assertFailsWith<TransferPackException> { TransferPack.verify(long) }
    }

    @Test
    fun importAndExportNeverReplaceAnything() {
        val existing = Files.createDirectory(scratch.resolve("existing"))
        assertFailsWith<TransferPackException> { TransferPack.importPack(committedPack, existing) }
        val taken = Files.write(scratch.resolve("taken.hzpack"), "mine".toByteArray())
        assertFailsWith<java.nio.file.FileAlreadyExistsException> { TransferPack.export(fixtureVault, taken) }
        assertContentEquals("mine".toByteArray(), Files.readAllBytes(taken))
    }

    @Test
    fun integrityCheckNamesOnlyTheDamagedFile() {
        val vault = scratch.resolve("vault")
        TransferPack.importPack(committedPack, vault)
        val reader = V2VaultReader(JvmSodium, vault)
        val victim = reader.unlock(password).use { it.entries.first() }
        val objectFile = vault.resolve(V2Format.POOL_DIRECTORY).resolve(victim.opaqueObjectName)
        val sealed = Files.readAllBytes(objectFile)
        sealed[sealed.size - 1] = (sealed[sealed.size - 1].toInt() xor 1).toByte()
        Files.write(objectFile, sealed)
        reader.unlock(password).use { opened ->
            val report = opened.verifyIntegrity()
            assertEquals(listOf(victim.id), report.damagedEntryIDs)
            assertEquals(opened.entries.size, report.checkedEntryCount)
        }
    }

    @Test
    fun aFileThatIsNotAPackIsToldApartFromADamagedPack() {
        val text = Files.write(scratch.resolve("notes.hzpack"), "just text, not a pack".toByteArray())
        assertTrue(assertFailsWith<TransferPackException> { TransferPack.verify(text) }.notATransferPack)
        val bytes = Files.readAllBytes(committedPack)
        val short = Files.write(scratch.resolve("short2.hzpack"), bytes.copyOf(bytes.size - 1))
        assertFalse(assertFailsWith<TransferPackException> { TransferPack.verify(short) }.notATransferPack)
    }

    @Test
    fun writerSessionNamesADamagedFile() {
        val vault = scratch.resolve("session-damaged")
        TransferPack.importPack(committedPack, vault)
        val victim = V2VaultWriter(JvmSodium, vault).openSession(password, acceptingOlderCopy = true).use { it.entries.first() }
        val objectFile = vault.resolve(V2Format.POOL_DIRECTORY).resolve(victim.opaqueObjectName)
        val sealed = Files.readAllBytes(objectFile)
        sealed[sealed.size - 1] = (sealed[sealed.size - 1].toInt() xor 1).toByte()
        Files.write(objectFile, sealed)
        V2VaultWriter(JvmSodium, vault).openSession(password, acceptingOlderCopy = true).use { session ->
            assertEquals(listOf(victim.id), session.verifyIntegrity().damagedEntryIDs)
        }
    }

    @Test
    fun writerSessionChecksIntegrityToo() {
        val vault = scratch.resolve("session")
        TransferPack.importPack(committedPack, vault)
        V2VaultWriter(JvmSodium, vault).openSession(password, acceptingOlderCopy = true).use { session ->
            val report = session.verifyIntegrity()
            assertTrue(report.isIntact)
            assertEquals(session.entries.size, report.checkedEntryCount)
        }
    }

    @Test
    fun legacyVaultsAreRefused() {
        val vault = scratch.resolve("legacy")
        TransferPack.importPack(committedPack, vault)
        Files.write(vault.resolve("index.hanzala"), ByteArray(0))
        assertFailsWith<TransferPackException> { TransferPack.export(vault, scratch.resolve("legacy.hzpack")) }
        assertFalse(Files.exists(scratch.resolve("legacy.hzpack")))
    }
}
