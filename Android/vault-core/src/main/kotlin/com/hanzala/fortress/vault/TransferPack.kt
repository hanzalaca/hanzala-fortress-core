package com.hanzala.fortress.vault

import java.io.DataInputStream
import java.io.EOFException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.UUID

/** [notATransferPack]: the file is not a pack this version reads, as opposed to a damaged one. */
class TransferPackException(message: String, val notATransferPack: Boolean = false) : Exception(message)

/**
 * Swift `V2VaultTransferPack`: the whole vault as one `.hzpack` file and back,
 * without decrypting anything. Spec: Docs/V2-VAULT-TRANSFER-PACK.md; reference:
 * Scripts/vault_format_reference/hzpack.py.
 *
 * The pack carries `vault.hanzala` and every opaque `objects/` file, whichever
 * access path owns it. Its SHA-256 digests only detect damage or truncation;
 * authenticity comes from each object's AEAD, checked by
 * [V2VaultReader.OpenedVault.verifyIntegrity] after the copy is unlocked.
 * Nothing here opens a network connection.
 */
object TransferPack {
    const val FILE_EXTENSION = "hzpack"
    const val VERSION = 1
    const val MAX_ENTRIES = 1_000_000
    const val MAX_ENVELOPE_BYTES = V2Format.MAX_ENVELOPE_FILE
    const val MAX_OBJECT_BYTES = V2Format.POOL_OVERHEAD + V2Format.MAX_POOL_PLAINTEXT
    private val MAGIC = "HZPACK01".toByteArray(Charsets.US_ASCII)
    private val TRAILER = "HZPEND01".toByteArray(Charsets.US_ASCII)
    private const val LEGACY_INDEX = "index.hanzala"
    private const val POOL_PREFIX = V2Format.POOL_DIRECTORY + "/"

    data class Summary(val entryCount: Int, val contentByteCount: Long)

    private class Entry(val path: String, val file: Path, val size: Long)

    /** Writes a new pack at [destination], which must not exist. Call while the vault is idle. */
    fun export(vaultRoot: Path, destination: Path, progress: ((Long, Long) -> Unit)? = null): Summary {
        val entries = collect(vaultRoot)
        val total = entries.sumOf { it.size }
        val whole = MessageDigest.getInstance("SHA-256")
        val created = createNew(destination) // throws before anything of the caller's is touched
        var keep = false
        try {
            created.use { channel ->
                fun emit(bytes: ByteArray) {
                    whole.update(bytes)
                    writeFully(channel, bytes)
                }
                emit(ByteBuffer.allocate(16).put(MAGIC).putInt(VERSION).putInt(entries.size).array())
                var done = 0L
                for (entry in entries) {
                    val content = readRegular(entry.file, limit(entry.path))
                    if (content.size.toLong() != entry.size) throw TransferPackException("vault changed during export")
                    val name = entry.path.toByteArray(Charsets.UTF_8)
                    emit(
                        ByteBuffer.allocate(2 + name.size + 8 + 32)
                            .putShort(name.size.toShort()).put(name).putLong(content.size.toLong())
                            .put(MessageDigest.getInstance("SHA-256").digest(content)).array(),
                    )
                    emit(content)
                    done += content.size
                    progress?.invoke(done, total)
                }
                writeFully(channel, TRAILER + whole.digest())
                channel.force(true)
            }
            keep = true
            return Summary(entries.size, total)
        } finally {
            if (!keep) Files.deleteIfExists(destination)
        }
    }

    /** Checks the whole pack without a password and without writing anything. */
    fun verify(pack: Path): Summary = read(pack, null)

    /**
     * Checks the whole pack, then writes it as a new vault folder at [destination],
     * which must not exist. The folder appears only after the second read checks out.
     */
    fun importPack(pack: Path, destination: Path, progress: ((Long, Long) -> Unit)? = null): Summary {
        val summary = verify(pack)
        if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) throw TransferPackException("destination exists")
        val parent = destination.toAbsolutePath().parent ?: throw TransferPackException("no destination folder")
        val staging = parent.resolve(".hanzala-transfer-stage-${UUID.randomUUID().toString().uppercase()}")
        createPrivateDirectory(staging)
        var published = false
        var createdDestination = false
        try {
            val pool = createPrivateDirectory(staging.resolve(V2Format.POOL_DIRECTORY))
            var done = 0L
            read(pack) { path, content ->
                createNew(staging.resolve(path)).use { channel ->
                    writeFully(channel, content)
                    channel.force(true)
                }
                done += content.size
                progress?.invoke(done, summary.contentByteCount)
            }
            syncDirectory(pool)
            syncDirectory(staging)
            // Java has no rename-without-replace, and rename() replaces an empty
            // folder. So the destination is created new (this fails if anything is
            // there), the pool moves in, and the envelope moves last: the folder is
            // a vault only once everything else is in place.
            try {
                createPrivateDirectory(destination)
            } catch (e: java.nio.file.FileAlreadyExistsException) {
                throw TransferPackException("destination exists")
            }
            createdDestination = true
            Files.move(staging.resolve(V2Format.POOL_DIRECTORY), destination.resolve(V2Format.POOL_DIRECTORY), StandardCopyOption.ATOMIC_MOVE)
            Files.move(staging.resolve(V2Format.ENVELOPE_NAME), destination.resolve(V2Format.ENVELOPE_NAME), StandardCopyOption.ATOMIC_MOVE)
            syncDirectory(destination)
            published = true
            Files.delete(staging)
            syncDirectory(parent)
            return summary
        } finally {
            if (!published) {
                deleteTree(staging)
                if (createdDestination) deleteTree(destination)
            }
        }
    }

    private fun read(pack: Path, sink: ((String, ByteArray) -> Unit)?): Summary {
        if (!Files.isRegularFile(pack, LinkOption.NOFOLLOW_LINKS)) throw TransferPackException("not a transfer pack", notATransferPack = true)
        val whole = MessageDigest.getInstance("SHA-256")
        val channel = try {
            FileChannel.open(pack, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)
        } catch (e: java.io.IOException) {
            throw TransferPackException("not a transfer pack", notATransferPack = true)
        }
        java.nio.channels.Channels.newInputStream(channel).buffered(1 shl 20).use { raw ->
            val input = DataInputStream(raw)
            fun take(count: Int, hashed: Boolean = true): ByteArray {
                val bytes = ByteArray(count)
                try {
                    input.readFully(bytes)
                } catch (e: EOFException) {
                    throw TransferPackException("truncated pack")
                }
                if (hashed) whole.update(bytes)
                return bytes
            }
            val header = ByteBuffer.wrap(take(16))
            val magic = ByteArray(8).also { header.get(it) }
            if (!magic.contentEquals(MAGIC)) throw TransferPackException("not a transfer pack", notATransferPack = true)
            if (header.int != VERSION) throw TransferPackException("unsupported pack version", notATransferPack = true)
            val count = header.int.toLong() and 0xffffffffL
            if (count < 1 || count > MAX_ENTRIES) throw TransferPackException("invalid entry count")
            var previous: ByteArray? = null
            var sawEnvelope = false
            var contentBytes = 0L
            repeat(count.toInt()) {
                val nameLength = ByteBuffer.wrap(take(2)).short.toInt() and 0xffff
                if (nameLength !in 1..255) throw TransferPackException("invalid entry path")
                val rawName = take(nameLength)
                val path = try {
                    Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(rawName)).toString()
                } catch (e: java.nio.charset.CharacterCodingException) {
                    throw TransferPackException("invalid entry path")
                }
                val entryLimit = limit(path)
                if (previous != null && compareUnsigned(previous!!, rawName) >= 0) {
                    throw TransferPackException("entries out of order or duplicated")
                }
                previous = rawName
                val sizeAndDigest = ByteBuffer.wrap(take(40))
                val size = sizeAndDigest.long
                if (size < 0 || size > entryLimit) throw TransferPackException("entry too large")
                val digest = ByteArray(32).also { sizeAndDigest.get(it) }
                val content = take(size.toInt())
                if (!MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(content), digest)) {
                    throw TransferPackException("entry digest mismatch")
                }
                if (path == V2Format.ENVELOPE_NAME) sawEnvelope = true
                contentBytes += size
                sink?.invoke(path, content)
            }
            val trailer = take(TRAILER.size + 32, hashed = false)
            if (!trailer.copyOfRange(0, TRAILER.size).contentEquals(TRAILER)) throw TransferPackException("missing trailer")
            if (!MessageDigest.isEqual(trailer.copyOfRange(TRAILER.size, trailer.size), whole.digest())) {
                throw TransferPackException("pack digest mismatch")
            }
            if (input.read() != -1) throw TransferPackException("trailing bytes after pack")
            if (!sawEnvelope) throw TransferPackException("missing access envelope")
            return Summary(count.toInt(), contentBytes)
        }
    }

    private fun collect(root: Path): List<Entry> {
        if (Files.exists(root.resolve(LEGACY_INDEX), LinkOption.NOFOLLOW_LINKS)) {
            throw TransferPackException("legacy vault: transfer supports v2 vaults only")
        }
        val envelope = root.resolve(V2Format.ENVELOPE_NAME)
        if (!Files.isRegularFile(envelope, LinkOption.NOFOLLOW_LINKS)) throw TransferPackException("missing access envelope")
        val pool = root.resolve(V2Format.POOL_DIRECTORY)
        if (!Files.isDirectory(pool, LinkOption.NOFOLLOW_LINKS)) throw TransferPackException("missing object pool")
        val entries = mutableListOf(Entry(V2Format.ENVELOPE_NAME, envelope, Files.size(envelope)))
        Files.newDirectoryStream(pool).use { stream ->
            for (file in stream) {
                val name = file.fileName.toString()
                if (!V2Format.isObjectName(name)) continue // staging leftovers are not part of the format
                if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) throw TransferPackException("pool object is not a regular file")
                entries += Entry(POOL_PREFIX + name, file, Files.size(file))
            }
        }
        if (entries.size > MAX_ENTRIES) throw TransferPackException("too many entries")
        return entries.sortedWith { a, b -> compareUnsigned(a.path.toByteArray(Charsets.UTF_8), b.path.toByteArray(Charsets.UTF_8)) }
    }

    private fun limit(path: String): Int = when {
        path == V2Format.ENVELOPE_NAME -> MAX_ENVELOPE_BYTES
        path.startsWith(POOL_PREFIX) && V2Format.isObjectName(path.substring(POOL_PREFIX.length)) -> MAX_OBJECT_BYTES
        else -> throw TransferPackException("invalid entry path")
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            val diff = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (diff != 0) return diff
        }
        return a.size - b.size
    }

    private fun readRegular(file: Path, limit: Int): ByteArray {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) throw TransferPackException("entry is not a regular file")
        FileChannel.open(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            if (channel.size() > limit) throw TransferPackException("entry too large")
            val buffer = ByteBuffer.allocate(channel.size().toInt())
            while (buffer.hasRemaining()) {
                if (channel.read(buffer) < 0) throw TransferPackException("entry changed while reading")
            }
            return buffer.array()
        }
    }

    private fun createPrivateDirectory(path: Path): Path =
        if ("posix" in path.fileSystem.supportedFileAttributeViews()) {
            Files.createDirectory(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        } else {
            Files.createDirectory(path)
        }

    private fun createNew(path: Path): FileChannel {
        val options = setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
        return if ("posix" in path.fileSystem.supportedFileAttributeViews()) {
            FileChannel.open(path, options, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        } else {
            FileChannel.open(path, options)
        }
    }

    private fun writeFully(channel: FileChannel, bytes: ByteArray) {
        val buffer = ByteBuffer.wrap(bytes)
        while (buffer.hasRemaining()) channel.write(buffer)
    }

    /** Best effort: some file systems (and Android's) refuse to open a directory for sync. */
    private fun syncDirectory(directory: Path) {
        try {
            FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) }
        } catch (e: Exception) {
            // The files themselves were forced; the rename is still atomic.
        }
    }

    private fun deleteTree(root: Path) {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/** Swift `V2VaultIntegrityReport`. */
data class IntegrityReport(val checkedEntryCount: Int, val damagedEntryIDs: List<UUID>) {
    val isIntact get() = damagedEntryIDs.isEmpty()
}

/** Discards plaintext while an entry is checked; nothing is kept or written. */
internal object DiscardingOutput : OutputStream() {
    override fun write(b: Int) {}
    override fun write(b: ByteArray, off: Int, len: Int) {}
}
