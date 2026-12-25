"""Reference reader and writer for the HANZALA FORTRESS vault transfer pack (.hzpack).

Spec: Docs/V2-VAULT-TRANSFER-PACK.md. This file is the executable reference that the
Swift (`V2VaultTransferPack`) and Kotlin (`TransferPack`) implementations are tested
against. It needs only the Python standard library: the pack never decrypts anything.

usage:
  python3 hzpack.py pack   VAULT_DIR OUTPUT.hzpack
  python3 hzpack.py verify INPUT.hzpack
  python3 hzpack.py unpack INPUT.hzpack NEW_VAULT_DIR
  python3 hzpack.py --self-test
"""

import hashlib
import os
import re
import struct
import sys
import tempfile

MAGIC = b"HZPACK01"
TRAILER_MAGIC = b"HZPEND01"
VERSION = 1
ENVELOPE_PATH = "vault.hanzala"
POOL_DIRECTORY = "objects"
MAX_ENTRIES = 1_000_000
MAX_ENVELOPE_BYTES = 1_048_576
# HZOBJ003 envelope: magic 8 + nonce 24 + tag 16 + plaintext up to 16 MiB.
MAX_OBJECT_BYTES = 8 + 24 + 16 + 16 * 1024 * 1024
LEGACY_INDEX_NAME = "index.hanzala"
COPY_CHUNK = 1024 * 1024
OBJECT_NAME = re.compile(r"\A[0-9a-f]{64}\Z")


class PackError(Exception):
    pass


def _limit_for(path):
    if path == ENVELOPE_PATH:
        return MAX_ENVELOPE_BYTES
    prefix = POOL_DIRECTORY + "/"
    if path.startswith(prefix) and OBJECT_NAME.match(path[len(prefix):]):
        return MAX_OBJECT_BYTES
    raise PackError("invalid entry path")


def collect_entries(vault_dir):
    """Returns the sorted (path, file) list a pack carries. Nothing else is read."""
    if os.path.exists(os.path.join(vault_dir, LEGACY_INDEX_NAME)):
        raise PackError("legacy vault: transfer supports v2 vaults only")
    envelope = os.path.join(vault_dir, ENVELOPE_PATH)
    pool = os.path.join(vault_dir, POOL_DIRECTORY)
    if os.path.islink(envelope) or not os.path.isfile(envelope):
        raise PackError("missing access envelope")
    if os.path.islink(pool) or not os.path.isdir(pool):
        raise PackError("missing object pool")
    entries = [(ENVELOPE_PATH, envelope)]
    for name in os.listdir(pool):
        if not OBJECT_NAME.match(name):
            continue  # staging leftovers and foreign files are not part of the format
        full = os.path.join(pool, name)
        if os.path.islink(full) or not os.path.isfile(full):
            raise PackError("pool object is not a regular file")
        entries.append((POOL_DIRECTORY + "/" + name, full))
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    if len(entries) > MAX_ENTRIES:
        raise PackError("too many entries")
    return entries


def pack(vault_dir, output_path):
    entries = collect_entries(vault_dir)
    whole = hashlib.sha256()
    with open(output_path, "xb") as out:
        def emit(data):
            whole.update(data)
            out.write(data)

        emit(MAGIC + struct.pack(">II", VERSION, len(entries)))
        for path, full in entries:
            with open(full, "rb") as source:
                content = source.read(_limit_for(path) + 1)
            if len(content) > _limit_for(path):
                raise PackError("entry too large")
            name = path.encode("utf-8")
            emit(struct.pack(">H", len(name)) + name)
            emit(struct.pack(">Q", len(content)) + hashlib.sha256(content).digest())
            emit(content)
        out.write(TRAILER_MAGIC + whole.digest())
        out.flush()
        os.fsync(out.fileno())


def _read_exact(stream, count, whole):
    data = stream.read(count)
    if len(data) != count:
        raise PackError("truncated pack")
    if whole is not None:
        whole.update(data)
    return data


def read_pack(pack_path, sink=None):
    """Checks the whole pack; calls sink(path, content) for each entry in order.

    Without a sink nothing is written: this is the password-free structural check.
    """
    whole = hashlib.sha256()
    paths = []
    with open(pack_path, "rb") as stream:
        header = _read_exact(stream, len(MAGIC) + 8, whole)
        if header[: len(MAGIC)] != MAGIC:
            raise PackError("not a transfer pack")
        version, count = struct.unpack(">II", header[len(MAGIC):])
        if version != VERSION:
            raise PackError("unsupported pack version")
        if count < 1 or count > MAX_ENTRIES:
            raise PackError("invalid entry count")
        previous = None
        for _ in range(count):
            (name_length,) = struct.unpack(">H", _read_exact(stream, 2, whole))
            if name_length < 1 or name_length > 255:
                raise PackError("invalid entry path")
            raw_name = _read_exact(stream, name_length, whole)
            try:
                path = raw_name.decode("utf-8")
            except UnicodeDecodeError:
                raise PackError("invalid entry path")
            limit = _limit_for(path)
            if previous is not None and raw_name <= previous:
                raise PackError("entries out of order or duplicated")
            previous = raw_name
            size, digest = struct.unpack(">Q32s", _read_exact(stream, 40, whole))
            if size > limit:
                raise PackError("entry too large")
            content = _read_exact(stream, size, whole)
            if hashlib.sha256(content).digest() != digest:
                raise PackError("entry digest mismatch")
            paths.append(path)
            if sink is not None:
                sink(path, content)
        trailer = _read_exact(stream, len(TRAILER_MAGIC) + 32, None)
        if trailer[: len(TRAILER_MAGIC)] != TRAILER_MAGIC:
            raise PackError("missing trailer")
        if trailer[len(TRAILER_MAGIC):] != whole.digest():
            raise PackError("pack digest mismatch")
        if stream.read(1):
            raise PackError("trailing bytes after pack")
    if ENVELOPE_PATH not in paths:
        raise PackError("missing access envelope")
    return paths


def unpack(pack_path, new_vault_dir):
    """Verifies the whole pack first, then writes a new vault directory atomically."""
    read_pack(pack_path)
    if os.path.lexists(new_vault_dir):
        raise PackError("destination already exists")
    parent = os.path.dirname(os.path.abspath(new_vault_dir))
    staging = tempfile.mkdtemp(prefix=".hanzala-transfer-stage-", dir=parent)
    try:
        os.mkdir(os.path.join(staging, POOL_DIRECTORY), 0o700)

        def write(path, content):
            target = os.path.join(staging, *path.split("/"))
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as out:
                out.write(content)
                out.flush()
                os.fsync(out.fileno())

        read_pack(pack_path, sink=write)
        os.rename(staging, new_vault_dir)
    except BaseException:
        for root, dirs, files in os.walk(staging, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                os.rmdir(os.path.join(root, name))
        if os.path.isdir(staging):
            os.rmdir(staging)
        raise


def _self_test():
    with tempfile.TemporaryDirectory() as scratch:
        vault = os.path.join(scratch, "vault")
        os.makedirs(os.path.join(vault, POOL_DIRECTORY))
        with open(os.path.join(vault, ENVELOPE_PATH), "wb") as f:
            f.write(b"{}")
        for i in range(3):
            with open(os.path.join(vault, POOL_DIRECTORY, ("%02x" % i) * 32), "wb") as f:
                f.write(bytes([i]) * (100 + i))
        with open(os.path.join(vault, POOL_DIRECTORY, ".hanzala-v2-stage-X.tmp"), "wb") as f:
            f.write(b"partial")
        pack_path = os.path.join(scratch, "v.hzpack")
        pack(vault, pack_path)
        assert len(read_pack(pack_path)) == 4
        restored = os.path.join(scratch, "restored")
        unpack(pack_path, restored)
        for name in os.listdir(os.path.join(vault, POOL_DIRECTORY)):
            copied = os.path.join(restored, POOL_DIRECTORY, name)
            assert os.path.exists(copied) == bool(OBJECT_NAME.match(name))
        data = bytearray(open(pack_path, "rb").read())
        for position, label in ((len(data) // 2, "flip"), (len(data) - 1, "trailer")):
            broken = bytearray(data)
            broken[position] ^= 1
            path = os.path.join(scratch, label + ".hzpack")
            open(path, "wb").write(bytes(broken))
            try:
                read_pack(path)
            except PackError:
                pass
            else:
                raise AssertionError(label + " not detected")
        truncated = os.path.join(scratch, "short.hzpack")
        open(truncated, "wb").write(bytes(data[:-10]))
        try:
            unpack(truncated, os.path.join(scratch, "never"))
        except PackError:
            assert not os.path.exists(os.path.join(scratch, "never"))
        else:
            raise AssertionError("truncation not detected")
    print("hzpack self-test ok")


def main(argv):
    if argv[1:] == ["--self-test"]:
        _self_test()
    elif len(argv) == 4 and argv[1] == "pack":
        pack(argv[2], argv[3])
    elif len(argv) == 3 and argv[1] == "verify":
        print("%d entries ok" % len(read_pack(argv[2])))
    elif len(argv) == 4 and argv[1] == "unpack":
        unpack(argv[2], argv[3])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
