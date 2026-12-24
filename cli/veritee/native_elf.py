"""Inspect a downloaded executable without running it, its loader or ldd."""

import mmap
import stat
import struct

from .native_app import MAX_BINARY


ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
DYNAMIC = struct.Struct("<qQ")
ET_EXEC, ET_DYN, EM_X86_64 = 2, 3, 62
PT_LOAD, PT_DYNAMIC, PT_INTERP, PF_X = 1, 2, 3, 1
DT_NULL, DT_NEEDED, DT_FLAGS_1, DF_1_PIE = 0, 1, 0x6FFFFFFB, 0x08000000


def validate_elf(path):
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise ValueError("Expected a regular executable without set-ID bits")
    if not ELF_HEADER.size <= info.st_size <= MAX_BINARY:
        raise ValueError("Invalid native executable size")
    with path.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        _check_headers(data)


def _check_headers(data):
    ident, kind, machine, version, entry, start, _, _, size, stride, count, *_ = ELF_HEADER.unpack_from(data)
    if (ident[:7] != b"\x7fELF\x02\x01\x01" or ident[7] not in (0, 3)
            or version != 1 or machine != EM_X86_64 or kind not in (ET_EXEC, ET_DYN)
            or size != ELF_HEADER.size or stride != PROGRAM_HEADER.size
            or not 0 < count * stride <= 65536 or start < size or start + count * stride > len(data)):
        raise ValueError("Expected a Linux x86-64 ELF executable")

    executable_entry = pie = False
    for pos in range(start, start + count * stride, stride):
        ptype, flags, offset, addr, _, length, mem_size, _ = PROGRAM_HEADER.unpack_from(data, pos)
        if offset + length > len(data):
            raise ValueError("ELF segment exceeds file size")
        if ptype == PT_INTERP:
            raise ValueError("Native executable must be static (PT_INTERP)")
        if ptype == PT_LOAD:
            if length > mem_size:
                raise ValueError("Invalid ELF load segment")
            if flags & PF_X and addr <= entry < addr + length:
                executable_entry = True
        if ptype == PT_DYNAMIC:
            if length % DYNAMIC.size:
                raise ValueError("Invalid ELF dynamic table")
            for i in range(offset, offset + length, DYNAMIC.size):
                tag, value = DYNAMIC.unpack_from(data, i)
                if tag == DT_NULL:
                    break
                if tag == DT_NEEDED:
                    raise ValueError("Native executable must be static (DT_NEEDED)")
                if tag == DT_FLAGS_1 and value & DF_1_PIE:
                    pie = True
            else:
                raise ValueError("Unterminated ELF dynamic table")

    if not executable_entry or (kind == ET_DYN and not pie):
        raise ValueError("Expected an executable entry point in a static ELF or static PIE")
