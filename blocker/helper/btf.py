"""Just enough of the kernel's own type information (BTF) to find functions and struct offsets.

https://docs.kernel.org/bpf/btf.html. Only the standard library: this runs as root.
"""

from __future__ import annotations

import struct
from pathlib import Path

VMLINUX = Path("/sys/kernel/btf/vmlinux")
_INT, _ARRAY, _STRUCT, _UNION, _ENUM, _FUNC, _FUNC_PROTO = 1, 3, 4, 5, 6, 12, 13
_VAR, _DATASEC, _DECL_TAG, _ENUM64 = 14, 15, 17, 19
_FIXED = {_INT: 4, _ARRAY: 12, _VAR: 4, _DECL_TAG: 4}  # bytes after the common part
_EACH = {_STRUCT: 12, _UNION: 12, _ENUM: 8, _FUNC_PROTO: 8, _DATASEC: 12, _ENUM64: 12}  # for each member


class Btf:
    """OSError when the kernel has none, ValueError when it can't be read."""

    def __init__(self, path: Path = VMLINUX) -> None:
        raw = path.read_bytes()
        try:
            magic, _version, _flags, header, type_off, type_len, str_off, str_len = struct.unpack_from("<HBBIIIII", raw)
            if magic != 0xEB9F:
                raise ValueError(f"{path} is not BTF")
            self._types = raw[header + type_off : header + type_off + type_len]
            self._names = raw[header + str_off : header + str_off + str_len]
            self._at = [0]  # where each type starts; type 0 is void
            pos = 0
            while pos + 12 <= len(self._types):
                self._at.append(pos)
                (info,) = struct.unpack_from("<I", self._types, pos + 4)
                kind = info >> 24 & 0x1F
                pos += 12 + _FIXED.get(kind, 0) + _EACH.get(kind, 0) * (info & 0xFFFF)
        except struct.error as exc:
            raise ValueError(f"{path} is cut short") from exc

    def _head(self, type_id: int) -> tuple[int, int, int, bool, int]:
        """(name offset, kind, members, members hold bit fields, size or type)"""
        name, info, other = struct.unpack_from("<III", self._types, self._at[type_id])
        return name, info >> 24 & 0x1F, info & 0xFFFF, bool(info >> 31), other

    def _name(self, offset: int) -> str:
        return self._names[offset : self._names.index(b"\0", offset)].decode("utf-8", "replace")

    def _find(self, kind: int, name: str) -> int:
        wanted = self._names.find(b"\0" + name.encode() + b"\0") + 1
        if wanted:
            for type_id in range(1, len(self._at)):
                at = self._at[type_id]
                if self._types[at + 7] & 0x1F == kind and struct.unpack_from("<I", self._types, at)[0] == wanted:
                    return type_id
        raise ValueError(f"this kernel has no {name}")

    def function(self, *names: str) -> tuple[int, list[str]]:
        """(ID, parameter names) of the first of these functions the kernel has."""
        for name in names:
            try:
                type_id = self._find(_FUNC, name)
            except ValueError:
                continue
            proto = self._head(type_id)[4]
            _n, _k, count, _b, _ret = self._head(proto)
            at = self._at[proto] + 12
            offsets = [struct.unpack_from("<I", self._types, at + 8 * i)[0] for i in range(count)]
            return type_id, [self._name(o) for o in offsets]
        raise ValueError(f"this kernel has no {' or '.join(names)}")

    def offset(self, struct_name: str, member: str) -> int:
        """Where a member is in a struct, in bytes, also inside its unnamed structs."""
        found = self._member(self._find(_STRUCT, struct_name), member)
        if found is None:
            raise ValueError(f"this kernel's {struct_name} has no {member}")
        return found

    def _member(self, type_id: int, member: str) -> int | None:
        _name, kind, count, bitfields, _size = self._head(type_id)
        if kind not in (_STRUCT, _UNION):
            return None
        for i in range(count):
            name, inner, offset = struct.unpack_from("<III", self._types, self._at[type_id] + 12 + 12 * i)
            bits = offset & 0xFFFFFF if bitfields else offset
            if self._name(name) == member:
                return bits // 8
            if not self._name(name) and (deeper := self._member(inner, member)) is not None:
                return bits // 8 + deeper
        return None
