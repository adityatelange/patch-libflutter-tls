#!/usr/bin/env python3
"""
Patch an APK to disable Flutter's ssl_verify_peer_cert function in bundled
libflutter.so files.
GitHub: https://github.com/adityatelange/patch-flutter-tls

Usage:
  python3 patch_libflutter_tls.py app.apk
  python3 patch_libflutter_tls.py --dry-run -v app.apk
  python3 patch_libflutter_tls.py --pattern-only app.apk

Why there is no longer one pattern per engine version
-----------------------------------------------------
This tool used to ship hardcoded byte patterns per ABI and engine release,
which broke on every Flutter upgrade.  The target is now located *semantically*,
the same way a reverse engineer would find it:

 1. BoringSSL stores its error reasons in a sorted table
    (``kOpenSSLReasonValues``: ``lib << 26 | key << 15 | offset``) pointing into
    a NUL-separated string blob (``kOpenSSLReasonStringData``).  Both live in
    the ELF, so the numeric reason codes are recovered for whatever BoringSSL
    revision the engine was built with -- no hardcoded numbers that shift
    whenever upstream adds an alphabetically earlier reason.
 2. ``OPENSSL_PUT_ERROR(SSL, reason)`` always compiles to a call to
    ``ERR_put_error(lib, reason, __FILE__, __LINE__)``.  Every such call site is
    recovered from the disassembly, including:
      * argument registers (and cdecl stack arguments on x86),
      * pc-relative string materialisation (adrp/add, ldr literal + add pc,
        lea rip-relative),
      * LLVM's outlined ``__FILE__`` helpers -- tiny functions such as
        ``adrp x2, file; add x2, x2, lo; mov w0, #16; ret`` that are called
        right before the error call on some builds.
 3. Call sites are grouped by containing function (using the ELF unwind tables,
    ``.eh_frame_hdr`` or ``.ARM.exidx``).  ``ssl_verify_peer_cert`` is the one
    function in ``ssl/handshake.cc`` that raises
    ``SSL_R_CERTIFICATE_VERIFY_FAILED`` + ``SSL_R_OCSP_CB_ERROR`` (and, on newer
    engines, ``SSL_R_SERVER_CERT_CHANGED``, the renegotiation check that now
    opens the function).
 4. Its entry is overwritten with a "return ssl_verify_ok" stub.

The candidate must be unambiguous and must look like a real function entry; if
anything is unclear the script says so and falls back to the static pattern
table (``--pattern-only`` forces that legacy behaviour).

Notes:
 - Supports x86 (i386) and x86_64 without additional dependencies.
 - For ARM/ARM64 payload assembly the script tries to use Keystone (keystone-engine).
   Install with: pip install keystone-engine
 - Auto-detection needs Capstone (capstone).  Without it the static patterns are used.
 - It patches every libflutter.so file inside the APK and writes a new APK.
"""

import argparse
import re
import struct
import sys
import zipfile
from pathlib import Path

# Capstone is only needed for automatic target detection.  Its absence is not
# fatal: the static pattern table below still works.
try:
    from capstone import (
        Cs,
        CS_ARCH_ARM,
        CS_ARCH_ARM64,
        CS_ARCH_X86,
        CS_MODE_32,
        CS_MODE_64,
        CS_MODE_ARM,
        CS_MODE_LITTLE_ENDIAN,
        CS_MODE_THUMB,
    )
    HAS_CAPSTONE = True
except Exception:
    HAS_CAPSTONE = False

# Keystone assembles the ARM/ARM64/Thumb return stubs.
KS = None
try:
    from keystone import Ks, KS_ARCH_ARM, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, KS_MODE_ARM, KS_MODE_THUMB
    KS = True
except Exception:
    KS = False


# ---------------------------------------------------------------------------
# Static pattern fallback
# ---------------------------------------------------------------------------
# Patterns taken from https://github.com/NVISOsecurity/disable-flutter-tls-verification
# Each pattern is paired with the return value the patched stub should produce.
# Most matches are ssl_verify_peer_cert (ssl_verify_result_t, 0 = ok), but one arm64
# pattern matches ssl_crypto_x509_session_verify_cert_chain (bool, 1 = verified) instead,
# so it needs retval=1.
#
# These are only used when automatic detection fails (or with --pattern-only).
ANDROID_PATTERNS = {
    "arm64": [
        # ssl_verify_peer_cert, engine 3.13.x (Flutter 2026 / BoringSSL master era).
        #   str x30, [sp, #-0x40]!     ; frame alloc / LR spill
        #   bl  <save callee-saved>    ; outlined shrink-wrapped prologue, target varies -> wildcarded
        #   ldr x19, [x0]              ; hs->ssl
        #   mov x20, x0                ; hs
        #   ldr x8,  [x19, #0x30]      ; ssl->s3
        #   ldr x21, [x8, #0x1d0]      ; s3->established_session
        #   cbz x21, <no prev session>
        #   ldr x22, [x20, #0x838]     ; hs->new_session
        ("FE 0F 1C F8 ?? ?? ?? 9? 13 00 40 F9 F4 03 00 AA 68 1A 40 F9 15 E9 40 F9 95 02 00 B4 96 1E 44 F9", 0),
        ("F? 0F 1C F8 F? 5? 01 A9 F? 5? 02 A9 F? ?? 03 A9 ?? ?? ?? ?? 68 1A 40 F9", 0),
        ("F? 43 01 D1 FE 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 13 00 40 F9 F4 03 00 AA 68 1A 40 F9", 0),
        ("FF 43 01 D1 FE 67 01 A9 ?? ?? 06 94 ?? 7? 06 94 68 1A 40 F9 15 15 41 F9 B5 00 00 B4 B6 4A 40 F9", 0),
        ("FF ?3 01 D1 F? ?? 01 A9 ?? ?? ?? 94 ?? ?? ?? 52 48 00 00 39 1A 50 40 F9 DA 02 00 B4 48 03 40 F9", 1),
    ],
    "arm": [
        # ssl_verify_peer_cert, engine 3.13.x (Thumb-2), same function as above:
        #   push {r0-r10, lr}
        #   ldr.w r8, [r0]        ; hs->ssl
        #   mov   r10, r0         ; hs
        #   ldr.w r0, [r8, #0x18] ; ssl->s3
        #   ldr.w r6, [r0, #0x188]; s3->established_session
        #   cbz   r6, <no prev session>
        #   ldr.w r7, [r10, #0x748]; hs->new_session
        #   ldrb  r5, [r6, #0x54] / ldrb r0, [r7, #0x54] / cmp r0, r5  (peer_cert_type)
        ("2D E9 F? 4? D0 F8 00 80 8? 46 D8 F8 18 00 D0 F8 88 61 FE B1 DA F8 48 77 96 F8 54 51 97 F8 54 01 A8 42", 0),
        ("2D E9 F? 4? D0 F8 00 80 81 46 D8 F8 18 00 D0 F8", 0),
    ],
    "x64": [
        ("55 41 57 41 56 41 55 41 54 53 50 49 89 F? 4? 8B ?? 4? 8B 4? 30 4C 8B ?? ?? 0? 00 00 4D 85 ?? 74 1? 4D 8B", 0),
        ("55 41 57 41 56 41 55 41 54 53 48 83 EC 18 49 89 FF 48 8B 1F 48 8B 43 30 4C 8B A0 28 02 00 00 4D 85 E4 74", 0),
        ("55 41 57 41 56 41 55 41 54 53 48 83 EC 18 49 89 FE 4C 8B 27 49 8B 44 24 30 48 8B 98 D0 01 00 00 48 85 DB", 0),
    ],
    "x86": [
        ("55 89 E5 53 57 56 83 E4 F0 83 EC 20 E8 00 00 00 00 5B 81 C3 2B 79 66 00 8B 7D 08 8B 17 8B 42 18 8B 80 88 01", 0),
    ],
}

# Architecture mapping from ELF e_machine to our pattern keys
EM_TO_ARCH = {
    3: "x86",        # EM_386
    62: "x64",       # EM_X86_64
    40: "arm",       # EM_ARM
    183: "arm64",    # EM_AARCH64
}

# enum ssl_verify_result_t { ssl_verify_ok = 0, ... }
RETVAL_OK = 0

# ERR_LIB_SSL
ERR_LIB_SSL = 16

# Only used if the binary's reason table cannot be parsed.
REASON_HINTS = {
    "CERTIFICATE_VERIFY_FAILED": 125,
    "OCSP_CB_ERROR": 289,
    "SERVER_CERT_CHANGED": 273,
}

PATCH_SPAN = 16          # bytes overwritten at the function entry


# ---------------------------------------------------------------------------
# Minimal ELF reader (no external dependency)
# ---------------------------------------------------------------------------
class ElfImage(object):
    """Just enough ELF to read section headers, sections and strings."""

    def __init__(self, data):
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ValueError("not an ELF image")
        self.data = data
        self.is64 = data[4] == 2
        self.e_machine = struct.unpack_from("<H", data, 18)[0]
        if self.is64:
            e_shoff, = struct.unpack_from("<Q", data, 0x28)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        else:
            e_shoff, = struct.unpack_from("<I", data, 0x20)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x2E)
        self.sections = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if self.is64:
                name, typ, flags, addr, soff, size = struct.unpack_from("<IIQQQQ", data, off)
            else:
                name, typ, flags, addr, soff, size = struct.unpack_from("<IIIIII", data, off)
            self.sections.append(dict(name_off=name, type=typ, flags=flags,
                                      addr=addr, offset=soff, size=size, name=""))
        if not self.sections or e_shstrndx == 0 or e_shstrndx >= len(self.sections):
            raise ValueError("no section name table")
        strtab = self.sections[e_shstrndx]["offset"]
        for sec in self.sections:
            end = data.find(b"\x00", strtab + sec["name_off"])
            sec["name"] = data[strtab + sec["name_off"]:end].decode("latin1", "replace")
        self.by_name = dict((s["name"], s) for s in self.sections)

    def section(self, name):
        return self.by_name.get(name)

    def section_data(self, name):
        sec = self.by_name.get(name)
        if sec is None:
            return b""
        return self.data[sec["offset"]:sec["offset"] + sec["size"]]

    def vaddr_to_offset(self, addr):
        for sec in self.sections:
            if sec["type"] == 0 or sec["size"] == 0:
                continue
            if sec["addr"] <= addr < sec["addr"] + sec["size"]:
                return sec["offset"] + (addr - sec["addr"])
        return None

    def read_cstring(self, addr, limit=512):
        if addr is None or addr < 0:
            return None
        off = self.vaddr_to_offset(addr)
        if off is None:
            return None
        end = self.data.find(b"\x00", off, off + limit)
        if end <= off:
            return None
        raw = self.data[off:end]
        if not all(32 <= c < 127 for c in raw):
            return None
        return raw.decode("latin1")


# ---------------------------------------------------------------------------
# Function boundaries from the unwind tables
# ---------------------------------------------------------------------------
def _ranges_from_eh_frame_hdr(elf):
    sec = elf.by_name.get(".eh_frame_hdr")
    if sec is None or sec["size"] < 12:
        return []
    data = elf.data
    off = sec["offset"]
    base = sec["addr"]
    if data[off] != 1:
        return []
    ptr_enc, cnt_enc, tab_enc = data[off + 1], data[off + 2], data[off + 3]

    def read(pos, enc, rel_base):
        fmt = enc & 0x0F
        if fmt == 0x03:      # udata4
            return struct.unpack_from("<I", data, pos)[0], pos + 4
        if fmt == 0x0B:      # sdata4
            return struct.unpack_from("<i", data, pos)[0] + rel_base, pos + 4
        if fmt == 0x1B:      # pcrel sdata4
            return struct.unpack_from("<i", data, pos)[0] + pos + rel_base, pos + 4
        if fmt == 0x04:      # udata8
            return struct.unpack_from("<Q", data, pos)[0], pos + 8
        if fmt == 0x0C:      # sdata8
            return struct.unpack_from("<q", data, pos)[0] + rel_base, pos + 8
        if fmt == 0x1C:      # pcrel sdata8
            return struct.unpack_from("<q", data, pos)[0] + pos + rel_base, pos + 8
        raise ValueError("unsupported DW_EH_PE encoding 0x%x" % enc)

    try:
        pos = off + 4
        _, pos = read(pos, ptr_enc, base)
        count, pos = read(pos, cnt_enc, base)
        starts = []
        for _ in range(count):
            pc, pos = read(pos, tab_enc, base)
            _, pos = read(pos, tab_enc, base)
            starts.append(pc)
    except Exception:
        return []
    return _starts_to_ranges(sorted(set(starts)), elf)


def _ranges_from_arm_exidx(elf):
    sec = elf.by_name.get(".ARM.exidx")
    if sec is None or sec["size"] < 8:
        return []
    data = elf.data
    starts = []
    for i in range(sec["size"] // 8):
        off = sec["offset"] + i * 8
        entry_addr = sec["addr"] + i * 8
        word = struct.unpack_from("<I", data, off)[0]
        if word == 1:      # EXIDX_CANTUNWIND
            continue
        prel = word & 0x7FFFFFFF
        if word & 0x80000000:
            prel -= 0x80000000
        starts.append(entry_addr + prel)
    return _starts_to_ranges(sorted(set(starts)), elf)


def _starts_to_ranges(starts, elf):
    text = elf.by_name.get(".text")
    hi = text["addr"] + text["size"] if text else (starts[-1] + 0x10000 if starts else 0)
    out = []
    for i, s in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else hi
        if end > s:
            out.append((s, end))
    return out


def function_ranges(elf):
    """Best-effort list of (start, end) function ranges, sorted by start."""
    ranges = _ranges_from_eh_frame_hdr(elf)
    if not ranges:
        ranges = _ranges_from_arm_exidx(elf)
    return ranges


# ---------------------------------------------------------------------------
# BoringSSL reason-code table  ("CERTIFICATE_VERIFY_FAILED" -> 125, on the fly)
# ---------------------------------------------------------------------------
def parse_reason_codes(elf, verbose=False):
    """Recover BoringSSL's reason-name -> code map for the SSL library.

    ``kOpenSSLReasonValues`` is a sorted array of uint32 packed as
    ``lib << 26 | key << 15 | offset``, where ``offset`` indexes the
    NUL-separated ``kOpenSSLReasonStringData`` blob.  The blob start is not
    known ahead of time, so it is derived from a string whose address *is*
    known: the literal "CERTIFICATE_VERIFY_FAILED" in .rodata.  For every
    ``lib == ERR_LIB_SSL`` entry the implied blob start is ``cert_addr - rel``;
    the pairing is accepted if the whole run then decodes to strictly
    increasing, valid reason names.
    """
    ro = elf.section(".rodata")
    if ro is None:
        return {}
    base = ro["addr"]
    blob = elf.section_data(".rodata")

    cert_name = b"CERTIFICATE_VERIFY_FAILED\x00"
    idx = blob.find(cert_name)
    if idx < 0:
        return {}
    cert_addr = base + idx

    # All packed words that claim to belong to ERR_LIB_SSL.
    entries = []
    for off in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        if (word >> 26) != ERR_LIB_SSL:
            continue
        entries.append((base + off, (word >> 15) & 0x7FF, word & 0x7FFF))
    if not entries:
        return {}

    # A run is a maximal sequence of adjacent words with ascending keys.
    word_runs, cur = [], [entries[0]]
    for e in entries[1:]:
        if e[0] == cur[-1][0] + 4 and e[1] == cur[-1][1] + 1:
            cur.append(e)
        else:
            word_runs.append(cur)
            cur = [e]
    word_runs.append(cur)

    def string_at(addr):
        off = elf.vaddr_to_offset(addr)
        if off is None:
            return None
        end = elf.data.find(b"\x00", off)
        if end <= off or end - off > 64:
            return None
        raw = elf.data[off:end]
        if not all(("A" <= chr(c) <= "Z") or ("0" <= chr(c) <= "9") or c == 95 for c in raw):
            return None
        return raw.decode("ascii")

    best = None
    blob_start = None
    for wr in word_runs:
        if len(wr) < 20:
            continue
        for _addr, _key, rel in wr:
            start = cert_addr - rel
            if string_at(start + rel) != "CERTIFICATE_VERIFY_FAILED":
                continue
            names = []
            prev = None
            ok = True
            for _a, key, r in wr:
                s = string_at(start + r)
                if s is None or (prev is not None and s <= prev):
                    ok = False
                    break
                prev = s
                names.append((key, s))
            if ok and len(names) >= 20:
                blob_start = start
                best = names
                break
        if blob_start is not None:
            break

    if blob_start is None:
        return {}

    # Decode every remaining ERR_LIB_SSL run against the blob we just found.
    codes = dict((name, key) for key, name in (best or []))
    for wr in word_runs:
        if len(wr) < 5:
            continue
        names = []
        prev = None
        ok = True
        for _a, key, r in wr:
            s = string_at(blob_start + r)
            if s is None or (prev is not None and s <= prev):
                ok = False
                break
            prev = s
            names.append((key, s))
        if ok:
            for key, s in names:
                codes[s] = key

    if verbose:
        print("    [*] Recovered %d SSL reason codes from kOpenSSLReasonValues" % len(codes))
    return codes


# ---------------------------------------------------------------------------
# Disassembly-driven locator
# ---------------------------------------------------------------------------
def _alias(reg):
    """Fold wN/xN and eN/rN pairs onto one canonical spelling."""
    if not reg:
        return reg
    r = reg.lower().strip()
    if r.startswith("w") and r[1:].isdigit():
        return "x" + r[1:]
    if r.startswith("e") and r[1:].isdigit():
        return "r" + r[1:]
    return r


def _int_literal(text):
    """Parse a plain integer literal (``0x10``, ``16``); None if not one."""
    t = text.strip()
    if not t:
        return None
    try:
        return int(t, 0)
    except ValueError:
        return None


class ArchSpec(object):
    def __init__(self, name, cs_arch, cs_mode, arg_regs, lib_reg, reason_reg,
                 file_reg, line_reg, branch, stack_args):
        self.name = name
        self.cs_arch = cs_arch
        self.cs_mode = cs_mode
        self.arg_regs = arg_regs
        self.lib_reg = lib_reg
        self.reason_reg = reason_reg
        self.file_reg = file_reg
        self.line_reg = line_reg
        self.branch = branch
        self.stack_args = stack_args


def arch_spec(name):
    if name == "arm64":
        return ArchSpec("arm64", CS_ARCH_ARM64, CS_MODE_ARM,
                        ("x0", "x1", "x2", "x3"), "w0", "w1", "x2", "w3",
                        set(["b", "cbz", "cbnz", "tbz", "tbnz", "ret", "br"]), False)
    if name == "arm":
        return ArchSpec("arm", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN,
                        ("r0", "r1", "r2", "r3"), "r0", "r1", "r2", "r3",
                        set(["b", "beq", "bne", "bls", "bhi", "bcc", "bcs", "bmi",
                             "bpl", "bvs", "bvc", "bge", "blt", "bgt", "ble",
                             "cbz", "cbnz", "ret", "bx"]), False)
    if name == "x64":
        return ArchSpec("x64", CS_ARCH_X86, CS_MODE_64,
                        ("rdi", "rsi", "rdx", "rcx", "r8"), "rdi", "rsi", "rdx", "rcx",
                        set(["call", "jmp", "ret"]), False)
    return ArchSpec("x86", CS_ARCH_X86, CS_MODE_32,
                    ("eax", "ebx", "ecx", "edx"), "eax", None, None, None,
                    set(["call", "jmp", "ret"]), True)


class Locator(object):
    """Locate ssl_verify_peer_cert inside one libflutter.so."""

    MAX_HELPER_DEPTH = 2
    MAX_HELPER_SIZE = 96

    def __init__(self, data, arch, verbose=False):
        self.data = data
        self.verbose = verbose
        self.elf = ElfImage(data)
        self.arch = arch
        self.spec = arch_spec(arch)
        self.ranges = function_ranges(self.elf)
        self.range_end = dict(self.ranges)
        self.md = Cs(self.spec.cs_arch, self.spec.cs_mode)
        self.md.detail = False
        self.md.skipdata = True
        self.text = self.elf.section(".text")
        self._helper_cache = {}

    def log(self, msg):
        if self.verbose:
            print("    [*] " + msg)

    def function_of(self, addr):
        lo, hi = 0, len(self.ranges)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.ranges[mid][0] <= addr:
                lo = mid + 1
            else:
                hi = mid
        if lo == 0:
            return None
        start, end = self.ranges[lo - 1]
        return (start, end) if addr < end else None

    def _insns(self, start, end):
        if end - start <= 0 or end - start > 32 * 1024 * 1024:
            return
        off = self.elf.vaddr_to_offset(start)
        if off is None:
            return
        for ins in self.md.disasm(self.data[off:off + (end - start)], start):
            yield ins

    # -- constant propagation -------------------------------------------
    def _clobber(self, vals, op):
        if not op:
            return
        reg = op.split(",")[0].strip()
        if not reg or reg[0] not in "xwre":
            return
        if reg in ("sp", "lr", "pc", "xzr", "wzr"):
            return
        vals.pop(_alias(reg), None)

    def _step(self, ins, vals, stack):
        """Update the constant map (and cdecl push stack) for one instruction."""
        m, o = ins.mnemonic, ins.op_str
        if m == "adrp":
            parts = [p.strip() for p in o.split(",")]
            if len(parts) == 2 and parts[1].startswith("#"):
                try:
                    vals[_alias(parts[0])] = int(parts[1][1:], 0)
                except ValueError:
                    vals.pop(_alias(parts[0]), None)
            return
        if m in ("add", "adds", "add.w"):
            parts = [p.strip() for p in o.split(",")]
            if len(parts) == 2 and parts[1] == "pc":
                cur = vals.get(_alias(parts[0]))
                if isinstance(cur, tuple):
                    _tag, _pool_addr, word = cur
                    # The register form `add rD, pc` uses PC = insn_addr + 4
                    # (no Align(PC,4), unlike LDR-literal).
                    pc = ins.address + 4
                    vals[_alias(parts[0])] = (pc + word) & 0xFFFFFFFF
                else:
                    vals.pop(_alias(parts[0]), None)
                return
            if len(parts) == 3 and parts[2].startswith("#"):
                dst, src = _alias(parts[0]), _alias(parts[1])
                try:
                    imm = int(parts[2][1:], 0)
                except ValueError:
                    imm = None
                if imm is not None and isinstance(vals.get(src), int):
                    vals[dst] = (vals[src] + imm) & 0xFFFFFFFFFFFFFFFF
                    return
            if parts:
                vals.pop(_alias(parts[0]), None)
            return
        if m in ("mov", "movs", "movz", "movw", "mov.w", "movt"):
            parts = [p.strip() for p in o.split(",")]
            if len(parts) >= 2:
                dst = _alias(parts[0])
                src = parts[1]
                lit = None
                if src.startswith("#"):
                    lit = _int_literal(src[1:])
                else:
                    lit = _int_literal(src)
                if lit is not None:
                    vals[dst] = lit
                else:
                    vals.pop(dst, None)
            return
        if m in ("ldr", "ldr.w", "ldur") and "[" not in o:
            parts = [p.strip() for p in o.split(",")]
            if len(parts) == 2 and parts[1].startswith("#"):
                try:
                    vals[_alias(parts[0])] = int(parts[1][1:], 0)
                except ValueError:
                    vals.pop(_alias(parts[0]), None)
                return
        if m in ("ldr", "ldr.w") and "[pc," in o.replace(" ", ""):
            # arm32 literal-pool load; remember the slot, 'add rD, pc' resolves it
            m_pc = re.search(r"\[pc(?:,\s*#?\s*(0x[0-9a-fA-F]+|\d+))?\]", o)
            dst = _alias(o.split(",")[0])
            if m_pc is None:
                vals.pop(dst, None)
                return
            try:
                imm = int(m_pc.group(1), 0) if m_pc.group(1) else 0
                pc = (ins.address + 4) & ~3
                pool_off = self.elf.vaddr_to_offset(pc + imm)
                word = struct.unpack_from("<i", self.data, pool_off)[0]
            except Exception:
                vals.pop(dst, None)
                return
            vals[dst] = ("pool", pc + imm, word)
            return
        if m == "lea" and "rip" in o:
            parts = [p.strip() for p in o.split(",")]
            dst = _alias(parts[0])
            try:
                tail = parts[1].split("rip", 1)[1].strip()
                sign = -1 if tail.startswith("-") else 1
                disp = int(tail.lstrip("+-").strip().rstrip("]"), 0)
                vals[dst] = ins.address + ins.size + sign * disp
            except Exception:
                vals.pop(dst, None)
            return
        if m == "push" and self.spec.stack_args:
            stack.append(self._operand(o, vals))
            return
        if m in ("cmp", "cmn", "tst", "ccmp"):
            return
        self._clobber(vals, o)

    def _operand(self, op, vals):
        op = op.strip()
        if op.startswith("#"):
            try:
                return int(op[1:], 0)
            except ValueError:
                return None
        if op.startswith("["):
            return None
        lit = _int_literal(op)
        if lit is not None:
            return lit
        v = vals.get(_alias(op))
        return v if isinstance(v, int) else None

    def _simulate(self, start, end, depth):
        vals = {}
        stack = []
        for ins in self._insns(start, end):
            m, o = ins.mnemonic, ins.op_str
            if m == "ret" or (m == "bx" and o.strip() == "lr"):
                break
            if m == "pop" and "pc" in o:
                break
            if m in ("bl", "blx", "call"):
                target = self._direct_target(ins)
                for r in self.spec.arg_regs:
                    vals.pop(_alias(r), None)
                if target is not None and depth < self.MAX_HELPER_DEPTH:
                    vals.update(self._simulate_call(target, depth + 1))
                continue
            self._step(ins, vals, stack)
        return vals

    def _simulate_call(self, target, depth):
        cached = self._helper_cache.get(target)
        if cached is not None:
            return cached
        end = self.range_end.get(target)
        if end is None or end - target > self.MAX_HELPER_SIZE:
            self._helper_cache[target] = {}
            return {}
        result = self._simulate(target, end, depth)
        self._helper_cache[target] = result
        return result

    def _direct_target(self, ins):
        o = ins.op_str.strip().lstrip("#")
        try:
            return int(o, 16)
        except ValueError:
            return None

    # -- call-site collection -------------------------------------------
    def _snapshot(self, vals, stack):
        if self.spec.stack_args:
            if len(stack) < 5:
                return {}
            return {"lib": stack[-1], "reason": stack[-3],
                    "file": stack[-4], "line": stack[-5]}
        return {
            "lib": vals.get(_alias(self.spec.lib_reg)) if self.spec.lib_reg else None,
            "reason": vals.get(_alias(self.spec.reason_reg)) if self.spec.reason_reg else None,
            "file": vals.get(_alias(self.spec.file_reg)) if self.spec.file_reg else None,
            "line": vals.get(_alias(self.spec.line_reg)) if self.spec.line_reg else None,
        }

    def collect_calls(self):
        """Return [(insn_addr, callee, {lib,reason,file,line})] for every call."""
        text = self.text
        calls = []
        vals = {}
        stack = []
        for ins in self._insns(text["addr"], text["addr"] + text["size"]):
            m = ins.mnemonic
            if m in ("bl", "blx", "call"):
                target = self._direct_target(ins)
                calls.append((ins.address, target, self._snapshot(vals, stack)))
                for r in self.spec.arg_regs:
                    vals.pop(_alias(r), None)
                stack = []
                if target is not None:
                    vals.update(self._simulate_call(target, 1))
                continue
            if m in self.spec.branch:
                vals.clear()
                stack = []
                continue
            self._step(ins, vals, stack)
        return calls

    def _source_string(self, addr):
        if not isinstance(addr, int):
            return None
        s = self.elf.read_cstring(addr)
        if not s:
            return None
        if s.endswith((".cc", ".c", ".h", ".inc", ".cpp", ".hpp")) or "boringssl/" in s:
            return s
        return None

    def find_err_put_error(self, calls):
        """ERR_put_error is the callee of the many `__FILE__`-carrying calls."""
        counts = {}
        for _addr, target, args in calls:
            if target is None:
                continue
            if self._source_string(args.get("file")) is None:
                continue
            counts[target] = counts.get(target, 0) + 1
        if not counts:
            return None, 0
        best = max(counts.items(), key=lambda kv: kv[1])
        return best[0], best[1]

    def _has_indirect_call(self, start, end):
        for ins in self._insns(start, min(end, start + 8192)):
            m, o = ins.mnemonic, ins.op_str.strip()
            if m == "blr":
                return True
            if m == "blx" and not o.startswith("#"):
                return True
            if m == "call" and not o.startswith("0x"):
                return True
        return False

    def _looks_like_entry(self, addr):
        insns = []
        for ins in self._insns(addr, addr + 8):
            insns.append(ins)
            if len(insns) >= 2:
                break
        if not insns:
            return False
        m = insns[0].mnemonic
        if self.arch == "arm64":
            return m in ("stp", "str", "sub", "paciasp", "bti", "mov", "adrp", "ldr",
                         "and", "nop")
        if self.arch == "arm":
            return m in ("push", "push.w", "stmdb", "sub", "str", "mov", "mov.w",
                         "movs", "add", "ldr", "nop")
        if self.arch == "x64":
            return m in ("push", "sub", "endbr64", "mov", "lea", "and", "nop", "test", "xor")
        return m in ("push", "sub", "mov", "lea", "and", "nop", "endbr32", "xor")

    def locate(self):
        if self.text is None:
            return {"ok": False, "why": "no .text section"}
        if not self.ranges:
            return {"ok": False, "why": "no unwind tables (.eh_frame_hdr/.ARM.exidx): "
                                        "cannot determine function boundaries"}
        self.reasons = parse_reason_codes(self.elf, self.verbose)
        codes = dict(REASON_HINTS)
        codes.update(self.reasons)
        cert = codes.get("CERTIFICATE_VERIFY_FAILED")
        ocsp = codes.get("OCSP_CB_ERROR")
        scc = codes.get("SERVER_CERT_CHANGED")

        self.log("disassembling %s (.text at 0x%X, %d functions)" % (
            self.arch, self.text["addr"], len(self.ranges)))
        calls = self.collect_calls()
        err_addr, err_count = self.find_err_put_error(calls)
        if err_addr is None:
            return {"ok": False, "why": "could not identify ERR_put_error"}
        self.log("ERR_put_error @ 0x%X (%d __FILE__-carrying call sites)" % (err_addr, err_count))

        sites = []
        for addr, target, args in calls:
            if target != err_addr:
                continue
            sites.append(dict(addr=addr, func=self.function_of(addr),
                              lib=args.get("lib"), reason=args.get("reason"),
                              line=args.get("line"),
                              file=self._source_string(args.get("file"))))
        self.log("%d ERR_put_error call sites resolved" % len(sites))

        scored = []
        for f in sorted(set(s["func"] for s in sites if s["func"])):
            fsites = [s for s in sites if s["func"] == f]
            reasons = set(s["reason"] for s in fsites if s["reason"] is not None)
            hs = [s for s in fsites if s["file"] and "ssl/handshake.cc" in s["file"]]
            score = 0
            if cert is not None and cert in reasons:
                score += 4
            if ocsp is not None and ocsp in reasons:
                score += 4
            if scc is not None and scc in reasons:
                score += 2
            if hs:
                score += 2
            if len(hs) >= 2:
                score += 1
            if len(fsites) >= 3:
                score += 1
            if self._has_indirect_call(f[0], f[1]):
                score += 1
            scored.append((score, f, fsites, reasons, hs))

        if not scored:
            return {"ok": False, "why": "no ERR_put_error call site mapped to a function"}
        scored.sort(key=lambda t: -t[0])

        best_score, best_func, best_sites, best_reasons, best_hs = scored[0]
        strong = ((cert is not None and cert in best_reasons) and
                  (ocsp is not None and ocsp in best_reasons))
        if strong:
            if best_score < 8:
                return {"ok": False,
                        "why": "best match scores only %d" % best_score,
                        "candidates": scored[:3]}
        else:
            # Without reason-code evidence, fall back to the weaker fingerprint:
            # at least two ssl/handshake.cc error sites plus an indirect call.
            if best_score < 4 or not best_hs or not self._has_indirect_call(*best_func):
                return {"ok": False,
                        "why": "no function matched the ssl_verify_peer_cert fingerprint "
                               "(best score %d)" % best_score,
                        "candidates": scored[:3]}
        ties = [t for t in scored if t[0] == best_score]
        if len(ties) > 1:
            return {"ok": False,
                    "why": "%d functions share the best score %d" % (len(ties), best_score),
                    "candidates": ties[:3]}
        if any(s["lib"] not in (None, ERR_LIB_SSL) for s in best_sites):
            return {"ok": False,
                    "why": "candidate raises errors outside ERR_LIB_SSL",
                    "candidates": scored[:3]}
        if not self._looks_like_entry(best_func[0]):
            return {"ok": False,
                    "why": "candidate at 0x%X does not look like a function entry" % best_func[0],
                    "candidates": scored[:3]}

        return {"ok": True, "addr": best_func[0], "func": best_func,
                "score": best_score, "sites": best_sites, "reasons": best_reasons,
                "handshake_sites": best_hs, "strong": strong,
                "codes": {"CERTIFICATE_VERIFY_FAILED": cert,
                          "OCSP_CB_ERROR": ocsp,
                          "SERVER_CERT_CHANGED": scc},
                "err_put_error": err_addr}


# ---------------------------------------------------------------------------
# Pattern parsing / matching (fallback table)
# ---------------------------------------------------------------------------
def parse_pattern(pattern_str):
    """
    Convert a pattern string like "F? 0F 1C F8" into (values, masks) arrays.
    Each token is a byte represented by two hex nibbles, with '?' wildcard possible in either nibble.
    Returns bytes objects: vals, masks
    """
    tokens = pattern_str.split()
    vals = bytearray()
    masks = bytearray()
    for tok in tokens:
        if len(tok) != 2:
            raise ValueError("Unexpected token length in pattern: %r" % tok)
        hi, lo = tok[0], tok[1]
        if hi == '?':
            mask_hi, val_hi = 0x0, 0x0
        else:
            mask_hi, val_hi = 0xF, int(hi, 16)
        if lo == '?':
            mask_lo, val_lo = 0x0, 0x0
        else:
            mask_lo, val_lo = 0xF, int(lo, 16)
        masks.append((mask_hi << 4) | mask_lo)
        vals.append((val_hi << 4) | val_lo)
    return bytes(vals), bytes(masks)


def find_all_matches(data, vals, masks):
    """Masked byte-pattern search.  Returns a list of offsets."""
    matches = []
    plen = len(vals)
    if plen == 0 or len(data) < plen:
        return matches
    mv = memoryview(data)
    limit = len(data) - plen
    full_first = masks[0] == 0xFF
    first_val = vals[0]
    i = 0
    while i <= limit:
        if full_first and mv[i] != first_val:
            i += 1
            continue
        ok = True
        for j in range(plen):
            mask = masks[j]
            if (mv[i + j] & mask) != (vals[j] & mask):
                ok = False
                break
        if ok:
            matches.append(i)
        i += 1
    return matches


def read_elf_machine(data):
    """Return ELF e_machine value (None if not ELF)."""
    if len(data) < 20 or data[0:4] != b'\x7fELF':
        return None
    return struct.unpack_from('<H', data, 18)[0]


def clone_zip_info(zi):
    """Create a clone of a ZipInfo object for repacking while preserving metadata."""
    new_info = zipfile.ZipInfo(zi.filename, zi.date_time)
    new_info.compress_type = zi.compress_type
    new_info.comment = zi.comment
    new_info.create_system = zi.create_system
    new_info.create_version = zi.create_version
    new_info.extract_version = zi.extract_version
    new_info.flag_bits = zi.flag_bits
    new_info.external_attr = zi.external_attr
    new_info.internal_attr = zi.internal_attr
    new_info.volume = zi.volume
    new_info.compress_size = zi.compress_size
    new_info.file_size = zi.file_size
    return new_info


# ---------------------------------------------------------------------------
# Stub assembly / patching
# ---------------------------------------------------------------------------
def assemble_patch(arch_key, retval=RETVAL_OK, thumb=False):
    """Build a `return retval` stub for the given architecture."""
    if arch_key == "x86":
        return b'\xB8' + struct.pack('<I', retval) + b'\xC3'   # mov eax,retval; ret
    if arch_key == "x64":
        if retval == 0:
            return b'\x31\xc0\xc3'                             # xor eax,eax; ret
        return b'\xB8' + struct.pack('<I', retval) + b'\xC3'
    if arch_key == "arm":
        if not KS:
            raise RuntimeError("Keystone not available: ARM patching requires keystone-engine")
        mode = KS_MODE_THUMB if thumb else KS_MODE_ARM
        ks = Ks(KS_ARCH_ARM, mode | KS_MODE_LITTLE_ENDIAN)
        encoding, _ = ks.asm("mov r0, #%d; bx lr" % retval)
        return bytes(encoding)
    if arch_key == "arm64":
        if not KS:
            raise RuntimeError("Keystone not available: ARM64 patching requires keystone-engine")
        ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
        encoding, _ = ks.asm("mov w0, #%d; ret" % retval)
        return bytes(encoding)
    raise ValueError("Unsupported arch key: %r" % arch_key)


def arch_nop_bytes(arch_key, thumb=False):
    """NOP encoding for the architecture."""
    if arch_key in ("x86", "x64"):
        return b'\x90'
    if arch_key == "arm":
        return b'\x00\xbf' if thumb else b'\x00\x00\xa0\xe1'
    if arch_key == "arm64":
        return b'\xd5\x03\x20\x1f'
    return b'\x00'


def apply_patches(patched, patched_ranges, targets, arch_key, thumb=False):
    """Patch (offset, retval, span) targets, NOP-padding each stub.

    Returns the number of patches applied.  Overlapping targets are skipped.
    """
    applied = 0
    is_thumb = thumb or arch_key == "arm"
    for off, retval, span in targets:
        end = off + span
        if end > len(patched):
            print("    [!] Target at 0x%X runs past EOF; skipping." % off)
            continue
        if any(off < r_end and end > r_start for r_start, r_end in patched_ranges):
            print("    [!] Target at 0x%X overlaps an already-patched region; skipping." % off)
            continue
        try:
            stub = assemble_patch(arch_key, retval=retval, thumb=is_thumb)
        except Exception as e:
            print("    [!] Cannot assemble patch for arch %s: %s" % (arch_key, e))
            continue
        if len(stub) > span:
            print("    [!] Stub (%d bytes) does not fit in %d bytes at 0x%X"
                  % (len(stub), span, off))
            continue
        patched[off:off + len(stub)] = stub
        pad = span - len(stub)
        if pad > 0:
            nop = arch_nop_bytes(arch_key, thumb=is_thumb)
            patched[off + len(stub):off + span] = (nop * (pad // len(nop) + 1))[:pad]
        patched_ranges.append((off, off + span))
        applied += 1
    return applied


def patch_span(arch_key, func_start, func_end):
    """Bytes to overwrite at a function entry: enough for the stub, never past the function."""
    return max(4, min(PATCH_SPAN, func_end - func_start))


def patch_data_bytes(data, force_arch=None, thumb=False, path=None,
                     auto=True, verbose=False, also_patterns=False):
    """Patch a bytes object containing a libflutter.so ELF image.

    Returns (patched_bytes, stats).
    """
    stats = {"matches": 0, "patches": 0, "mode": None, "target": None, "arch": None}
    e_machine = read_elf_machine(data)
    if force_arch:
        arch_key = force_arch
        print("    [*] Forcing arch key %s%s" % (arch_key, (" for %s" % path) if path else ""))
    else:
        if e_machine is None:
            print("    [!] Input not recognized as ELF - defaulting to x64 patterns.")
            arch_key = "x64"
        else:
            arch_key = EM_TO_ARCH.get(e_machine)
            if arch_key is None:
                print("    [!] Unknown ELF machine %d; defaulting to x64 patterns." % e_machine)
                arch_key = "x64"
            else:
                print("    [*] Detected architecture %s%s"
                      % (arch_key, (" for %s" % path) if path else ""))
    stats["arch"] = arch_key
    is_thumb = thumb or arch_key == "arm"

    patched = bytearray(data)
    patched_ranges = []
    targets = []

    if auto:
        if not HAS_CAPSTONE:
            print("    [!] Capstone not installed - automatic detection disabled "
                  "(pip install capstone). Falling back to static patterns.")
        else:
            try:
                result = Locator(data, arch_key, verbose=verbose).locate()
            except Exception as e:
                result = {"ok": False, "why": "locator error: %s" % e}
            if result.get("ok"):
                addr = result["addr"]
                span = patch_span(arch_key, addr, result["func"][1])
                print("    [+] ssl_verify_peer_cert located at 0x%X (score %d)" % (addr, result["score"]))
                names = []
                for name in ("CERTIFICATE_VERIFY_FAILED", "OCSP_CB_ERROR", "SERVER_CERT_CHANGED"):
                    code = result["codes"].get(name)
                    if code is not None and code in result["reasons"]:
                        names.append("%s (%d)" % (name, code))
                if names:
                    print("        errors raised: %s" % ", ".join(names))
                if not result.get("strong"):
                    print("        note: reason codes unavailable, matched on __FILE__ + call shape")
                for s in result["sites"][:6]:
                    print("        call site 0x%X: reason=%s line=%s %s"
                          % (s["addr"], s["reason"], s["line"],
                             s["file"] or "<outlined __FILE__ helper>"))
                targets.append((addr, RETVAL_OK, span))
                stats["mode"] = "auto"
                stats["target"] = addr
            else:
                print("    [!] Automatic detection failed: %s" % result.get("why"))
                for cand in result.get("candidates", [])[:3]:
                    print("        candidate 0x%X (score %d)" % (cand[1][0], cand[0]))

    if not targets or also_patterns:
        for pat, retval in ANDROID_PATTERNS.get(arch_key) or []:
            vals, masks = parse_pattern(pat)
            matches = find_all_matches(data, vals, masks)
            if not matches:
                continue
            print("    [+] Pattern matched (%d hits) for pattern: %s" % (len(matches), pat))
            for off in matches:
                stats["matches"] += 1
                if stats["mode"] is None:
                    stats["mode"] = "pattern"
                    stats["target"] = off
                targets.append((off, retval, len(vals)))
        if stats["mode"] is None:
            print("    [-] No patterns matched")

    stats["patches"] = apply_patches(patched, patched_ranges, targets, arch_key, thumb=is_thumb)
    return bytes(patched), stats


def patch_apk(input_path, output_path, **kwargs):
    print("[*] Patching APK: %s" % input_path)
    dry_run = kwargs.get("dry_run", False)
    apk_libs = 0
    patched_libs = 0
    total_patches = 0
    entries = []
    with zipfile.ZipFile(input_path, 'r') as zin:
        for zi in zin.infolist():
            data = zin.read(zi.filename)
            if Path(zi.filename).name == "libflutter.so":
                apk_libs += 1
                print("  [*] Found libflutter.so in APK at %s" % zi.filename)
                data, stats = patch_data_bytes(
                    data, path=zi.filename,
                    auto=kwargs.get("auto", True),
                    verbose=kwargs.get("verbose", False),
                    also_patterns=kwargs.get("also_patterns", False))
                if stats["patches"]:
                    patched_libs += 1
                else:
                    print("    [-] No patches applied to %s" % zi.filename)
                total_patches += stats["patches"]
            entries.append((zi, data))

    if dry_run:
        print("[*] Dry run: nothing written.")
        return apk_libs, patched_libs, total_patches

    if apk_libs == 0 or patched_libs == 0:
        return apk_libs, patched_libs, total_patches

    with zipfile.ZipFile(output_path, 'w') as zout:
        for zi, data in entries:
            zout.writestr(clone_zip_info(zi), data)

    print("[+] Patched %d/%d libflutter.so files in APK." % (patched_libs, apk_libs))
    return apk_libs, patched_libs, total_patches


def print_banner():
    print("patch-flutter-tls - Patch APK files to disable Flutter TLS verification in libflutter.so")
    print("GitHub: https://github.com/adityatelange/patch-flutter-tls")
    print()


def main():
    print_banner()
    ap = argparse.ArgumentParser(
        description="Patch APK files to disable Flutter TLS verification.",
        epilog="The target function is located automatically from the binary's own "
               "BoringSSL error tables; the built-in byte patterns are only a fallback.")
    ap.add_argument("apk_path", help="Input APK file path")
    ap.add_argument("--pattern-only", action="store_true",
                    help="skip automatic detection and use the built-in byte patterns")
    ap.add_argument("--also-patterns", action="store_true",
                    help="apply the built-in byte patterns in addition to the auto-detected target")
    ap.add_argument("--dry-run", action="store_true",
                    help="analyse the APK and report what would be patched, write nothing")
    ap.add_argument("--force-arch", choices=sorted(ANDROID_PATTERNS.keys()),
                    help="ignore the ELF machine field and use this architecture")
    ap.add_argument("-v", "--verbose", action="store_true", help="verbose analysis output")
    args = ap.parse_args()

    inp = Path(args.apk_path)
    if not inp.exists():
        print("Input file not found:", inp)
        sys.exit(1)
    if inp.suffix.lower() != ".apk":
        print("Input file must be an APK: %s" % inp)
        sys.exit(1)

    out = inp.with_name(inp.stem + "_patched" + inp.suffix)

    try:
        libs, patched, total = patch_apk(
            inp, out,
            auto=not args.pattern_only,
            also_patterns=args.also_patterns,
            verbose=args.verbose,
            dry_run=args.dry_run)
        if not libs:
            print("[!] No libflutter.so files found in APK.")
            sys.exit(2)
        if not patched:
            print("[!] No patches were applied.")
            sys.exit(3)
        if not args.dry_run:
            print("[+] Wrote patched APK to:", str(out))
    except Exception as e:
        print("[!] Error:", e)
        if args.verbose:
            raise
        sys.exit(2)


if __name__ == "__main__":
    main()
