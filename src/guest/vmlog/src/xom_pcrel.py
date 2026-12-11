#!/usr/bin/env python3
"""Build the pc-relative fixup table for vmlog's self-copied XOM region.

WHY THIS EXISTS
---------------
vmlog_self_copy() relocates .vmfunc_critical out of the module with a plain
memcpy, so every byte in it must be position-independent.  Absolute operands
survive a move; rip-relative ones do not -- their displacement is measured from
where the instruction used to be.  Linux 6.9 turned this from theory into a
crash by compiling `current` as `mov %gs:disp(%rip)` (CONFIG_USE_X86_SEG_SUPPORT),
which put 27 rip-relative reads into the region.

The relocation records that name those sites live in .rela.vmfunc_critical,
which is not SHF_ALLOC: the module loader consumes it during finit_module and
never maps it, so the module cannot read it at runtime.  This script extracts
them at build time and the Makefile objcopy's them into a reserved array.

WHY NOT EVERY PC32 SITE
-----------------------
Module load runs in two stages: apply_relocations() first, then
module_finalize(), which lets alternatives and paravirt patching REWRITE
instructions.  A site the second stage overwrote no longer holds the linker's
displacement -- it holds finished native code.  Measured on 6.6: all eleven
pv_ops call sites came back as `pushfq; pop %rax` followed by a 4-byte nop, and
"correcting" the nop by the copy delta turned it into a different instruction.

Sites the loader may rewrite are not a guess.  .parainstructions,
.altinstructions and .smp_locks enumerate them exactly, so this script parses
those and excludes anything they cover.  What remains is the set that still
carries a link-time displacement -- precisely the set that needs the delta.

Output: a raw little-endian u32 table of offsets relative to the copy origin,
zero-terminated, sized for the module's reserved array.
"""
import struct
import sys

R_X86_64_64 = 1
R_X86_64_PC32 = 2
PAGE_MASK = ~0xFFF

# alt_instr: s32 instr_offset, s32 repl_offset, u32 flags, u8 instrlen, u8 repllen
ALT_ENTSIZE, ALT_LEN_OFF = 14, 12
# paravirt_patch_site: u8 *instr, u8 type, u8 len (+ padding)
PARA_ENTSIZE, PARA_LEN_OFF = 16, 9


class Elf:
    def __init__(self, path):
        self.blob = open(path, "rb").read()
        e_shoff, = struct.unpack_from("<Q", self.blob, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", self.blob, 0x3A)
        self.sh = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            name, _typ, _fl, _addr, sh_off, size, link, info, _al, entsz = \
                struct.unpack_from("<IIQQQQIIQQ", self.blob, off)
            self.sh.append(dict(name=name, off=sh_off, size=size, link=link,
                                info=info, entsize=entsz))
        strtab = self.sh[e_shstrndx]
        for s in self.sh:
            end = self.blob.index(b"\0", strtab["off"] + s["name"])
            s["str"] = self.blob[strtab["off"] + s["name"]:end].decode()

    def index(self, name):
        for i, s in enumerate(self.sh):
            if s["str"] == name:
                return i
        return None

    def data(self, i):
        s = self.sh[i]
        return self.blob[s["off"]:s["off"] + s["size"]]

    def relocs(self, name):
        """Yield (r_offset, type, sym_index, addend) for a .rela.* section."""
        i = self.index(name)
        if i is None:
            return
        s = self.sh[i]
        for o in range(s["off"], s["off"] + s["size"], 24):
            r_off, r_info, addend = struct.unpack_from("<QQq", self.blob, o)
            yield r_off, r_info & 0xFFFFFFFF, r_info >> 32, addend

    def sym_shndx(self, symtab_idx, sym_idx):
        s = self.sh[symtab_idx]
        _n, _i, _o, shndx = struct.unpack_from("<IBBH", self.blob,
                                               s["off"] + sym_idx * 24)
        return shndx

    def sym_value(self, name):
        symtab = self.index(".symtab")
        s = self.sh[symtab]
        strs = self.sh[s["link"]]
        for o in range(s["off"], s["off"] + s["size"], 24):
            st_name, _i, _o2, _sh, value, _sz = struct.unpack_from("<IBBHQQ",
                                                                   self.blob, o)
            end = self.blob.index(b"\0", strs["off"] + st_name)
            if self.blob[strs["off"] + st_name:end].decode() == name:
                return value
        return None


def covered_ranges(elf, sec_idx):
    """Byte ranges inside sec_idx that module_finalize() may overwrite.

    Each of the three tables points at its patch sites with a relocation, so the
    addend is the site's section-relative offset; the length comes from the
    table entry itself.  Only sites landing in sec_idx matter here.
    """
    out = []
    for rela, tbl, entsize, len_off, want_type, fixed_len in (
            (".rela.altinstructions", ".altinstructions",
             ALT_ENTSIZE, ALT_LEN_OFF, R_X86_64_PC32, None),
            (".rela.parainstructions", ".parainstructions",
             PARA_ENTSIZE, PARA_LEN_OFF, R_X86_64_64, None),
            # .smp_locks names single `lock` prefix bytes; no length field.
            (".rela.smp_locks", ".smp_locks", 4, None, R_X86_64_PC32, 1)):
        ti = elf.index(tbl)
        ri = elf.index(rela)
        if ti is None or ri is None:
            continue
        symtab = elf.sh[ri]["link"]
        blob = elf.data(ti)
        for r_off, rtype, sym, addend in elf.relocs(rela):
            if rtype != want_type:
                continue
            if elf.sym_shndx(symtab, sym) != sec_idx:
                continue
            n = fixed_len if fixed_len is not None else blob[
                (r_off // entsize) * entsize + len_off]
            out.append((addend, addend + n))
    return out


def main():
    ko, outp, maxn = sys.argv[1], sys.argv[2], int(sys.argv[3])
    elf = Elf(ko)

    sec = elf.index(".vmfunc_critical")
    if sec is None:
        sys.exit("xom_pcrel: no .vmfunc_critical section")

    # vmlog_self_copy() copies [vfd_xom_start (page-aligned region base), ...],
    # and applies these fixups at dst + off.  The offsets must therefore be
    # rebased onto the SAME base self_copy uses: &vfd_xom_start & PAGE_MASK, the
    # region start.  (It used to be &xom_vmfunc, which coincided with the region
    # base only while the stub sat at offset 0.  Once the stub moved to a
    # randomized/non-zero offset, xom_vmfunc stopped being the region base and
    # rebasing on it shifted every fixup by that offset, faulting `current`.)
    base = elf.sym_value("vfd_xom_start")
    if base is None:
        sys.exit("xom_pcrel: vfd_xom_start symbol missing (stripped too early?)")
    base &= PAGE_MASK

    skip = covered_ranges(elf, sec)
    sites, dropped = [], 0
    for r_off, rtype, _sym, _a in elf.relocs(".rela.vmfunc_critical"):
        if rtype != R_X86_64_PC32:
            continue
        if any(lo <= r_off < hi for lo, hi in skip):
            dropped += 1
            continue
        if r_off < base:
            continue
        sites.append(r_off - base)

    sites.sort()
    if len(sites) >= maxn:
        sys.exit("xom_pcrel: %d sites exceeds XOM_PCREL_MAX=%d" % (len(sites), maxn))

    with open(outp, "wb") as f:
        f.write(struct.pack("<%dI" % maxn, *(sites + [0] * (maxn - len(sites)))))
    print("  XOM-PCREL  %d sites to fix, %d left alone (load-time patched), "
          "copy base at section offset 0x%x" % (len(sites), dropped, base))


main()
