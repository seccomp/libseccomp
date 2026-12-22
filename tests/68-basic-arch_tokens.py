#!/usr/bin/env python3

#
# Seccomp Library test program
#
# Copyright (c) 2026 Benedict Chacko Mathew
# Author: Benedict Chacko Mathew <benedictcm1@gmail.com>
#

#
# This library is free software; you can redistribute it and/or modify it
# under the terms of version 2.1 of the GNU Lesser General Public License as
# published by the Free Software Foundation.
#
# This library is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
# for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this library; if not, see <http://www.gnu.org/licenses>.
#

import argparse
import sys

import util

from seccomp import *

def test():
    # Architecture tokens are uint32_t in the C API. The Python bindings
    # must expose them with the same sign: system_arch() previously
    # returned the unsigned value (e.g. 3221225534 on x86_64) while the
    # Arch constants were signed (-1073741762), so equality failed,
    # Arch(system_arch()) raised ValueError, and resolve_syscall()
    # raised OverflowError (#513).
    native = system_arch()
    if not isinstance(native, int):
        raise RuntimeError("system_arch() must return an int")
    if native == Arch.X86_64:
        expected = Arch.X86_64
    elif native == Arch.X86:
        expected = Arch.X86
    elif native == Arch.AARCH64:
        expected = Arch.AARCH64
    elif native == Arch.ARM:
        expected = Arch.ARM
    elif native == Arch.PPC64LE:
        expected = Arch.PPC64LE
    elif native == Arch.RISCV64:
        expected = Arch.RISCV64
    elif native == Arch.S390X:
        expected = Arch.S390X
    elif native == Arch.MIPS64:
        expected = Arch.MIPS64
    elif native == Arch.LOONGARCH64:
        expected = Arch.LOONGARCH64
    else:
        # Unknown/other native arch: at minimum the token must be a
        # valid Arch and round-trip through int().
        expected = native

    # token equality + Arch round-trips
    if int(Arch()) != native:
        raise RuntimeError("int(Arch()) != system_arch()")
    if int(Arch(native)) != native:
        raise RuntimeError("Arch(system_arch()) round-trip failed")
    if int(Arch(expected)) != native:
        raise RuntimeError("Arch(constant) round-trip failed")

    # resolver accepts both the raw token and the Arch constant
    if resolve_syscall(native, "open") != resolve_syscall(expected, "open"):
        raise RuntimeError("resolve_syscall mismatch between token forms")

test()

# kate: syntax python;
# kate: indent-mode python; space-indent on; indent-width 4; mixedindent off;
