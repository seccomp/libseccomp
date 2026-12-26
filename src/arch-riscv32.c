/*
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of version 2.1 of the GNU Lesser General Public License as
 * published by the Free Software Foundation.
 *
 * This library is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library; if not, see <http://www.gnu.org/licenses>.
 */

#include <stdlib.h>
#include <errno.h>
#include <linux/audit.h>

#include "arch.h"
#include "arch-riscv32.h"
#include "syscalls.h"

ARCH_DEF(riscv32)

const struct arch_def arch_def_riscv32 = {
	.token = SCMP_ARCH_RISCV32,
	.token_bpf = AUDIT_ARCH_RISCV32,
	.size = ARCH_SIZE_32,
	.endian = ARCH_ENDIAN_LITTLE,
	.syscall_resolve_name_raw = riscv32_syscall_resolve_name,
	.syscall_resolve_num_raw = riscv32_syscall_resolve_num,
	.syscall_rewrite = NULL,
	.rule_add = NULL,
	.syscall_name_kver = riscv32_syscall_name_kver,
	.syscall_num_kver = riscv32_syscall_num_kver,
};
