// SPDX-License-Identifier: BSD-3-Clause

#include <stddef.h>
#include <elf.h>
#include <stdint.h>
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/random.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void add_auxv(Elf64_auxv_t *auxv, int *n, uint64_t type, uint64_t val)
{
	auxv[*n].a_type = type;
	auxv[*n].a_un.a_val = val;
	(*n)++;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */
	Elf64_Ehdr *e = (Elf64_Ehdr *)elf_contents;

	if (e->e_ident[EI_MAG0] != ELFMAG0 ||
	    e->e_ident[EI_MAG1] != ELFMAG1 ||
	    e->e_ident[EI_MAG2] != ELFMAG2 ||
	    e->e_ident[EI_MAG3] != ELFMAG3) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}
	if (e->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}
	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	Elf64_Phdr *p = (Elf64_Phdr *)(elf_contents + e->e_phoff);
	size_t page_size = sysconf(_SC_PAGESIZE);

	//additions for task 5
	uintptr_t load_base = 0;

	if (e->e_type == ET_DYN)
		load_base = 0x40000;

	for (int i = 0; i < e->e_phnum; i++) {
		if (p[i].p_type == PT_LOAD) {
			//additions for task 5
			uintptr_t vaddr = p[i].p_vaddr + load_base;

			uintptr_t addr = vaddr & ~(page_size - 1);
			uintptr_t end = vaddr + p[i].p_memsz;
			uintptr_t end_page = (end + page_size - 1) & ~(page_size - 1);
			size_t len = end_page - addr;

			//additions for task 5
			void *a = mmap((void *)addr, len, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

			memcpy((void *)vaddr, elf_contents + p[i].p_offset, p[i].p_filesz);
			if (p[i].p_memsz > p[i].p_filesz)
				memset((void *)(vaddr + p[i].p_filesz), 0, p[i].p_memsz - p[i].p_filesz);
		}
	}

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */
	for (int i = 0; i < e->e_phnum; i++) {
		if (p[i].p_type == PT_LOAD) {
			//additions for task 5
			uintptr_t vaddr = p[i].p_vaddr + load_base;

			uintptr_t addr = vaddr & ~(page_size - 1);
			uintptr_t end = vaddr + p[i].p_memsz;
			uintptr_t end_page = (end + page_size - 1) & ~(page_size - 1);
			size_t len = end_page - addr;
			int pr = 0;

			if (p[i].p_flags & PF_R)
				pr |= PROT_READ;
			if (p[i].p_flags & PF_W)
				pr |= PROT_WRITE;
			if (p[i].p_flags & PF_X)
				pr |= PROT_EXEC;
			mprotect((void *)addr, len, pr);
		}
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */
	struct rlimit rl;

	getrlimit(RLIMIT_STACK, &rl);
	size_t stack_size = (size_t)rl.rlim_cur;
	void *stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	void *sp = stack + stack_size;

	char random_bytes[16];

	getrandom(random_bytes, 16, 0);
	sp = sp - 16;
	void *at_random = memcpy(sp, random_bytes, 16);

	int n = 0;

	while (envp[n])
		n++;
	char **envp_temp = malloc((n + 1) * sizeof(char *));

	for (int i = 0; i < n; i++) {
		size_t len = strlen(envp[i]) + 1;

		sp = sp - len;
		envp_temp[i] = memcpy(sp, envp[i], len);
	}
	envp_temp[n] = NULL;

	char **argv_temp = malloc((argc + 1) * sizeof(char *));

	for (int i = 0; i < argc; i++) {
		size_t len = strlen(argv[i]) + 1;

		sp = sp - len;
		argv_temp[i] = memcpy(sp, argv[i], len);
	}
	argv_temp[argc] = NULL;

	sp = (void *)((size_t)sp & ~0xF);

	uint64_t value = 0;

	for (int i = 0; i < e->e_phnum; i++) {
		if (p[i].p_type == PT_LOAD) {
			if (e->e_phoff >= p[i].p_offset && e->e_phoff < p[i].p_offset + p[i].p_filesz) {
				value = p[i].p_vaddr + e->e_phoff - p[i].p_offset;
				break;
			}
		}
	}

	Elf64_auxv_t auxv_temp[32];
	int auxv_n = 0;

	if (value)
		//additions for task 5
		add_auxv(auxv_temp, &auxv_n, AT_PHDR, value + load_base);
	add_auxv(auxv_temp, &auxv_n, AT_PHENT, e->e_phentsize);
	add_auxv(auxv_temp, &auxv_n, AT_PHNUM, e->e_phnum);
	add_auxv(auxv_temp, &auxv_n, AT_PAGESZ, page_size);
	add_auxv(auxv_temp, &auxv_n, AT_UID, getuid());
	add_auxv(auxv_temp, &auxv_n, AT_EUID, geteuid());
	add_auxv(auxv_temp, &auxv_n, AT_GID, getgid());
	add_auxv(auxv_temp, &auxv_n, AT_EGID, getegid());
	add_auxv(auxv_temp, &auxv_n, AT_RANDOM, (uint64_t)at_random);

	//additions for task 5
	add_auxv(auxv_temp, &auxv_n, AT_ENTRY, e->e_entry + load_base);
	add_auxv(auxv_temp, &auxv_n, AT_NULL, 0);

	size_t argc_size = sizeof(uint64_t);
	size_t argv_size = (argc + 1) * sizeof(char *);
	size_t envp_size = (n + 1) * sizeof(char *);
	size_t auxv_size = auxv_n * sizeof(Elf64_auxv_t);
	size_t total_size = argc_size + argv_size + envp_size + auxv_size;

	sp = sp - total_size;
	sp = (void *)((size_t)sp & ~0xF);

	void *temp = sp;

	*(uint64_t *)temp = (uint64_t)argc;
	temp = temp + argc_size;
	memcpy(temp, argv_temp, argv_size);
	temp = temp + argv_size;
	memcpy(temp, envp_temp, envp_size);
	temp = temp + envp_size;
	memcpy(temp, auxv_temp, auxv_size);

	free(envp_temp);
	free(argv_temp);

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	//additions for task 5
	void (*entry)() = (void (*)())(e->e_entry + load_base);

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
