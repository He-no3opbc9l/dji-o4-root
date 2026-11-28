/*
 * selinux_permissive.c - flip SELinux to permissive on DJI O4 Lite (za530).
 *
 * Mechanism: single-byte write to struct selinux_state via /dev/mem.
 * /dev/mem is rw-accessible from adb-shell su:s0 on this device
 * (STRICT_DEVMEM is not enforced).
 *
 *   struct selinux_state @ phys 0x011c5998 on za530 kernel 5.4.123-rt59
 *   (build 20260414). First 4 bytes:
 *       00 01 00 01  =  disabled=0, enforcing=1, checkreqprot=0, initialized=1
 *       LE word      =  0x01000100 (enforcing) / 0x01000000 (permissive)
 *
 * This is NOT persistent across reboot - the kernel loads with enforcing=1
 * by default from policy. Re-run after each power cycle.
 *
 * Usage:
 *   selinux_permissive flip    - enforcing -> permissive
 *   selinux_permissive revert  - permissive -> enforcing
 *   selinux_permissive status  - print current state
 *
 * If the kernel is rebuilt and the address shifts, re-run the scanner
 * (tee_research/src/selinux_scan.c) to find the new phys addr. Signature:
 *   u32 @ phys == 0x01000100, followed by policycap bytes and kernel
 *   pointers in arm64 linear map (0xffffffc0...).
 *
 * Authorized use only. Target is the user's own hardware.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Address determined by RAM scan; update per-build if kernel is rebuilt. */
#define SELINUX_STATE_PHYS 0x011c5998ULL

static int do_status(int fd) {
    uint32_t w = 0;
    if (pread(fd, &w, 4, SELINUX_STATE_PHYS) != 4) {
        perror("pread");
        return 1;
    }
    printf("selinux_state @ 0x%llx = 0x%08x\n",
           (unsigned long long)SELINUX_STATE_PHYS, w);
    switch (w) {
        case 0x01000100U: puts("state: enforcing"); return 0;
        case 0x01000000U: puts("state: permissive"); return 0;
        default:          puts("state: UNKNOWN (signature mismatch)"); return 2;
    }
}

static int do_flip(int fd, int to_permissive) {
    uint32_t w = 0;
    if (pread(fd, &w, 4, SELINUX_STATE_PHYS) != 4) {
        perror("pread before");
        return 1;
    }
    uint32_t want_before = to_permissive ? 0x01000100U : 0x01000000U;
    uint32_t want_after  = to_permissive ? 0x01000000U : 0x01000100U;
    unsigned char val    = to_permissive ? 0x00 : 0x01;
    if (w != want_before) {
        fprintf(stderr, "signature mismatch: word is 0x%08x, expected 0x%08x\n",
                w, want_before);
        return 2;
    }
    if (pwrite(fd, &val, 1, SELINUX_STATE_PHYS + 1) != 1) {
        perror("pwrite");
        return 1;
    }
    if (pread(fd, &w, 4, SELINUX_STATE_PHYS) != 4) {
        perror("pread after");
        return 1;
    }
    if (w != want_after) {
        fprintf(stderr, "write did not take, word now 0x%08x\n", w);
        return 3;
    }
    puts(to_permissive ? "selinux: permissive" : "selinux: enforcing");
    return 0;
}

int main(int argc, char **argv) {
    const char *op = argc >= 2 ? argv[1] : "flip";
    int fd = open("/dev/mem", O_RDWR);
    if (fd < 0) {
        perror("open /dev/mem");
        return 1;
    }
    int rc;
    if      (!strcmp(op, "status"))                                   rc = do_status(fd);
    else if (!strcmp(op, "flip")   || !strcmp(op, "permissive") || !strcmp(op, "off")) rc = do_flip(fd, 1);
    else if (!strcmp(op, "revert") || !strcmp(op, "enforcing")  || !strcmp(op, "on"))  rc = do_flip(fd, 0);
    else {
        fprintf(stderr, "usage: %s [status|flip|revert]\n", argv[0]);
        rc = 2;
    }
    close(fd);
    return rc;
}
