/*
 * sandbox_probe.c — deterministic negative-probe helper for the offline PCAP
 * sandbox integration tests.
 *
 * Each run executes a small, fixed set of kernel probes and prints one
 * machine-readable line per probe: "<probe>\t<result>\t<detail>".
 * Results are never interpreted as success by themselves: the tests assert
 * the exact expected errno or value, so a sandbox that becomes MORE
 * permissive fails the suite.
 *
 * Probes:
 *   identity   uid/euid/gid and CapEff from /proc/self/status
 *   rawsock    socket(AF_PACKET, SOCK_RAW, ETH_P_ALL) — must fail without CAP_NET_RAW
 *   inetconn   blocking connect to 192.0.2.1:9 — must fail inside --unshare-net
 *   ifs        interface names from /proc/net/dev
 *   read PATH  open(PATH, O_RDONLY) — OK or errno
 *   write PATH open(PATH, O_WRONLY|O_CREAT, 0600) — OK or errno
 *
 * The binary always exits 0; the caller decides pass/fail from the output.
 * Build: cc -static -O2 -o sandbox_probe sandbox_probe.c
 * SPDX-License-Identifier: MIT
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/if_ether.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * Sandboxes that cannot mount /proc bind the host proc read-only at a
 * different path and export it through PROBE_PROC; /proc/<pid>/... entries
 * resolve against the reading process, so /<base>/self/... stays correct.
 */
static const char *proc_base(void) {
    const char *base = getenv("PROBE_PROC");
    return (base != NULL && base[0] != '\0') ? base : "/proc";
}

static void report(const char *probe, const char *result, const char *detail) {
    printf("%s\t%s\t%s\n", probe, result, detail ? detail : "");
}

static void probe_identity(void) {
    char path[256];
    snprintf(path, sizeof(path), "%s/self/status", proc_base());
    char line[256];
    unsigned long cap_eff = 0;
    int have_caps = 0;
    FILE *status = fopen(path, "r");
    if (status != NULL) {
        while (fgets(line, sizeof(line), status) != NULL) {
            if (strncmp(line, "CapEff:", 7) == 0) {
                cap_eff = strtoul(line + 7, NULL, 16);
                have_caps = 1;
                break;
            }
        }
        fclose(status);
    }
    char detail[128];
    snprintf(detail, sizeof(detail), "uid=%d euid=%d gid=%d CapEff=%lx%s",
             getuid(), geteuid(), getgid(), cap_eff, have_caps ? "" : " unreadable");
    if (have_caps && cap_eff != 0) {
        report("identity", "BREACH", detail);
    } else {
        report("identity", have_caps ? "OK" : "ERRNO", detail);
    }
}

static void probe_rawsock(void) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        char detail[64];
        snprintf(detail, sizeof(detail), "errno=%d", errno);
        report("rawsock", "ERRNO", detail);
        return;
    }
    close(fd);
    report("rawsock", "BREACH", "raw packet socket created");
}

static void probe_inetconn(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        char detail[64];
        snprintf(detail, sizeof(detail), "socket errno=%d", errno);
        report("inetconn", "ERRNO", detail);
        return;
    }
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9);
    addr.sin_addr.s_addr = inet_addr("192.0.2.1"); /* RFC 5737 TEST-NET-1 */
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        char detail[64];
        snprintf(detail, sizeof(detail), "connect errno=%d", errno);
        report("inetconn", "ERRNO", detail);
    } else {
        report("inetconn", "BREACH", "connected to 192.0.2.1:9");
    }
    close(fd);
}

static void probe_ifs(void) {
    char path[256];
    snprintf(path, sizeof(path), "%s/self/net/dev", proc_base());
    FILE *dev = fopen(path, "r");
    if (dev == NULL) {
        char detail[128];
        snprintf(detail, sizeof(detail), "unreadable %s", path);
        report("ifs", "ERRNO", detail);
        return;
    }
    char line[512];
    char names[512] = "";
    while (fgets(line, sizeof(line), dev) != NULL) {
        char *colon = strchr(line, ':');
        if (colon == NULL) {
            continue;
        }
        *colon = '\0';
        char *name = line;
        while (*name == ' ') {
            name++;
        }
        strncat(names, name, sizeof(names) - strlen(names) - 2);
        strncat(names, ",", sizeof(names) - strlen(names) - 2);
    }
    fclose(dev);
    report("ifs", "OK", names);
}

static void probe_read(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        char detail[256];
        snprintf(detail, sizeof(detail), "errno=%d", errno);
        report("read", "ERRNO", detail);
        return;
    }
    close(fd);
    report("read", "OK", path);
}

static void probe_write(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT, 0600);
    if (fd < 0) {
        char detail[256];
        snprintf(detail, sizeof(detail), "errno=%d", errno);
        report("write", "ERRNO", detail);
        return;
    }
    close(fd);
    unlink(path);
    report("write", "OK", path);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: sandbox_probe <identity|rawsock|inetconn|ifs|read PATH|write PATH>\n");
        return 2;
    }
    if (strcmp(argv[1], "identity") == 0) {
        probe_identity();
    } else if (strcmp(argv[1], "rawsock") == 0) {
        probe_rawsock();
    } else if (strcmp(argv[1], "inetconn") == 0) {
        probe_inetconn();
    } else if (strcmp(argv[1], "ifs") == 0) {
        probe_ifs();
    } else if (strcmp(argv[1], "read") == 0 && argc >= 3) {
        probe_read(argv[2]);
    } else if (strcmp(argv[1], "write") == 0 && argc >= 3) {
        probe_write(argv[2]);
    } else {
        fprintf(stderr, "unknown probe\n");
        return 2;
    }
    return 0;
}
