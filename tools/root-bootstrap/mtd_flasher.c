#define _FILE_OFFSET_BITS 64
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mtd/mtd-user.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define MTD_CHAR_MAJOR 90U

static int is_all_ff(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0xFF) {
            return 0;
        }
    }
    return 1;
}

static int parse_nonneg_int(const char *s, int *out) {
    if (!s || !isdigit((unsigned char)*s)) {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    long val = strtol(s, &end, 10);
    if (errno != 0 || end == s || val < 0 || val > INT_MAX) {
        return -1;
    }
    while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r') {
        end++;
    }
    if (*end != '\0') {
        return -1;
    }
    *out = (int)val;
    return 0;
}

static int parse_mtd_path_num(const char *mtd_path, int *out) {
    const char *base = strrchr(mtd_path, '/');
    base = base ? (base + 1) : mtd_path;
    if (strncmp(base, "mtd", 3) != 0) {
        return -1;
    }
    const char *digits = base + 3;
    if (!isdigit((unsigned char)*digits)) {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    long val = strtol(digits, &end, 10);
    if (errno != 0 || end == digits || *end != '\0' || val < 0 || val > INT_MAX) {
        return -1;
    }
    *out = (int)val;
    return 0;
}

static int resolve_mtd_num(const char *mtd_path, const struct stat *st) {
    if (!S_ISCHR(st->st_mode)) {
        fprintf(stderr, "REFUSED: %s is not a character device\n", mtd_path);
        return -1;
    }
    int path_num = -1;
    int has_path_num = (parse_mtd_path_num(mtd_path, &path_num) == 0);
    if (major(st->st_rdev) == MTD_CHAR_MAJOR) {
        unsigned int minr = minor(st->st_rdev);
        if ((minr & 1U) != 0U) {
            fprintf(stderr, "REFUSED: %s is a read-only MTD device (minor=%u)\n", mtd_path, minr);
            return -1;
        }
        int dev_num = (int)(minr / 2U);
        if (has_path_num && path_num != dev_num) {
            fprintf(stderr,
                    "REFUSED: %s path index (%d) disagrees with char minor (%d)\n",
                    mtd_path, path_num, dev_num);
            return -1;
        }
        return dev_num;
    }
    if (has_path_num) {
        return path_num;
    }
    fprintf(stderr, "REFUSED: cannot determine MTD partition index for %s\n", mtd_path);
    return -1;
}

static int read_sysfs_int(const char *path, int *out) {
    errno = 0;
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    char buf[64];
    if (!fgets(buf, sizeof(buf), fp)) {
        int saved = ferror(fp) ? errno : EINVAL;
        fclose(fp);
        errno = saved ? saved : EINVAL;
        return -1;
    }
    fclose(fp);
    if (parse_nonneg_int(buf, out) != 0) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static void read_mtd_sysfs_name(int mtd_num, const char *mtd_sys_dir, char *out, size_t out_sz) {
    out[0] = '\0';
    if (!mtd_sys_dir || out_sz == 0) {
        return;
    }
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/mtd%d/name", mtd_sys_dir, mtd_num);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return;
    }
    if (fgets(out, (int)out_sz, fp) != NULL) {
        size_t len = strlen(out);
        while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r')) {
            out[--len] = '\0';
        }
    } else {
        out[0] = '\0';
    }
    fclose(fp);
}

static int is_ubi_device_dir_name(const char *name) {
    if (strncmp(name, "ubi", 3) != 0 || !isdigit((unsigned char)name[3])) {
        return 0;
    }
    for (const char *p = name + 3; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) {
            return 0;
        }
    }
    return 1;
}

static int check_ubi_sysfs(int mtd_num, const char *ubi_sys_dir) {
    DIR *dir = opendir(ubi_sys_dir);
    if (!dir) {
        if (errno == ENOENT) {
            return 0;
        }
        fprintf(stderr, "REFUSED: cannot inspect %s: %s\n", ubi_sys_dir, strerror(errno));
        return -1;
    }

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (!is_ubi_device_dir_name(ent->d_name)) {
            continue;
        }
        char path[PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/%s/mtd_num", ubi_sys_dir, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(path)) {
            closedir(dir);
            fprintf(stderr, "REFUSED: sysfs path too long for %s\n", ent->d_name);
            return -1;
        }
        int attached_mtd = -1;
        if (read_sysfs_int(path, &attached_mtd) == 0) {
            if (attached_mtd == mtd_num) {
                fprintf(stderr,
                        "REFUSED: /dev/mtd%d is actively UBI-attached via %s/%s (mtd_num=%d)!\n",
                        mtd_num, ubi_sys_dir, ent->d_name, attached_mtd);
                closedir(dir);
                return -1;
            }
        } else if (errno != ENOENT) {
            fprintf(stderr, "REFUSED: failed to read %s: %s\n", path, strerror(errno));
            closedir(dir);
            return -1;
        }
    }

    closedir(dir);
    return 0;
}

static int match_prefixed_mtd_num(const char *s, const char *prefix, int mtd_num, int allow_comma) {
    size_t plen = strlen(prefix);
    if (strncmp(s, prefix, plen) != 0) {
        return 0;
    }
    const char *p = s + plen;
    if (!isdigit((unsigned char)*p)) {
        return 0;
    }
    errno = 0;
    char *end = NULL;
    long val = strtol(p, &end, 10);
    if (errno != 0 || end == p || val < 0 || val > INT_MAX) {
        return 0;
    }
    if (*end == '\0' || (allow_comma && *end == ',')) {
        return (int)val == mtd_num;
    }
    return 0;
}

static int token_matches_mtd_cmdline(const char *tok, int mtd_num, const char *mtd_name) {
    if (match_prefixed_mtd_num(tok, "ubi.mtd=", mtd_num, 1)) {
        return 1;
    }
    if (mtd_name && mtd_name[0] != '\0' && strncmp(tok, "ubi.mtd=", 8) == 0) {
        const char *val = tok + 8;
        size_t nlen = strlen(mtd_name);
        if (strncmp(val, mtd_name, nlen) == 0 && (val[nlen] == '\0' || val[nlen] == ',')) {
            return 1;
        }
    }
    if (match_prefixed_mtd_num(tok, "root=/dev/mtdblock", mtd_num, 0) ||
        match_prefixed_mtd_num(tok, "root=mtdblock", mtd_num, 0) ||
        match_prefixed_mtd_num(tok, "root=/dev/mtd", mtd_num, 0) ||
        match_prefixed_mtd_num(tok, "root=mtd", mtd_num, 0) ||
        match_prefixed_mtd_num(tok, "root=mtd:", mtd_num, 0)) {
        return 1;
    }
    return 0;
}

static int check_proc_cmdline(int mtd_num, const char *cmdline_path, const char *mtd_name) {
    FILE *fp = fopen(cmdline_path, "r");
    if (!fp) {
        fprintf(stderr, "REFUSED: cannot open %s: %s\n", cmdline_path, strerror(errno));
        return -1;
    }
    char buf[16384];
    size_t nread = fread(buf, 1, sizeof(buf) - 1, fp);
    int had_err = ferror(fp);
    int at_eof = feof(fp);
    fclose(fp);
    if (had_err || !at_eof) {
        fprintf(stderr, "REFUSED: failed to read complete %s\n", cmdline_path);
        return -1;
    }
    buf[nread] = '\0';

    char *p = buf;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        char *tok = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
        if (token_matches_mtd_cmdline(tok, mtd_num, mtd_name)) {
            fprintf(stderr,
                    "REFUSED: /dev/mtd%d is referenced as active root/UBI in %s (%s)!\n",
                    mtd_num, cmdline_path, tok);
            return -1;
        }
    }
    return 0;
}

static int mount_source_matches_mtd(const char *src, int mtd_num, const char *ubi_sys_dir) {
    if (match_prefixed_mtd_num(src, "/dev/mtd", mtd_num, 0) ||
        match_prefixed_mtd_num(src, "/dev/mtdblock", mtd_num, 0) ||
        match_prefixed_mtd_num(src, "mtdblock", mtd_num, 0) ||
        match_prefixed_mtd_num(src, "mtd:", mtd_num, 0) ||
        match_prefixed_mtd_num(src, "mtd", mtd_num, 0)) {
        return 1;
    }

    const char *ubi_ptr = NULL;
    if (strncmp(src, "/dev/ubi", 8) == 0 && isdigit((unsigned char)src[8])) {
        ubi_ptr = src + 8;
    } else if (strncmp(src, "ubi", 3) == 0 && isdigit((unsigned char)src[3])) {
        ubi_ptr = src + 3;
    }
    if (ubi_ptr != NULL) {
        errno = 0;
        char *end = NULL;
        long ubi_idx = strtol(ubi_ptr, &end, 10);
        if (errno == 0 && end != ubi_ptr && ubi_idx >= 0 && ubi_idx <= INT_MAX &&
            (*end == ':' || *end == '_' || *end == '\0')) {
            char path[PATH_MAX];
            int n = snprintf(path, sizeof(path), "%s/ubi%ld/mtd_num", ubi_sys_dir, ubi_idx);
            int attached_mtd = -1;
            if (n > 0 && (size_t)n < sizeof(path) &&
                read_sysfs_int(path, &attached_mtd) == 0 &&
                attached_mtd == mtd_num) {
                return 1;
            }
        }
    }
    return 0;
}

static int check_proc_mounts(int mtd_num, const char *mounts_path, const char *ubi_sys_dir) {
    FILE *fp = fopen(mounts_path, "r");
    if (!fp) {
        fprintf(stderr, "REFUSED: cannot open %s: %s\n", mounts_path, strerror(errno));
        return -1;
    }
    char line[4096];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char src[512];
        char target[512];
        target[0] = '\0';
        if (sscanf(line, "%511s %511s", src, target) >= 1) {
            if (mount_source_matches_mtd(src, mtd_num, ubi_sys_dir)) {
                fprintf(stderr,
                        "REFUSED: /dev/mtd%d is actively mounted in %s (%s on %s)!\n",
                        mtd_num, mounts_path, src, target[0] ? target : "?");
                fclose(fp);
                return -1;
            }
        }
    }
    if (ferror(fp)) {
        fprintf(stderr, "REFUSED: error reading %s\n", mounts_path);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

static int check_mtd_not_in_use(int mtd_num,
                                const char *ubi_sys_dir,
                                const char *mtd_sys_dir,
                                const char *cmdline_path,
                                const char *mounts_path) {
    char mtd_name[128];
    read_mtd_sysfs_name(mtd_num, mtd_sys_dir, mtd_name, sizeof(mtd_name));
    if (check_ubi_sysfs(mtd_num, ubi_sys_dir) != 0) {
        return -1;
    }
    if (check_proc_cmdline(mtd_num, cmdline_path, mtd_name) != 0) {
        return -1;
    }
    if (check_proc_mounts(mtd_num, mounts_path, ubi_sys_dir) != 0) {
        return -1;
    }
    return 0;
}

static ssize_t read_full(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static int pwrite_full(int fd, const uint8_t *buf, size_t len, off_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t w = pwrite(fd, buf + done, len - done, off + (off_t)done);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int pread_full(int fd, uint8_t *buf, size_t len, off_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, buf + done, len - done, off + (off_t)done);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        done += (size_t)r;
    }
    return 0;
}

#ifndef MTD_FLASHER_UNIT_TEST
int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <mtd_dev> <image_file>\n", argv[0]);
        return 2;
    }

    const char *mtd_path = argv[1];
    const char *img_path = argv[2];

    /* Open read-only first so live-partition & capacity checks complete before acquiring write access. */
    int ro_fd = open(mtd_path, O_RDONLY);
    if (ro_fd < 0) {
        perror("open mtd_dev (O_RDONLY)");
        return 1;
    }

    struct stat mtd_st;
    if (fstat(ro_fd, &mtd_st) < 0) {
        perror("fstat mtd_dev");
        close(ro_fd);
        return 1;
    }

    int mtd_num = resolve_mtd_num(mtd_path, &mtd_st);
    if (mtd_num < 0) {
        close(ro_fd);
        return 1;
    }

    if (check_mtd_not_in_use(mtd_num, "/sys/class/ubi", "/sys/class/mtd", "/proc/cmdline", "/proc/mounts") != 0) {
        fprintf(stderr, "Aborting before touching flash on %s.\n", mtd_path);
        close(ro_fd);
        return 1;
    }

    struct mtd_info_user mtd;
    memset(&mtd, 0, sizeof(mtd));
    if (ioctl(ro_fd, MEMGETINFO, &mtd) < 0) {
        perror("ioctl MEMGETINFO");
        close(ro_fd);
        return 1;
    }

    if (mtd.erasesize != 131072 || mtd.writesize != 2048 || mtd.size == 0 ||
        (mtd.size % mtd.erasesize) != 0) {
        fprintf(stderr, "Unexpected MTD geometry on %s: size=%u erasesize=%u writesize=%u\n",
                mtd_path, mtd.size, mtd.erasesize, mtd.writesize);
        close(ro_fd);
        return 1;
    }

    int img_fd = open(img_path, O_RDONLY);
    if (img_fd < 0) {
        perror("open image_file");
        close(ro_fd);
        return 1;
    }

    struct stat st;
    if (fstat(img_fd, &st) < 0) {
        perror("fstat image_file");
        close(img_fd);
        close(ro_fd);
        return 1;
    }
    uint64_t img_size = (uint64_t)st.st_size;
    if (img_size == 0) {
        fprintf(stderr, "Empty image file: %s\n", img_path);
        close(img_fd);
        close(ro_fd);
        return 1;
    }

    /* Pre-scan ALL eraseblocks via MEMGETBADBLOCK before erasing block 0. */
    uint64_t total_pebs = (uint64_t)mtd.size / (uint64_t)mtd.erasesize;
    uint64_t good_pebs = 0;
    uint64_t pre_bad_pebs = 0;
    for (uint64_t off = 0; off < mtd.size; off += mtd.erasesize) {
        long long off64 = (long long)off;
        int bad = ioctl(ro_fd, MEMGETBADBLOCK, &off64);
        if (bad < 0) {
            perror("ioctl MEMGETBADBLOCK (pre-scan)");
            close(img_fd);
            close(ro_fd);
            return 1;
        }
        if (bad > 0) {
            pre_bad_pebs++;
        } else {
            good_pebs++;
        }
    }

    uint64_t usable_bytes = good_pebs * (uint64_t)mtd.erasesize;
    if (img_size > usable_bytes) {
        fprintf(stderr,
                "REFUSED: image %s (%llu bytes) exceeds usable capacity on %s "
                "(%llu/%llu good PEBs = %llu bytes, %llu bad PEBs); flash untouched.\n",
                img_path,
                (unsigned long long)img_size,
                mtd_path,
                (unsigned long long)good_pebs,
                (unsigned long long)total_pebs,
                (unsigned long long)usable_bytes,
                (unsigned long long)pre_bad_pebs);
        close(img_fd);
        close(ro_fd);
        return 1;
    }

    int mtd_fd = open(mtd_path, O_RDWR | O_SYNC);
    if (mtd_fd < 0) {
        perror("open mtd_dev (O_RDWR)");
        close(img_fd);
        close(ro_fd);
        return 1;
    }

    struct stat rw_st;
    if (fstat(mtd_fd, &rw_st) < 0 || !S_ISCHR(rw_st.st_mode) || rw_st.st_rdev != mtd_st.st_rdev) {
        fprintf(stderr, "REFUSED: %s changed device identity between safety check and write open\n",
                mtd_path);
        close(mtd_fd);
        close(img_fd);
        close(ro_fd);
        return 1;
    }
    close(ro_fd);

    uint8_t *ebuf = malloc(mtd.erasesize);
    uint8_t *vbuf = malloc(mtd.writesize);
    if (!ebuf || !vbuf) {
        fprintf(stderr, "malloc failed\n");
        free(ebuf);
        free(vbuf);
        close(img_fd);
        close(mtd_fd);
        return 1;
    }

    uint64_t remaining = img_size;
    uint64_t written_bytes = 0;
    uint64_t good_pebs_used = 0;
    uint64_t bad_pebs_skipped = 0;

    for (uint64_t off = 0; off < mtd.size; off += mtd.erasesize) {
        long long off64 = (long long)off;
        int bad = ioctl(mtd_fd, MEMGETBADBLOCK, &off64);
        if (bad < 0) {
            perror("ioctl MEMGETBADBLOCK");
            goto fail;
        }
        if (bad > 0) {
            printf("SKIP_BAD 0x%llx\n", (unsigned long long)off);
            bad_pebs_skipped++;
            continue;
        }

        struct erase_info_user ei;
        ei.start = (uint32_t)off;
        ei.length = mtd.erasesize;
        if (ioctl(mtd_fd, MEMERASE, &ei) < 0) {
            fprintf(stderr, "MEMERASE failed at 0x%llx: %s\n",
                    (unsigned long long)off, strerror(errno));
            goto fail;
        }

        if (remaining > 0) {
            memset(ebuf, 0xFF, mtd.erasesize);
            size_t to_read = remaining < mtd.erasesize ? (size_t)remaining : mtd.erasesize;
            ssize_t got = read_full(img_fd, ebuf, to_read);
            if (got != (ssize_t)to_read) {
                fprintf(stderr, "short read on image at remaining=%llu\n",
                        (unsigned long long)remaining);
                goto fail;
            }

            for (uint32_t p = 0; p < mtd.erasesize; p += mtd.writesize) {
                const uint8_t *page = ebuf + p;
                if (is_all_ff(page, mtd.writesize)) {
                    continue;
                }
                if (pwrite_full(mtd_fd, page, mtd.writesize, (off_t)(off + p)) < 0) {
                    fprintf(stderr, "pwrite failed at 0x%llx: %s\n",
                            (unsigned long long)(off + p), strerror(errno));
                    goto fail;
                }
                if (pread_full(mtd_fd, vbuf, mtd.writesize, (off_t)(off + p)) < 0) {
                    fprintf(stderr, "pread failed at 0x%llx: %s\n",
                            (unsigned long long)(off + p), strerror(errno));
                    goto fail;
                }
                if (memcmp(page, vbuf, mtd.writesize) != 0) {
                    fprintf(stderr, "verify mismatch at 0x%llx\n",
                            (unsigned long long)(off + p));
                    goto fail;
                }
            }

            written_bytes += (uint64_t)got;
            remaining -= (uint64_t)got;
            good_pebs_used++;
        }
    }

    if (remaining > 0) {
        fprintf(stderr, "Out of good PEBs on %s: %llu bytes remaining\n",
                mtd_path, (unsigned long long)remaining);
        goto fail;
    }

    printf("OK: written_bytes=%llu good_pebs_used=%llu bad_pebs_skipped=%llu\n",
           (unsigned long long)written_bytes,
           (unsigned long long)good_pebs_used,
           (unsigned long long)bad_pebs_skipped);

    free(ebuf);
    free(vbuf);
    close(img_fd);
    close(mtd_fd);
    return 0;

fail:
    free(ebuf);
    free(vbuf);
    close(img_fd);
    close(mtd_fd);
    return 1;
}
#endif
