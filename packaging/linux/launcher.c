/* STRATA Linux launcher, built for each target with a static musl runtime. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void location(char *dst, const char *root, const char *suffix) {
    if (snprintf(dst, PATH_MAX, "%s/runtime/%s", root, suffix) >= PATH_MAX) {
        fputs("STRATA: installation path too long.\n", stderr);
        exit(1);
    }
}

int main(int argc, char **argv) {
    char root[PATH_MAX], python[PATH_MAX], tcl[PATH_MAX], tk[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", root, sizeof(root));
    if (n <= 0 || (size_t)n >= sizeof(root)) {
        fputs("STRATA: unable to resolve /proc/self/exe.\n", stderr);
        return 1;
    }
    root[n] = '\0';
    *strrchr(root, '/') = '\0';
    location(python, root, "bin/python3.13");
    location(tcl, root, "lib/tcl9.0");
    location(tk, root, "lib/tk9.0");
    if (setenv("STRATA_STANDALONE", "1", 1) ||
        setenv("TCL_LIBRARY", tcl, 1) || setenv("TK_LIBRARY", tk, 1)) {
        perror("STRATA: setting up runtime");
        return 1;
    }
    char **args = calloc((size_t)argc + 8, sizeof(*args));
    if (!args) {
        perror("STRATA");
        return 1;
    }
    args[0] = python;
    args[1] = "-I";
    args[2] = "-B";
    args[3] = "-m";
    args[4] = "strata";
    if (argc <= 1) {
        args[5] = "gui";
    } else if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        args[5] = "selftest";
    } else {
        for (int i = 1; i < argc; ++i) args[4 + i] = argv[i];
    }
    execv(python, args);
    perror("STRATA: cannot start embedded Python");
    free(args);
    return 1;
}
