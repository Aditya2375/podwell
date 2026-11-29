/* podwell command line: run, ps, stop, rm, spec. */
#define _GNU_SOURCE
#include "podwell.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void usage(FILE *out) {
    fputs(
        "podwell " PODWELL_VERSION " - a small Linux container runtime\n"
        "\n"
        "  podwell run [flags] -- <command> [args...]\n"
        "      --rootfs DIR       directory that becomes the container's / (required)\n"
        "      --hostname NAME    UTS hostname (default: podwell)\n"
        "      --id NAME          container id (default: random)\n"
        "      --workdir PATH     working directory inside the container (default: /)\n"
        "      --env KEY=VALUE    set an environment variable (repeatable)\n"
        "      --memory-max MB    cgroup v2 memory limit\n"
        "      --pids-max N       cgroup v2 process limit\n"
        "      --no-net           fresh network namespace (loopback only)\n"
        "      --read-only        remount the rootfs read-only\n"
        "      --rootless         force a user namespace even when running as root\n"
        "      --no-seccomp       do not install the default syscall filter\n"
        "  podwell ps            list running containers\n"
        "  podwell stop ID       send SIGTERM to a container\n"
        "  podwell rm ID         forget a stopped container\n"
        "  podwell spec --json   print the default isolation profile\n",
        out);
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    const char *sub = argv[1];
    if (strcmp(sub, "spec") == 0) {
        if (argc == 3 && strcmp(argv[2], "--json") == 0) { pw_spec_print_json(); return 0; }
        if (argc == 2) { pw_spec_print_json(); return 0; }
        usage(stderr);
        return 2;
    }
    if (strcmp(sub, "ps") == 0) { pw_state_list(); return 0; }
    if (strcmp(sub, "stop") == 0) {
        if (argc != 3) { usage(stderr); return 2; }
        if (pw_state_stop(argv[2]) < 0) pw_die("no running container with that id");
        printf("stopped %s\n", argv[2]);
        return 0;
    }
    if (strcmp(sub, "rm") == 0) {
        if (argc != 3) { usage(stderr); return 2; }
        int r = pw_state_remove(argv[2]);
        if (r == -2) pw_die("container is still running");
        if (r < 0) pw_die("no container with that id");
        return 0;
    }
    if (strcmp(sub, "run") != 0) { usage(stderr); return 2; }

    struct pw_config cfg;
    pw_config_defaults(&cfg);
    char err[128] = {0};
    if (pw_parse_run(&cfg, argc - 2, argv + 2, err, sizeof err) < 0) {
        fprintf(stderr, "podwell: %s\n\n", err);
        usage(stderr);
        return 2;
    }
    struct stat st;
    if (stat(cfg.rootfs, &st) < 0 || !S_ISDIR(st.st_mode))
        pw_die("rootfs %s is not a directory", cfg.rootfs);

    /* validate the state dir before spawn: if it is unusable we must find
     * out before a container exists, and if the save still fails the child
     * must not be left running orphaned and invisible to ps/stop */
    pw_state_prepare();
    pid_t child = pw_spawn(&cfg);
    if (pw_state_save(&cfg, child) < 0) {
        kill(child, SIGKILL);
        int status;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        pw_cgroup_remove(&cfg);
        pw_die("could not record container state");
    }
    int code = pw_supervise(&cfg, child);
    return code;
}
