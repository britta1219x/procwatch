#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include "event_json.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "openat_monitor.skel.h"
#include "path_rules.h"
#include "monitor_stats.h"

#define TASK_COMM_LEN 16

struct open_event {
    unsigned int pid;
    unsigned int uid;
    unsigned char alert_type;
    char comm[TASK_COMM_LEN];
    char path[MAX_PATH_LEN];
};

static volatile sig_atomic_t exiting = 0;
static int json_output = 0;

static void sig_handler(int sig) { exiting = 1; }

static const char *alert_str(unsigned char t)
{
    switch (t) {
    case ALERT_PASSWD:  return "\033[33m[PASSWD ]\033[0m";
    case ALERT_SHADOW:  return "\033[31m[SHADOW ]\033[0m";
    case ALERT_SSHKEY:  return "\033[35m[SSHKEY ]\033[0m";
    case ALERT_SUDOERS: return "\033[31m[SUDOERS]\033[0m";
    default:            return "[UNKNOWN]";
    }
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    struct open_event *e = data;
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    char ts[16];
    strftime(ts, sizeof(ts), "%H:%M:%S", tm);

    if (json_output) {
        printf("{\"event_type\":\"openat\",\"pid\":%u,\"ppid\":0,\"uid\":%u,\"process_name\":",
               e->pid, e->uid);
        print_json_string(e->comm);
        fputs(",\"command_path\":\"\",\"target\":", stdout);
        print_json_string(e->path);
        fputs(",\"risk_level\":\"high\"}\n", stdout);
    } else {
        printf("%s %-8s %-7d %-5d %-16s %s\n",
               alert_str(e->alert_type), ts,
               e->pid, e->uid, e->comm, e->path);
    }
    return 0;
}

static void print_stats(int map_fd)
{
    const char *labels[STAT_COUNT] = {
        "path read failures", "ring buffer reserve failures"
    };

    for (unsigned int key = 0; key < STAT_COUNT; key++) {
        __u64 value = 0;
        if (bpf_map_lookup_elem(map_fd, &key, &value) == 0)
            fprintf(stderr, "%s: %llu\n", labels[key],
                    (unsigned long long)value);
        else
            perror("Failed to read monitor stats");
    }
}

int main(int argc, char **argv)
{
    struct openat_monitor_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err;

    if (argc == 2 && strcmp(argv[1], "--json") == 0)
        json_output = 1;
    else if (argc != 1) {
        fprintf(stderr, "Usage: %s [--json]\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    skel = openat_monitor_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return 1;
    }

    err = openat_monitor_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF programs\n");
        goto cleanup;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        err = -1;
        goto cleanup;
    }

    if (!json_output) {
        printf("Watching sensitive file access... (Ctrl+C to stop)\n\n");
        printf("%-9s %-8s %-7s %-5s %-16s %s\n",
               "ALERT", "TIME", "PID", "UID", "COMM", "PATH");
        printf("%-9s %-8s %-7s %-5s %-16s %s\n",
               "---------", "--------", "-------", "-----",
               "----------------", "--------------------");
    }

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);
        if (err == -EINTR) { err = 0; break; }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }

    print_stats(bpf_map__fd(skel->maps.stats));

cleanup:
    ring_buffer__free(rb);
    openat_monitor_bpf__destroy(skel);
    return err < 0 ? 1 : 0;
}

