/* Instance name rules, checked runtime directory and instance lock. */
#include "../src/runtime/instance.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char g_root[256];

static char g_roots[16][256];
static int g_nroots;

static void cleanup_roots(void)
{
    for (int i = 0; i < g_nroots; i++) {
        char cmd[300];

        /* test-owned mkdtemp trees only */
        snprintf(cmd, sizeof(cmd), "rm -rf '%.255s'", g_roots[i]);
        if (system(cmd) != 0)
            fprintf(stderr, "cleanup of %s failed\n", g_roots[i]);
    }
    g_nroots = 0;
}

static void fresh_root(void)
{
    char tmpl[] = "/tmp/vlte-inst-XXXXXX";

    assert(mkdtemp(tmpl));
    snprintf(g_root, sizeof(g_root), "%s", tmpl);
    assert(g_nroots < 16);
    snprintf(g_roots[g_nroots++], sizeof(g_roots[0]), "%s", tmpl);
    assert(setenv("VLTE_RUNTIME_DIR", g_root, 1) == 0);
}

static void test_name_rules(void)
{
    char big[40];

    assert(instance_name_valid("ue1"));
    assert(instance_name_valid("lab-a_2"));
    assert(!instance_name_valid(""));
    assert(!instance_name_valid(NULL));
    assert(!instance_name_valid("UE1"));
    assert(!instance_name_valid("../x"));
    assert(!instance_name_valid("-x"));
    assert(!instance_name_valid("_x"));
    memset(big, 'a', 32);
    big[32] = '\0';
    assert(instance_name_valid(big));
    big[32] = 'a';
    big[33] = '\0';
    assert(!instance_name_valid(big));
}

static void test_name_from_config(void)
{
    char n[40];

    assert(instance_name_from_config("/etc/virtuallte/ue1.conf", n, sizeof(n)) == 0);
    assert(!strcmp(n, "ue1"));
    assert(instance_name_from_config(NULL, n, sizeof(n)) == 0);
    assert(!strcmp(n, "default"));
    assert(instance_name_from_config("/x/Bad Name.conf", n, sizeof(n)) == -EINVAL);
}

static void test_open_creates_modes(void)
{
    struct instance_runtime rt;
    struct stat st;
    char p[300];

    fresh_root();
    assert(instance_runtime_open("ue1", &rt) == 0);
    assert(!strcmp(rt.name, "ue1"));
    snprintf(p, sizeof(p), "%s/ue1", g_root);
    assert(!strcmp(rt.dir, p));
    snprintf(p, sizeof(p), "%s/ue1/control.sock", g_root);
    assert(!strcmp(rt.control_path, p));
    assert(stat(rt.dir, &st) == 0 && (st.st_mode & 07777) == 0755);
    snprintf(p, sizeof(p), "%s/ue1.lock", g_root);
    assert(stat(p, &st) == 0 && (st.st_mode & 07777) == 0600);
    snprintf(p, sizeof(p), "%s/ue1/instance.lock", g_root);
    assert(stat(p, &st) < 0); /* nothing inside the directory */
    snprintf(p, sizeof(p), "%s/ue1.lock", g_root);
    instance_runtime_close(&rt);
    assert(rt.lock_fd < 0);
    assert(stat(p, &st) == 0); /* never unlinked */
}

static int child_open_rc(void)
{
    pid_t pid = fork();
    int status;

    assert(pid >= 0);
    if (pid == 0) {
        struct instance_runtime rt;
        int rc = instance_runtime_open("ue1", &rt);

        _exit(rc == 0 ? 0 : rc == -EADDRINUSE ? 10 : 11);
    }
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void test_second_open_busy(void)
{
    struct instance_runtime rt;

    fresh_root();
    assert(instance_runtime_open("ue1", &rt) == 0);
    assert(child_open_rc() == 10);
    instance_runtime_close(&rt);
    assert(child_open_rc() == 0);
}

static void test_lock_released_on_death(void)
{
    struct instance_runtime rt;
    pid_t pid;
    int status;

    fresh_root();
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        _exit(instance_runtime_open("ue1", &rt) == 0 ? 0 : 1);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(instance_runtime_open("ue1", &rt) == 0);
    instance_runtime_close(&rt);
}

static void test_rejects_group_writable(void)
{
    struct instance_runtime rt;
    char p[300];

    fresh_root();
    assert(instance_runtime_open("ue1", &rt) == 0);
    instance_runtime_close(&rt);
    snprintf(p, sizeof(p), "%s/ue1", g_root);
    assert(chmod(p, 0770) == 0);
    assert(instance_runtime_open("ue1", &rt) == -EPERM);
    assert(chmod(p, 0755) == 0);
    assert(chmod(g_root, 0775) == 0);
    assert(instance_runtime_open("ue1", &rt) == -EPERM);
}

static void test_rejects_symlink(void)
{
    struct instance_runtime rt;
    char p[300], t[300];

    fresh_root();
    snprintf(t, sizeof(t), "%s/elsewhere", g_root);
    assert(mkdir(t, 0755) == 0);
    snprintf(p, sizeof(p), "%s/ue1", g_root);
    assert(symlink(t, p) == 0);
    assert(instance_runtime_open("ue1", &rt) == -EPERM);
}

static void test_sticky_root_accepted(void)
{
    struct instance_runtime rt;
    char p[300];

    fresh_root();
    assert(chmod(g_root, 01777) == 0);
    assert(instance_runtime_open("ue1", &rt) == 0);
    instance_runtime_close(&rt);
    /* The sticky exemption never applies to the instance directory. */
    snprintf(p, sizeof(p), "%s/ue1", g_root);
    assert(chmod(p, 01777) == 0);
    assert(instance_runtime_open("ue1", &rt) == -EPERM);
}

/* systemd removes /run/virtuallte/<name> when a unit stops, even one that
 * was refused because another daemon holds the name: the lock survives. */
static void test_lock_survives_directory_removal(void)
{
    struct instance_runtime rt;
    char cmd[320];

    fresh_root();
    assert(instance_runtime_open("ue1", &rt) == 0);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s/ue1'", g_root);
    assert(system(cmd) == 0);
    assert(child_open_rc() == 10);
    instance_runtime_close(&rt);
    assert(child_open_rc() == 0);
}

static void test_rejects_foreign_lock_file(void)
{
    struct instance_runtime rt;
    char lock[300];

    fresh_root();
    snprintf(lock, sizeof(lock), "%s/ue1.lock", g_root);
    assert(mkdir(lock, 0700) == 0); /* not a regular file */
    assert(instance_runtime_open("ue1", &rt) < 0);
    assert(rt.lock_fd < 0);
}

static void test_rejects_symlinked_lock(void)
{
    struct instance_runtime rt;
    char lock[320], target[320];

    fresh_root();
    snprintf(target, sizeof(target), "%s/victim", g_root);
    snprintf(lock, sizeof(lock), "%s/ue1.lock", g_root);
    assert(symlink(target, lock) == 0);
    assert(instance_runtime_open("ue1", &rt) < 0);
    assert(rt.lock_fd < 0);
    assert(access(target, F_OK) != 0); /* nothing created through the link */
}

static void test_base_selection(void)
{
    const char *base;

    assert(setenv("VLTE_RUNTIME_DIR", "/x/rt", 1) == 0);
    assert(setenv("XDG_RUNTIME_DIR", "/run/user/1", 1) == 0);
    assert(!strcmp(instance_runtime_base(), "/x/rt"));
    assert(setenv("VLTE_RUNTIME_DIR", "", 1) == 0); /* empty = unset */
    base = instance_runtime_base();
    if (geteuid() == 0)
        assert(!strcmp(base, "/run/virtuallte"));
    else
        assert(!strcmp(base, "/run/user/1/virtuallte"));
    assert(unsetenv("VLTE_RUNTIME_DIR") == 0);
    assert(setenv("XDG_RUNTIME_DIR", "relative", 1) == 0);
    assert(!strcmp(instance_runtime_base(), "/run/virtuallte"));
    assert(unsetenv("XDG_RUNTIME_DIR") == 0);
    assert(!strcmp(instance_runtime_base(), "/run/virtuallte"));
}

static void test_bad_name_and_long_path(void)
{
    struct instance_runtime rt;
    char deep[256];

    assert(instance_runtime_open("../x", &rt) == -EINVAL);
    memset(deep, 'd', 150);
    deep[150] = '\0';
    assert(setenv("VLTE_RUNTIME_DIR", deep, 1) == 0);
    assert(instance_runtime_open("ue1", &rt) == -ENAMETOOLONG);
}

int main(void)
{
    test_name_rules();
    test_name_from_config();
    test_open_creates_modes();
    test_second_open_busy();
    test_lock_released_on_death();
    test_rejects_group_writable();
    test_rejects_symlink();
    test_sticky_root_accepted();
    test_rejects_symlinked_lock();
    test_lock_survives_directory_removal();
    test_rejects_foreign_lock_file();
    test_base_selection();
    test_bad_name_and_long_path();
    cleanup_roots();
    puts("instance_test: OK");
    return 0;
}
