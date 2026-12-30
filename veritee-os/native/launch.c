#include <unistd.h>

/* systemd adds service variables even without Environment=. The measured
 * unit supplies the complete app environment as arguments to this helper. */
int main(int argc, char **argv) {
    char *const app[] = {"/bin/app", NULL};
    if (argc < 2)
        return 1;
    execve(app[0], app, argv + 1);
    return 1;
}
