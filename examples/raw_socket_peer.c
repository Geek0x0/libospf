#include <libospf/libospf.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    libospf_io_adapter_t adapter;
    libospf_io_adapter_config_t cfg;
    libospf_err_t rc;

    memset(&adapter, 0, sizeof(adapter));
    memset(&cfg, 0, sizeof(cfg));

    rc = libospf_io_adapter_posix_raw_socket_init(&adapter, &cfg);
    if (rc == LIBOSPF_ERR_UNSUPPORTED) {
        puts("raw socket adapter unsupported in this build");
        return 0;
    }
    if (rc != LIBOSPF_OK) {
        printf("raw socket adapter init failed: %s\n", libospf_strerror(rc));
        return 1;
    }

    puts("raw socket adapter initialized");
    return 0;
}
