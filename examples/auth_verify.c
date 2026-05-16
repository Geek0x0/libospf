#include <libospf/libospf.h>

#include <stdio.h>

int main(void)
{
    uint8_t expected[8] = {'s', 'e', 'c', 'r', 'e', 't', 0, 0};
    uint8_t actual[8] = {'s', 'e', 'c', 'r', 'e', 't', 0, 0};
    libospf_err_t err = libospf_auth_simple_verify(expected, actual);

    if (err != LIBOSPF_OK) {
        fprintf(stderr, "auth failed: %s\n", libospf_strerror(err));
        return 1;
    }
    printf("auth=ok\n");
    return 0;
}
