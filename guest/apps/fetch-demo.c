// Fixed offline test client. No user URL, filesystem writes or execution.
#include <netdb.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
#ifdef VPN_PROBE
    enum { size = 98 };
    static const char request[] = "GET /release HTTP/1.0\r\nHost: example.test\r\n\r\n";
    static const char header[] = "HTTP/1.0 200 OK\r\nContent-Length: 98\r\nConnection: close\r\n\r\n";
#else
    enum { size = 18 };
    static const char request[] = "GET /handoff HTTP/1.0\r\nHost: example.test\r\n\r\n";
    static const char header[] = "HTTP/1.0 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n";
#endif
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM};
    struct addrinfo *addr = NULL;
    if (getaddrinfo("example.test", "80", &hints, &addr)) return 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int connected = fd >= 0 && !connect(fd, addr->ai_addr, addr->ai_addrlen);
    freeaddrinfo(addr);
    if (!connected || write(fd, request, sizeof request - 1) != sizeof request - 1) return 2;
    char buf[sizeof header - 1 + size];
    size_t used = 0;
    while (used < sizeof buf) {
        ssize_t n = read(fd, buf + used, sizeof buf - used);
        if (n <= 0) return 3;
        used += (size_t)n;
    }
    char extra;
    if (read(fd, &extra, 1) != 0 || memcmp(buf, header, sizeof header - 1)) return 4;
    close(fd);
    return write(STDOUT_FILENO, buf + sizeof header - 1, size) == size ? 0 : 5;
}
