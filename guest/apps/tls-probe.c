#define _POSIX_C_SOURCE 200809L
// In-guest TLS client (docs/guest-tls-plan.md). TLS 1.3 only; certificate chain and host
// name are always verified; status lines on fd 2 are fixed text only.
//
// Guest mode (no arguments, inside the download VM):
//   1. GET /tls-target from the mock gateway (plain HTTP on the private mock network). The
//      host answers with "<unix time>\n<host>\n<path>\n<64 hex seed>\n". The time is used
//      for certificate validity only (the guest has no clock); the seed is mixed into the
//      DRBG personalization in addition to the kernel's own randomness.
//   2. Connect to the mock gateway on TCP 443. The gateway relays ciphertext only.
//   3. Verify the HTTP response (200, Content-Length <= 64 KiB, no encodings) and write the
//      body followed by its SHA-256 to stdout. Headers never leave the guest.
//
// Loopback test mode: tls-probe <host> <path>
//   Ciphertext on fd 0/1, raw response (headers + body) on fd 3. Used by
//   tools/check_guest_tls.py with a local test server.
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#ifndef CA_BUNDLE
#define CA_BUNDLE "/etc/ssl/my_vm-ca-bundle.pem"
#endif
#define BODY_LIMIT (1024 * 1024)
#define HEADER_LIMIT 4096
#define REQUEST_LIMIT 2304
#define MOCK_HOST "example.test"

static unsigned char chunk[4096];
static char req[REQUEST_LIMIT];
static unsigned char response[HEADER_LIMIT + BODY_LIMIT];
static char target_host[254];
static char target_path[2049];
static unsigned char seed[32];

// Certificate validity needs wall-clock time, which the guest does not have. When the host
// supplied a time, this definition (linked into the executable) is what Mbed TLS's X.509
// code calls; it advances with the monotonic clock.
static time_t base_epoch;
static struct timespec base_mono;
time_t time(time_t *out) {
    struct timespec now = {0};
    time_t t;
    if (base_epoch) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        t = base_epoch + (now.tv_sec - base_mono.tv_sec);
    } else {
        // Loopback test mode only: the host's own clock. Guest mode always sets base_epoch.
        clock_gettime(CLOCK_REALTIME, &now);
        t = now.tv_sec;
    }
    if (out) *out = t;
    return t;
}

// In guest mode stdout and stderr share the result file, so failures print nothing there:
// the host accepts a result only if it ends with the SHA-256 of the body before it.
static bool quiet;
static int fail(const char *stage) {
    if (!quiet) dprintf(2, "TLS refused: %s\n", stage);
    return 1;
}

static int fd_in = 0, fd_out = 1;

static int transport_send(void *ctx, const unsigned char *buf, size_t len) {
    (void)ctx;
    ssize_t n = write(fd_out, buf, len);
    if (n < 0) return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
    return (int)n;
}

// Guest mode: the mock gateway holds downstream ciphertext until the guest asks for it, so
// the vCPU never blocks on the network. While waiting, send an empty UDP "poke" to the
// gateway (port 4433) with backoff; give up after IDLE_LIMIT_MS without data.
#define IDLE_LIMIT_MS 20000
static int poke_fd = -1;
static struct sockaddr_storage poke_addr;
static socklen_t poke_len;

static int wait_readable(void) {
    if (poke_fd < 0) return 0;
    int waited = 0, step = 2;
    for (;;) {
        struct pollfd p = {.fd = fd_in, .events = POLLIN};
        int r = poll(&p, 1, step);
        if (r > 0) return 0;
        if (r < 0 && errno != EINTR) return -1;
        waited += step;
        if (waited >= IDLE_LIMIT_MS) return -1;
        (void)sendto(poke_fd, "", 0, 0, (const struct sockaddr *)&poke_addr, poke_len);
        if (step < 100) step *= 2;
    }
}

static int transport_recv(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    if (wait_readable()) return MBEDTLS_ERR_NET_RECV_FAILED;
    ssize_t n = read(fd_in, buf, len);
    if (n < 0) return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
    if (n == 0) return MBEDTLS_ERR_NET_CONN_RESET;
    return (int)n;
}

static bool valid_host(const char *h) {
    size_t n = strlen(h);
    if (n == 0 || n > 253 || h[0] == '.' || h[n - 1] == '.' || !strchr(h, '.')) return false;
    for (size_t i = 0; i < n; i++) {
        char c = h[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'))
            return false;
    }
    return true;
}

static bool valid_path(const char *p) {
    size_t n = strlen(p);
    if (n == 0 || n > 2048 || p[0] != '/') return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] <= 0x20 || (unsigned char)p[i] >= 0x7f) return false;
    return true;
}

static int connect_mock(const char *port) {
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM};
    struct addrinfo *addr = NULL;
    if (getaddrinfo(MOCK_HOST, port, &hints, &addr)) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0 && connect(fd, addr->ai_addr, addr->ai_addrlen)) {
        close(fd);
        fd = -1;
    }
    freeaddrinfo(addr);
    return fd;
}

static int open_poke(void) {
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM};
    struct addrinfo *addr = NULL;
    if (getaddrinfo(MOCK_HOST, "4433", &hints, &addr)) return -1;
    if (addr->ai_addrlen > sizeof poke_addr) {
        freeaddrinfo(addr);
        return -1;
    }
    memcpy(&poke_addr, addr->ai_addr, addr->ai_addrlen);
    poke_len = addr->ai_addrlen;
    freeaddrinfo(addr);
    poke_fd = socket(AF_INET, SOCK_DGRAM, 0);
    return poke_fd;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

// Reads the gateway's control answer: time, target host and path, and seed.
static bool read_target(void) {
    static const char get[] = "GET /tls-target HTTP/1.0\r\nHost: " MOCK_HOST "\r\n\r\n";
    static const char head[] = "HTTP/1.0 200 OK\r\n";
    char buf[2600];
    int fd = connect_mock("80");
    if (fd < 0) return false;
    if (write(fd, get, sizeof get - 1) != (ssize_t)(sizeof get - 1)) {
        close(fd);
        return false;
    }
    size_t used = 0;
    for (;;) {
        ssize_t n = read(fd, buf + used, sizeof buf - 1 - used);
        if (n < 0) {
            close(fd);
            return false;
        }
        if (n == 0) break;
        used += (size_t)n;
        if (used == sizeof buf - 1) {
            close(fd);
            return false;
        }
    }
    close(fd);
    buf[used] = '\0';
    char *body = strstr(buf, "\r\n\r\n");
    if (strncmp(buf, head, sizeof head - 1) || !body) return false;
    body += 4;
    char *epoch = strtok(body, "\n");
    char *host = strtok(NULL, "\n");
    char *path = strtok(NULL, "\n");
    char *hex = strtok(NULL, "\n");
    if (!epoch || !host || !path || !hex || strtok(NULL, "\n")) return false;
    char *end = NULL;
    long long t = strtoll(epoch, &end, 10);
    // Sanity window: 2025-01-01 .. 2100-01-01.
    if (*end || t < 1735689600LL || t > 4102444800LL) return false;
    if (!valid_host(host) || !valid_path(path) || strlen(hex) != 64) return false;
    for (size_t i = 0; i < 32; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        seed[i] = (unsigned char)(hi << 4 | lo);
    }
    strcpy(target_host, host);
    strcpy(target_path, path);
    clock_gettime(CLOCK_MONOTONIC, &base_mono);
    base_epoch = (time_t)t;
    mbedtls_platform_zeroize(buf, sizeof buf);
    return true;
}

// Strict HTTP/1.x response check; on success *body/*len describe the payload.
static bool parse_response(unsigned char *data, size_t n, unsigned char **body, size_t *len) {
    unsigned char *end = NULL;
    for (size_t i = 0; i + 4 <= n && i < HEADER_LIMIT; i++)
        if (!memcmp(data + i, "\r\n\r\n", 4)) {
            end = data + i;
            break;
        }
    if (!end) return false;
    size_t hlen = (size_t)(end - data);
    if (hlen < 12 || (memcmp(data, "HTTP/1.1 200 ", 13) && memcmp(data, "HTTP/1.0 200 ", 13)))
        return false;
    long long clen = -1;
    for (unsigned char *line = data; line < end;) {
        unsigned char *eol = memchr(line, '\r', (size_t)(end - line));
        if (!eol) eol = end;
        size_t ll = (size_t)(eol - line);
        char tmp[96];
        if (ll < sizeof tmp) {
            for (size_t i = 0; i < ll; i++)
                tmp[i] = (char)((line[i] >= 'A' && line[i] <= 'Z') ? line[i] + 32 : line[i]);
            tmp[ll] = '\0';
            if (!strncmp(tmp, "content-length:", 15)) {
                char *e = NULL;
                clen = strtoll(tmp + 15, &e, 10);
                while (*e == ' ') e++;
                if (*e) return false;
            } else if (!strncmp(tmp, "transfer-encoding:", 18) ||
                       (!strncmp(tmp, "content-encoding:", 17) && !strstr(tmp, "identity"))) {
                return false;
            }
        }
        line = eol + 2;
    }
    size_t got = n - hlen - 4;
    if (clen < 0 || clen > BODY_LIMIT || (size_t)clen != got) return false;
    *body = end + 4;
    *len = got;
    return true;
}

int main(int argc, char **argv) {
    bool guest = argc == 1;
    quiet = guest;
    if (!guest && (argc != 3 || !valid_host(argv[1]) || !valid_path(argv[2])))
        return fail("arguments");
    if (guest) {
        if (!read_target()) return fail("target");
        if (open_poke() < 0) return fail("poke");
        int fd = connect_mock("443");
        if (fd < 0) return fail("connect");
        fd_in = fd_out = fd;
    } else {
        strcpy(target_host, argv[1]);
        strcpy(target_path, argv[2]);
    }

    if (psa_crypto_init() != PSA_SUCCESS) return fail("crypto init");
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt ca;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_x509_crt_init(&ca);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);

    int rc = 1;
    unsigned char pers[15 + sizeof seed];
    memcpy(pers, "my_vm-guest-tls", 15);
    memcpy(pers + 15, seed, sizeof seed);
    size_t total = 0;
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, pers, sizeof pers)) {
        rc = fail("random seed");
        goto out;
    }
    if (mbedtls_x509_crt_parse_file(&ca, CA_BUNDLE) < 0) {
        rc = fail("trust anchors");
        goto out;
    }
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT)) {
        rc = fail("config");
        goto out;
    }
    // TLS 1.3 only: avoids TLS 1.2 client code paths entirely.
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    if (mbedtls_ssl_setup(&ssl, &conf) || mbedtls_ssl_set_hostname(&ssl, target_host)) {
        rc = fail("session setup");
        goto out;
    }
    mbedtls_ssl_set_bio(&ssl, NULL, transport_send, transport_recv, NULL);

    int r;
    while ((r = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
            rc = fail(r == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED ? "certificate" : "handshake");
            goto out;
        }
    }

    int len = snprintf(req, sizeof req,
                       "GET %s HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: identity\r\n"
                       "Connection: close\r\n\r\n", target_path, target_host);
    if (len < 0 || (size_t)len >= sizeof req) {
        rc = fail("request size");
        goto out;
    }
    for (int off = 0; off < len;) {
        r = mbedtls_ssl_write(&ssl, (const unsigned char *)req + off, (size_t)(len - off));
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (r <= 0) {
            rc = fail("request");
            goto out;
        }
        off += r;
    }

    for (;;) {
        r = mbedtls_ssl_read(&ssl, chunk, sizeof chunk);
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE ||
            r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
            continue;
        if (r == 0 || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) break;
        if (r < 0) {
            rc = fail("read");
            goto out;
        }
        if (total + (size_t)r > sizeof response) {
            rc = fail("response too large");
            goto out;
        }
        memcpy(response + total, chunk, (size_t)r);
        total += (size_t)r;
    }
    if (guest) {
        unsigned char *body = NULL;
        size_t blen = 0;
        if (!parse_response(response, total, &body, &blen)) {
            rc = fail("response");
            goto out;
        }
        // Body, then its SHA-256: a partial or missing write cannot pass the host check.
        unsigned char digest[32];
        if (blen == 0 || mbedtls_sha256(body, blen, digest, 0) != 0 ||
            write(1, body, blen) != (ssize_t)blen ||
            write(1, digest, sizeof digest) != (ssize_t)sizeof digest) {
            rc = fail("output");
            goto out;
        }
    } else if (write(3, response, total) != (ssize_t)total) {
        rc = fail("output");
        goto out;
    }
    rc = 0;
out:
    // Plaintext request, response, and seed do not outlive the session.
    mbedtls_platform_zeroize(chunk, sizeof chunk);
    mbedtls_platform_zeroize(req, sizeof req);
    mbedtls_platform_zeroize(response, sizeof response);
    mbedtls_platform_zeroize(seed, sizeof seed);
    mbedtls_platform_zeroize(pers, sizeof pers);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_psa_crypto_free();
    return rc;
}
