#define _POSIX_C_SOURCE 200809L
// G2 of in-guest TLS (docs/guest-tls-plan.md): a TLS 1.3-only HTTPS GET client that
// keeps all plaintext inside the guest. The transport is opaque: ciphertext is read from
// fd 0 and written to fd 1, so the host side only relays encrypted bytes. Plaintext goes
// to fd 3 and is capped at 64 KiB. Status lines go to fd 2 with fixed text only.
//
// Usage (guest only): tls-probe <host> <path>
// Not wired into any guest image yet; this file is built as a static link check.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#ifndef CA_BUNDLE
#define CA_BUNDLE "/etc/ssl/my_vm-ca-bundle.pem"
#endif
#define BODY_LIMIT (64 * 1024)
#define REQUEST_LIMIT 2304

static unsigned char chunk[4096];
static char req[REQUEST_LIMIT];

static int fail(const char *stage) {
    // Fixed strings only: never print server data, names, or addresses.
    dprintf(2, "TLS refused: %s\n", stage);
    return 1;
}

static int transport_send(void *ctx, const unsigned char *buf, size_t len) {
    (void)ctx;
    ssize_t n = write(1, buf, len);
    if (n < 0) return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
    return (int)n;
}

static int transport_recv(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    ssize_t n = read(0, buf, len);
    if (n < 0) return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
    if (n == 0) return MBEDTLS_ERR_NET_CONN_RESET;
    return (int)n;
}

// Host names were validated on the host already; re-check the allowed shape here.
static bool valid_host(const char *h) {
    size_t n = strlen(h);
    if (n == 0 || n > 253 || h[0] == '.' || h[n - 1] == '.') return false;
    for (size_t i = 0; i < n; i++) {
        char c = h[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) return false;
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

int main(int argc, char **argv) {
    if (argc != 3 || !valid_host(argv[1]) || !valid_path(argv[2])) return fail("arguments");
    const char *host = argv[1];
    const char *path = argv[2];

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
    static const unsigned char pers[] = "my_vm-guest-tls";
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, pers, sizeof pers - 1)) {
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
    if (mbedtls_ssl_setup(&ssl, &conf) || mbedtls_ssl_set_hostname(&ssl, host)) {
        rc = fail("session setup");
        goto out;
    }
    mbedtls_ssl_set_bio(&ssl, NULL, transport_send, transport_recv, NULL);

    int r;
    while ((r = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
            rc = fail(mbedtls_ssl_get_verify_result(&ssl) ? "certificate" : "handshake");
            goto out;
        }
    }

    int len = snprintf(req, sizeof req,
                       "GET %s HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: identity\r\n"
                       "Connection: close\r\n\r\n", path, host);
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

    // Response headers and body go to fd 3 untouched, capped; the parser stays separate.
    size_t total = 0;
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
        if (total + (size_t)r > BODY_LIMIT + 4096) {  // headers allowance
            rc = fail("response too large");
            goto out;
        }
        if (write(3, chunk, (size_t)r) != r) {
            rc = fail("output");
            goto out;
        }
        total += (size_t)r;
    }
    rc = 0;
out:
    // Plaintext request and last response chunk do not outlive the session.
    mbedtls_platform_zeroize(chunk, sizeof chunk);
    mbedtls_platform_zeroize(req, sizeof req);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_psa_crypto_free();
    return rc;
}
