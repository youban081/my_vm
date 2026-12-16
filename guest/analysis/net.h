// Optional guest IPv4 mock-network setup. No-op when kernel has CONFIG_NET=n.
#include <arpa/inet.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>

static void set_ipv4(struct sockaddr *sa, unsigned char a, unsigned char b, unsigned char c, unsigned char d) {
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    unsigned char bytes[4] = {a, b, c, d};
    memcpy(&sin.sin_addr.s_addr, bytes, 4);
    memcpy(sa, &sin, sizeof sin);
}

static void bring_up_if(int sock, const char *name,
                        unsigned char a, unsigned char b, unsigned char c, unsigned char d,
                        unsigned char m0, unsigned char m1, unsigned char m2, unsigned char m3) {
    struct ifreq ifr = {0};
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", name);
    set_ipv4(&ifr.ifr_addr, a, b, c, d);
    require(ioctl(sock, SIOCSIFADDR, &ifr) == 0);
    set_ipv4(&ifr.ifr_netmask, m0, m1, m2, m3);
    require(ioctl(sock, SIOCSIFNETMASK, &ifr) == 0);
    require(ioctl(sock, SIOCGIFFLAGS, &ifr) == 0);
    ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP | IFF_RUNNING);
    require(ioctl(sock, SIOCSIFFLAGS, &ifr) == 0);
}

static void configure_mock_net(void) {
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        require(errno == ENOSYS || errno == EAFNOSUPPORT);
        return;
    }
    // IPv6 must stay disabled in this mock-network kernel.
    int s6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    require(s6 == -1 && (errno == EAFNOSUPPORT || errno == ENOSYS));

    struct ifreq ifr = {0};
    memcpy(ifr.ifr_name, "eth0", 5);
    require(ioctl(sock, SIOCGIFHWADDR, &ifr) == 0);
    const unsigned char *mac = (const unsigned char *)ifr.ifr_hwaddr.sa_data;
    require(mac[0] == 0x02 && mac[1] == 0x56 && mac[2] == 0x4d && mac[3] >= 1 && mac[3] <= 254);
    unsigned char octet = mac[3];

    bring_up_if(sock, "lo", 127, 0, 0, 1, 255, 0, 0, 0);
    bring_up_if(sock, "eth0", 198, 18, octet, 2, 255, 255, 255, 0);

    struct rtentry rt = {0};
    char dev[] = "eth0";
    rt.rt_dev = dev;
    set_ipv4(&rt.rt_dst, 0, 0, 0, 0);
    set_ipv4(&rt.rt_genmask, 0, 0, 0, 0);
    set_ipv4(&rt.rt_gateway, 198, 18, octet, 1);
    rt.rt_flags = RTF_UP | RTF_GATEWAY;
    require(ioctl(sock, SIOCADDRT, &rt) == 0);
    require(close(sock) == 0);

    char resolv[48];
    int n = snprintf(resolv, sizeof resolv, "nameserver 198.18.%u.1\n", (unsigned)octet);
    require(n > 0 && (size_t)n < sizeof resolv);
    write_file_mode("/etc/resolv.conf", O_CREAT | O_EXCL, 0444, resolv, 0);
    write_file_mode("/etc/nsswitch.conf", O_CREAT | O_EXCL, 0444, "hosts: files dns\n", 0);
}
