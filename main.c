#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <fcntl.h>
#include <termios.h>

#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#define ARRAY_LEN(xs) (sizeof(xs)/sizeof(*xs))

struct host_addr {
    in_addr_t addr;
    unsigned short port;
};

int connect_to_host(const struct host_addr* haddr)
{
    int sock;
    struct sockaddr_in saddr;
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(haddr->port);
    saddr.sin_addr.s_addr = haddr->addr;
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        fprintf(stderr, "ERROR: could not create socket: %s\n",
                strerror(errno));
        return -1;
    }
    if (connect(sock, (struct sockaddr*)&saddr, sizeof(saddr)) < 0) {
        fprintf(stderr, "ERROR: could not connect: %s\n", strerror(errno));
        return -1;
    }
    return sock;
}

int parse_host(const char *addr, struct host_addr *haddr)
{
    char buf[64];
    char *colon = strchr(addr, ':');
    if (colon == NULL) return 0;
    assert((int)sizeof(buf) >= colon - addr);
    memcpy(buf, addr, colon - addr);
    buf[colon - addr] = 0;
    if (!inet_pton(AF_INET, buf, &haddr->addr)) {
        fprintf(stderr, "Invalid address: %s\n", addr);
        return 0;
    }
    haddr->port = atoi(++colon);

    return 1;
}

enum {
    PFD_REM = 0,
    PFD_LOC
};

void run_shell(char *pn)
{
    if (fork() == 0) {
        char *const argv[] = {NULL};
        int tfd = open(pn, O_RDWR);
        dup2(tfd, 0);
        dup2(tfd, 1);
        dup2(tfd, 2);
        execvp("bash", argv);
    }
}

int read_all(int fd, char *buf, size_t sz)
{
    size_t n = 0;
    do {
        int r = read(fd, buf + n, sz);
        if (r <= 0) return 1;
        n += r;
        sz -= r;
    } while (sz);
    return 0;
}

int write_all(int fd, const char *buf, size_t sz)
{
    do {
        int n = write(fd, buf, sz);
        if (n < 0) return 1;
        sz -= n;
        buf += n;
    } while (sz);
    return 0;
}

int client_read_rem(int fd, int mst)
{
    int command = 0;
    if (read(fd, &command, 1) <= 0) return -1;
    switch (command) {
    case 0: {
        struct { unsigned short rows, cols; } ws;
        struct winsize iws;
        read_all(fd, (char*)&ws, sizeof(ws));
        ioctl(mst, TIOCGWINSZ, &iws);
        iws.ws_row = ws.rows;
        iws.ws_col = ws.cols;
        ioctl(mst, TIOCSWINSZ, &iws);
    } break;
    case 1: {
        unsigned short sz;
        char buf[4096];

        if (read_all(fd, (char*)&sz, sizeof(sz))) break;
        assert(sizeof(buf) >= sz);
        read_all(fd, buf, sz);
        write_all(mst, buf, sz);
    } break;
    default: assert(0 && "unknown packet");
    }
    return 0;
}

int clpfd_read(int mst, int fd)
{
    char buf[4096];
    int n = read(mst, buf, sizeof(buf));
    if (n <= 0) return -1;
    write_all(fd, buf, n);
    return 0;
}

int client_serv_io(struct pollfd (*pfds)[2])
{
    size_t i;
    for (i = 0; i < ARRAY_LEN(*pfds); ++i) {
        if (!(*pfds)[i].revents) continue;
        if (i == PFD_REM) {
            if (client_read_rem((*pfds)[i].fd, (*pfds)[!i].fd) < 0) return -1;
        } else if (i == PFD_LOC) {
            if (clpfd_read((*pfds)[i].fd, (*pfds)[!i].fd) < 0) return -1;
        } else assert(0 && "unreachable");
        (*pfds)[i].revents = 0;
    }
    return 0;
}

int open_pt(int sock)
{
    char *name;
    struct pollfd pfds[2] = {0};
    int pt = getpt();
    grantpt(pt);
    unlockpt(pt);
    name = ptsname(pt);

    pfds[PFD_REM].fd = sock;
    pfds[PFD_REM].events = POLLIN;

    pfds[PFD_LOC].fd = pt;
    pfds[PFD_LOC].events = POLLIN;

    run_shell(name);

    for (;;) {
        int ret, wstatus = 0;
        poll(pfds, ARRAY_LEN(pfds), -1);
        ret = wait4(-1, &wstatus, WNOHANG, NULL);
        if (ret != 0 && WIFEXITED(wstatus)) break;
        if (client_serv_io(&pfds) < 0) break;
    }
    close(pt);

    return 1;
}

struct {
    struct winsize ws;
    int resized;
} _win_size;

void winres_server(int sig)
{
    (void) sig;

    ioctl(0, TIOCGWINSZ, &_win_size.ws);
    _win_size.resized = 1;
    signal(SIGWINCH, winres_server);
}

void send_resize(int fd)
{
    char buf[16];
    char *b = buf;
    *(b++) = 0; /* resize packet */
    *(int*)b = _win_size.ws.ws_row; b += 2;
    *(int*)b = _win_size.ws.ws_col; b += 2;

    write(fd, buf, b - buf);
    _win_size.resized = 0;
}

void send_data_packet(int fd, const char *data, int size)
{
    char buf[16];
    char *b = buf;
    *(b++) = 1; /* data packet */
    *(unsigned short*)b = size; b += 2;
    write(fd, buf, b - buf);
    write_all(fd, data, size);
}

int serv_handle_io(struct pollfd (*pfds)[2])
{
    size_t i;
    for (i = 0; i < ARRAY_LEN(*pfds); ++i) {
        char buf[4096];
        char *b = buf;
        if (!(*pfds)[i].revents) continue;
        (*pfds)[i].revents = 0;
        if (i == PFD_REM) {
            int n = read((*pfds)[i].fd, buf, sizeof(buf));
            if (n <= 0) return 0;
            do {
                int w = write(1, b, n);
                b += w;
                n -= w;
            } while (n);
        } else if (i == PFD_LOC) {
            int n = read(0, buf, sizeof(buf));
            if (n == 0) return 0;
            send_data_packet((*pfds)[!i].fd, buf, n);
        } else assert(0 && "unreachable");
    }
    return 1;
}

void create_remterm(int fd)
{
    struct termios tos;
    struct pollfd pfds[2] = {0};
    winres_server(SIGWINCH);
    pfds[PFD_REM].fd = fd;
    pfds[PFD_REM].events = POLLIN;

    pfds[PFD_LOC].fd = 0;
    pfds[PFD_LOC].events = POLLIN;

    ioctl(0, TCGETS, &tos);
    cfmakeraw(&tos);
    ioctl(0, TCSETS, &tos);

    for (;;) {
        if (_win_size.resized) {
            send_resize(fd);
        }
        poll(pfds, ARRAY_LEN(pfds), -1);
        if (!serv_handle_io(&pfds)) return;
    }
}

int server(int port)
{
    int sock, opt;
    struct sockaddr_in baddr = {0};
    baddr.sin_family = AF_INET;
    baddr.sin_port = htons(port);

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        fprintf(stderr, "ERROR: could not create socket: %s\n", strerror(errno));
        return 1;
    }

    opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
    if (bind(sock, (struct sockaddr*)&baddr, sizeof(baddr)) < 0) {
        fprintf(stderr, "ERROR: could not bind: %s\n", strerror(errno));
        return 1;
    }
    if (listen(sock, 15) < 0) {
        fprintf(stderr, "ERROR: could not listen: %s\n", strerror(errno));
        return 1;
    }

    for (;;) {
        int fd = accept(sock, NULL, NULL);
        create_remterm(fd);
        close(fd);
    }

    return 0;
}

int main(int argc, char **argv)
{
    int c;
    struct host_addr haddr;
    if (argc < 2) {
        fprintf(stderr, "ERROR: host or command was expected\n");
        return 1;
    }

    if (strcmp(argv[1], "bind") == 0) {
        if (argc < 3) {
            fprintf(stderr, "ERROR: port expected\n");
            return 1;
        }
        return server(atoi(argv[2]));
    }

    if (!parse_host(argv[1], &haddr)) {
        fprintf(stderr, "ERROR: invalid address\n");
        return 1;
    }

    c = connect_to_host(&haddr);
    if (c < 0) {
        return 1;
    }

    if (!open_pt(c)) {
        fprintf(stderr, "ERROR: could not create pseudoterminal\n");
        return 1;
    }

    return 0;
}
