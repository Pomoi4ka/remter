#define _GNU_SOURCE
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200112L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <sys/socket.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>

#include <fcntl.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <signal.h>
#include <sys/wait.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>

#include <netinet/tcp.h>

#define ARRAY_LEN(x) (sizeof(x)/sizeof(x[0]))

enum mode_type {
    MODE_LISTENER,
    MODE_HOSTER
};

struct mode {
    enum mode_type type;
    union {
        struct {
            int port;
        } listener;
        struct {
            struct sockaddr_in listener_addr;
        } hoster;
    } as;
};

char *shift_args_(int *argc, char ***argv)
{
    return (*argc) ? *(*argv)++ : NULL;
}

#define shift_args(argc, argv) shift_args_(&argc, &argv)

void help(FILE *s)
{
    fprintf(s, "Usage: ./remter (bind <port>)|(<addr>:<port>)\n");
}

int get_ip_by_name(const char *name, struct sockaddr_in *addr)
{
    struct addrinfo hint = {0}, *ai = NULL;
    hint.ai_family = AF_INET;
    if (getaddrinfo(name, NULL, &hint, &ai)) {
        freeaddrinfo(ai);
        return 0;
    }

    *addr = *((struct sockaddr_in*) ai->ai_addr);
    assert(addr->sin_family == AF_INET);

    freeaddrinfo(ai);
    return 1;
}

struct mode parse_args(int argc, char **argv)
{
    struct mode mode;
    char *arg;
    shift_args(argc, argv);
    arg = shift_args(argc, argv);
    if (strcmp(arg, "--help") == 0) {
        help(stdout);
        exit(0);
    }
    if (strcmp(arg, "bind") == 0) {
        mode.type = MODE_LISTENER;
        arg = shift_args(argc, argv);
        if (!arg) {
            fprintf(stderr, "ERROR: port expected\n");
            exit(1);
        }
        mode.as.listener.port = atoi(arg);
    } else {
        char name[256], *name_end;
        name_end = strchr(arg, ':');
        memcpy(name, arg, name_end - arg);
        name[name_end - arg] = 0;
        mode.type = MODE_HOSTER;
        if (!inet_pton(AF_INET, name, &mode.as.hoster.listener_addr.sin_addr.s_addr) &&
            !get_ip_by_name(name, &mode.as.hoster.listener_addr)) {
            fprintf(stderr, "ERROR: invalid address or name: %s\n", name);
            exit(1);
        }
        mode.as.hoster.listener_addr.sin_family = AF_INET;
        mode.as.hoster.listener_addr.sin_port = htons(atoi(name_end + 1));
    }
    return mode;
}

#define BUFIO_BUFSZ 4096

struct bufio {
    void *handler;
    int (*read)(void *, void *, int);
    int (*write)(void *, const void *, int);
    void (*close)(void *);
    int rb_avail, rb_pos;
    int wb_avail, wb_pos;
    char readbuf[BUFIO_BUFSZ];
    char writebuf[BUFIO_BUFSZ];
};

#define MIN(x, y) (x < y ? x : y)

static int bio_fetch(struct bufio *bio)
{
    int avail = sizeof bio->readbuf - bio->rb_avail;
    int n = bio->read(bio->handler, &bio->readbuf[bio->rb_pos + bio->rb_avail], avail);
    if (n <= 0) return -1;
    bio->rb_avail += n;
    return 0;
}

int bio_read_not_full(struct bufio *bio, void *buf, int size)
{
    int pos = 0, n;
    if (bio->rb_avail == 0) {
        if (bio_fetch(bio) < 0) return -1;
    }
    n = MIN(size - pos, bio->rb_avail);
    assert(n >= 0);
    memcpy(&((char*)buf)[pos], &bio->readbuf[bio->rb_pos], n);
    pos += n;
    bio->rb_pos = (bio->rb_pos + n) % sizeof bio->readbuf;
    bio->rb_avail -= n;

    return pos;
}

int bio_read(struct bufio *bio, void *buf, int size)
{
    int pos = 0;
    while (pos < size) {
        int n;
        if (bio->rb_avail == 0) {
            if (bio_fetch(bio) < 0) return -1;
        }

        n = MIN(size - pos, bio->rb_avail);
        assert(n >= 0);
        memcpy(&((char*)buf)[pos], &bio->readbuf[bio->rb_pos], n);
        pos += n;
        bio->rb_pos = (bio->rb_pos + n) % sizeof bio->readbuf;
        bio->rb_avail -= n;
    }

    return pos;
}

int bio_flush(struct bufio *bio)
{
    while (bio->wb_avail) {
        int n = bio->write(bio->handler, &bio->writebuf[bio->wb_pos], bio->wb_avail);
        if (n < 0) return -1;
        bio->wb_pos = (bio->wb_pos + n) % sizeof bio->writebuf;
        bio->wb_avail -= n;
    }
    return 0;
}

int bio_send(struct bufio *bio, const void *buf, int size)
{
    int pos = 0;
    while (pos < size) {
        int n;
        if (bio->wb_pos + bio->wb_avail == sizeof bio->writebuf) {
            if (bio_flush(bio) < 0) return -1;
        }

        n = MIN(size - pos, (int) sizeof bio->writebuf - bio->wb_pos - bio->wb_avail);
        assert(n >= 0);
        memcpy(&bio->writebuf[bio->wb_pos + bio->wb_avail],
               &((char*)buf)[pos], n);
        pos += n;
        bio->wb_avail += n;
    }

    return 0;
}

void bio_init(struct bufio *bio, void *hnd,
              int (*read)(void *, void *, int),
              int (*write)(void *, const void *, int),
              void (*close)(void *))
{
    memset(bio, 0, sizeof(*bio));
    bio->handler = hnd;
    bio->read = read;
    bio->write = write;
    bio->close = close;
}

void bio_close(struct bufio *bio)
{
    bio->close(bio->handler);
}

#define CIPHER_BIT_LEN 256

struct secure_socket {
    int fd;
    EVP_CIPHER_CTX *enc, *dec;
};

struct secure_socket *
wrap_socket(int fd,
            unsigned char key[CIPHER_BIT_LEN / 8],
            unsigned char iv[CIPHER_BIT_LEN / 8])
{
    struct secure_socket *ss = malloc(sizeof(*ss));
    const EVP_CIPHER *aes = EVP_get_cipherbyname("AES-256-CFB");

    ss->fd = fd;
    ss->enc = EVP_CIPHER_CTX_new();
    ss->dec = EVP_CIPHER_CTX_new();

    EVP_EncryptInit(ss->enc, aes, key, iv);
    EVP_DecryptInit(ss->dec, aes, key, iv);

    return ss;
}

void close_ssocket(void *handler)
{
    struct secure_socket *ss = handler;

    close(ss->fd);
    EVP_CIPHER_CTX_free(ss->enc);
    EVP_CIPHER_CTX_free(ss->dec);
    free(handler);
}

int sget_fd(void *h)
{
    return ((struct secure_socket *)h)->fd;
}

int sread(void *h, void *_buf, int buf_len)
{
    struct secure_socket *ss = h;
    char *buf = _buf;
    char tbuf[1024];
    int n, outl;

    n = read(ss->fd, tbuf, MIN((int)sizeof(tbuf), buf_len));
    if (n <= 0) return -1;
    EVP_DecryptUpdate(ss->dec, (unsigned char *) buf, &outl, (unsigned char *) tbuf, n);
    return outl;
}

int swrite(void *h, const void *_buf, int buf_len)
{
    struct secure_socket *ss = h;
    const unsigned char *buf = _buf;
    unsigned char tbuf[1024];
    int n, off = 0;

    while (off < buf_len) {
        int toff = 0;
        int outl;
        EVP_EncryptUpdate(ss->enc, tbuf, &outl, &buf[off], MIN((int)sizeof(tbuf), buf_len - off));
        off += outl;
        while (toff < outl) {
            n = write(ss->fd, &tbuf[toff], outl - toff);
            if (n < 0) return -1;
            toff += n;
        }
    }
    return buf_len;
}

void bio_upgrade(struct bufio *bio,
                 unsigned char key[CIPHER_BIT_LEN / 8],
                 unsigned char iv[CIPHER_BIT_LEN / 8])
{
    bio->handler = wrap_socket((long)bio->handler, key, iv);
    bio->close = close_ssocket;
    bio->write = swrite;
    bio->read = sread;
}

int socket_read(void *fd, void *b, int n)
{
    return read((long)fd, b, n);
}

int socket_write(void *fd, const void *b, int n)
{
    return write((long)fd, b, n);
}

void socket_close(void *fd)
{
    close((long)fd);
}

enum packet_type {
    PACKET_UPDATE,
    PACKET_WINSIZE
};

#define MAGIC "remter"
#define MAGIC_LEN sizeof(MAGIC) - 1

#define ok(stmt) do { if ((stmt) < 0) goto close; } while (0)

int verify_hoster_hello(struct bufio *bio)
{
    char magic[MAGIC_LEN];

    ok(bio_read(bio, magic, sizeof magic));
    if (memcmp(magic, MAGIC, MAGIC_LEN) != 0) {
        fprintf(stderr, "Dropped connection: not valid magic\n");
        goto close;
    }

    return 0;
 close: return -1;
}

struct listener_handshake_data {
    EVP_PKEY *priv_key;
    char verify_token[32];
};

int send_listener_handshake(struct bufio *bio, struct listener_handshake_data *data)
{
    /*  Listener handshake
          public key len : u16
          public key     : u8[]
          verify token   : u8[32]
     */

    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    unsigned char *pubkey = NULL;
    int len, result = 0;
    char verify_token[32];
    RAND_bytes((unsigned char *) verify_token, sizeof verify_token);

    len = i2d_PublicKey(pkey, NULL);
    ok(len);
    i2d_PublicKey(pkey, &pubkey);

    ok(bio_send(bio, &len, 2));
    ok(bio_send(bio, pubkey, len));
    ok(bio_send(bio, verify_token, sizeof verify_token));
    ok(bio_flush(bio));

    data->priv_key = pkey;
    memcpy(data->verify_token, verify_token, sizeof verify_token);

    if (0) close: result = -1;
    OPENSSL_free(pubkey);
    return result;
}

int receive_and_verify_hoster_handshake(struct bufio *bio, struct listener_handshake_data *data)
{
    /* Hoster handshake:
         enc_verify_token_len : u16
         enc_verify_token     : u8[]
         enc_key_len          : u16
         enc_key              : u8[]
    */

    int result = 0, len = 0;
    size_t outlen;
    unsigned char *verify_token_enc = NULL, *verify_token = NULL;
    unsigned char *key_enc = NULL, *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(data->priv_key, NULL);

    EVP_PKEY_decrypt_init(ctx);

    ok(bio_read(bio, &len, 2));
    verify_token_enc = malloc(len);

    ok(bio_read(bio, verify_token_enc, len));

    if (EVP_PKEY_decrypt(ctx, NULL, &outlen, verify_token_enc, len) <= 0) {
        fprintf(stderr, "Dropped connection: could not decrypt verify token\n");
        goto close;
    }

    verify_token = malloc(outlen);

    EVP_PKEY_decrypt(ctx, verify_token, &outlen, verify_token_enc, outlen);
    if (outlen != sizeof data->verify_token ||
        memcmp(verify_token, data->verify_token, outlen)) {
        fprintf(stderr, "Dropped connection: verify token doesn't match\n");
        goto close;
    }

    ok(bio_read(bio, &len, 2));
    key_enc = malloc(len);

    ok(bio_read(bio, key_enc, len));

    if (EVP_PKEY_decrypt(ctx, NULL, &outlen, key_enc, len) <= 0) {
        goto close;
    }

    key = malloc(outlen);

    EVP_PKEY_decrypt(ctx, key, &outlen, key_enc, outlen);
    if (outlen != CIPHER_BIT_LEN / 8) goto close;

    bio_upgrade(bio, key, key);

    if (0) close: result = -1;
    free(key);
    free(key_enc);
    free(verify_token_enc);
    free(verify_token);
    EVP_PKEY_free(data->priv_key); data->priv_key = NULL;
    EVP_PKEY_CTX_free(ctx);
    return result;
}

int hoster_perform_handshake(struct bufio *bio)
{
    unsigned char verify_token[32];
    unsigned char key[CIPHER_BIT_LEN / 8];
    int len = 0, result = 0;
    unsigned char *pubkey = NULL;
    const unsigned char *pk;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t enc_vtk_len = 0, enc_key_len = 0;
    unsigned char *enc_vtk = NULL;
    unsigned char *enc_key = NULL;

    ok(bio_read(bio, &len, 2));
    pubkey = malloc(len);
    ok(bio_read(bio, pubkey, len));
    ok(bio_read(bio, &verify_token, sizeof verify_token));

    pk = pubkey;
    pkey = d2i_PublicKey(EVP_PKEY_RSA, NULL, &pk, len);
    if (pkey == NULL) goto close;

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    EVP_PKEY_encrypt_init(ctx);

    if (EVP_PKEY_encrypt(ctx, NULL, &enc_vtk_len, verify_token, sizeof verify_token) <= 0) {
        goto close;
    }

    enc_vtk = malloc(enc_vtk_len);

    EVP_PKEY_encrypt(ctx, enc_vtk, &enc_vtk_len, verify_token, sizeof verify_token);

    ok(bio_send(bio, &enc_vtk_len, 2));
    ok(bio_send(bio, enc_vtk, enc_vtk_len));

    RAND_bytes(key, sizeof key);

    if (EVP_PKEY_encrypt(ctx, NULL, &enc_key_len, key, sizeof key) <= 0) {
        goto close;
    }

    enc_key = malloc(enc_key_len);
    EVP_PKEY_encrypt(ctx, enc_key, &enc_key_len, key, sizeof key);

    ok(bio_send(bio, &enc_key_len, 2));
    ok(bio_send(bio, enc_key, enc_vtk_len));

    ok(bio_flush(bio));

    bio_upgrade(bio, key, key);

    if (0) close: result = -1;
    free(enc_vtk);
    free(enc_key);
    free(pubkey);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return result;
}

enum {
    FD_MY_END,
    FD_THEIR_END
};

int open_pterm(void)
{
    char *name;
    int pt = getpt();
    int pid;
    grantpt(pt);
    unlockpt(pt);
    name = ptsname(pt);
    pid = fork();
    if (pid == 0) {
        int i;
        char *const argv[] = {NULL};
        int pts = open(name, O_RDWR);
        dup2(pts, 0);
        dup2(pts, 1);
        dup2(pts, 2);

        for (i = 3; i < 1000; ++i) {
            close(i);
        }
        execvp("bash", argv);
    }
    return pt;
}

int read_update(int pt, struct bufio *bio, int len)
{
    char buf[1024];
    int n;
    while (len) {
        int off = 0;
        ok(n = bio_read(bio, buf, MIN((int)sizeof(buf), len)));
        len -= n;
        while (off < n) {
            off += write(pt, &buf[off], n - off);
        }
    }

    return 0;
 close:
    return -1;
}

int recv_packet(int pt, struct bufio *bio)
{
    int packet = 0;
    ok(bio_read(bio, &packet, 1));
    switch (packet) {
    case PACKET_WINSIZE: {
        int row = 0, col = 0;
        struct winsize ws;
        ok(bio_read(bio, &row, 2));
        ok(bio_read(bio, &col, 2));
        ioctl(pt, TIOCGWINSZ, &ws);
        ws.ws_row = row;
        ws.ws_col = col;
        ioctl(pt, TIOCSWINSZ, &ws);
    } break;
    case PACKET_UPDATE: {
        int len = 0;
        ok(bio_read(bio, &len, 2));
        ok(read_update(pt, bio, len));
    } break;
    default: assert(0 && "unknown packet");
    }

    return 0;
 close:
    return -1;
}

void hoster_io_loop(struct bufio *bio)
{
    struct pollfd pfds[2] = {0};
    int pt = open_pterm();

    pfds[FD_MY_END].fd = pt;
    pfds[FD_MY_END].events = POLLIN;

    pfds[FD_THEIR_END].fd = sget_fd(bio->handler);
    pfds[FD_THEIR_END].events = POLLIN;

    for (;;) {
        poll(pfds, ARRAY_LEN(pfds), -1);
        if (pfds[FD_MY_END].revents) {
            char buf[1024];
            int n;
            ok(n = read(pt, buf, sizeof(buf)));
            ok(bio_send(bio, buf, n));
        }
        if (pfds[FD_THEIR_END].revents) {
            ok(recv_packet(pt, bio));
        }
        ok(bio_flush(bio));
    }
 close:
    close(pt);
    wait(NULL);
    return;
}

void guest_connection(struct bufio *bio)
{
    ok(bio_send(bio, MAGIC, MAGIC_LEN));
    ok(bio_flush(bio));
    ok(hoster_perform_handshake(bio));
    ok(bio_flush(bio));
    hoster_io_loop(bio);
 close: return;
}

void initiate_guest_connection(int fd)
{
    struct bufio bio;
    bio_init(&bio, (void*)(long)fd, socket_read, socket_write, socket_close);
    guest_connection(&bio);
    bio_close(&bio);
}

int resized = 0;
struct winsize ws;

void winch_sighandler(int sig)
{
    assert(sig == SIGWINCH);
    ioctl(0, TIOCGWINSZ, &ws);
    resized = 1;

    signal(SIGWINCH, winch_sighandler);
}

void send_winsize_packet(struct bufio *bio)
{
    int packet = PACKET_WINSIZE;
    ok(bio_send(bio, &packet, 1));
    ok(bio_send(bio, &ws.ws_row, 2));
    ok(bio_send(bio, &ws.ws_col, 2));
    ok(bio_flush(bio));
    resized = 0;
 close: return;
}

void listener_io_loop(struct bufio *bio)
{
    struct pollfd pfds[2] = {0};
    winch_sighandler(SIGWINCH);
    signal(SIGWINCH, winch_sighandler);

    pfds[FD_THEIR_END].fd = sget_fd(bio->handler);
    pfds[FD_THEIR_END].events = POLLIN;

    pfds[FD_MY_END].fd = 0;
    pfds[FD_MY_END].events = POLLIN;

    for (;;) {
        if (resized) {
            send_winsize_packet(bio);
        }
        poll(pfds, ARRAY_LEN(pfds), -1);
        if (pfds[FD_MY_END].revents) {
            char buf[1024];
            int packet = PACKET_UPDATE;
            int n;
            ok(n = read(0, buf, sizeof(buf)));
            ok(bio_send(bio, &packet, 1));
            ok(bio_send(bio, &n, 2));
            ok(bio_send(bio, buf, n));
        }
        if (pfds[FD_THEIR_END].revents) {
            char buf[1024];
            int n;
            ok(n = bio_read_not_full(bio, buf, sizeof(buf)));
            ok(write(1, buf, n));
        }
        ok(bio_flush(bio));
    }

 close: return;
}

void hoster_connection(struct bufio *bio)
{
    struct listener_handshake_data data = {0};
    struct termios old_tos = {0}, new_tos;
    ioctl(0, TCGETS, &old_tos);

    ok(verify_hoster_hello(bio));
    ok(send_listener_handshake(bio, &data));
    ok(receive_and_verify_hoster_handshake(bio, &data));

    new_tos = old_tos;
    cfmakeraw(&new_tos);
    ioctl(0, TCSETS, &new_tos);
    listener_io_loop(bio);
    ioctl(0, TCSETS, &old_tos);
    printf("\n\n *** Closed connection ***\n\n");
 close:
    EVP_PKEY_free(data.priv_key);
}

void initiate_hoster_connection(int fd)
{
    struct bufio bio;
    bio_init(&bio, (void*)(long)fd, socket_read, socket_write, socket_close);
    hoster_connection(&bio);
    bio_close(&bio);
}

void listener(struct mode mode) {
    int port = mode.as.listener.port;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;

    struct sockaddr_in bind_addr;

    if (sock < 0) {
        fprintf(stderr, "ERROR: could not create socket: %s\n", strerror(errno));
        exit(1);
    }

    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = 0;
    bind_addr.sin_port = htons(port);

    if (bind(sock, (struct sockaddr*)&bind_addr, sizeof(bind_addr)) < 0) {
        fprintf(stderr, "ERROR: could not bind to port %d: %s\n",
                port, strerror(errno));
        exit(1);
    }

    if (listen(sock, 1) < 0) {
        fprintf(stderr, "ERROR: could not listen: %s\n", strerror(errno));
        exit(1);
    }

    printf("Waiting for host...\n");

    for (;;) {
        int fd = accept(sock, NULL, NULL);
        if (fd < 0) {
            fprintf(stderr, "ERROR: could not accept: %s\n", strerror(errno));
            exit(1);
        }
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

        initiate_hoster_connection(fd);
    }
}

void hoster(struct mode mode) {
    int opt = 1;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    if (sock < 0) {
        fprintf(stderr, "ERROR: could not create socket: %s\n",
                strerror(errno));
        exit(1);
    }

    if (connect(sock, (struct sockaddr *)&mode.as.hoster.listener_addr,
                sizeof(struct sockaddr_in)) < 0) {
        fprintf(stderr, "ERROR: failed to connect to listener: %s\n",
                strerror(errno));
        exit(1);
    }

    initiate_guest_connection(sock);
}

int main(int argc, char **argv)
{
    struct mode mode;

    if (argc < 2) {
        help(stderr);
        return 1;
    }

    mode = parse_args(argc, argv);

    switch (mode.type) {
    case MODE_LISTENER: listener(mode); break;
    case MODE_HOSTER: hoster(mode); break;
    }

    return 0;
}
