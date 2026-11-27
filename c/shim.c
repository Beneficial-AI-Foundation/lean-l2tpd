// Minimal OS glue for lean-l2tpd: UDP socket, TUN device, poll, clock, randomness.
#include <lean/lean.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <stdio.h>

static lean_obj_res io_err(const char *what) {
  char buf[256];
  snprintf(buf, sizeof buf, "%s: %s", what, strerror(errno));
  return lean_io_result_mk_error(lean_mk_io_user_error(lean_mk_string(buf)));
}

static lean_obj_res mk_bytes(const uint8_t *p, size_t n) {
  lean_object *a = lean_alloc_sarray(1, n, n);
  memcpy(lean_sarray_cptr(a), p, n);
  return a;
}

LEAN_EXPORT lean_obj_res l2tpd_udp_open(uint32_t port, lean_obj_arg w) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return io_err("socket");
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { close(fd); return io_err("bind"); }
  return lean_io_result_mk_ok(lean_box_uint32((uint32_t)fd));
}

// Returns 6-byte prefix (IPv4 address, port, both big-endian) followed by the payload.
LEAN_EXPORT lean_obj_res l2tpd_udp_recv(uint32_t fd, lean_obj_arg w) {
  uint8_t buf[65536 + 6];
  struct sockaddr_in a; socklen_t al = sizeof a;
  ssize_t n = recvfrom((int)fd, buf + 6, 65536, 0, (struct sockaddr *)&a, &al);
  if (n < 0) return io_err("recvfrom");
  memcpy(buf, &a.sin_addr.s_addr, 4);
  memcpy(buf + 4, &a.sin_port, 2);
  return lean_io_result_mk_ok(mk_bytes(buf, (size_t)n + 6));
}

LEAN_EXPORT lean_obj_res l2tpd_udp_send(uint32_t fd, uint32_t ip, uint32_t port,
                                        b_lean_obj_arg data, lean_obj_arg w) {
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  a.sin_addr.s_addr = htonl(ip);
  sendto((int)fd, lean_sarray_cptr(data), lean_sarray_size(data), 0, (struct sockaddr *)&a, sizeof a);
  return lean_io_result_mk_ok(lean_box(0));
}

LEAN_EXPORT lean_obj_res l2tpd_tun_open(b_lean_obj_arg name, lean_obj_arg w) {
  int fd = open("/dev/net/tun", O_RDWR);
  if (fd < 0) return io_err("open /dev/net/tun");
  struct ifreq ifr = {0};
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  strncpy(ifr.ifr_name, lean_string_cstr(name), IFNAMSIZ - 1);
  if (ioctl(fd, TUNSETIFF, &ifr) < 0) { close(fd); return io_err("TUNSETIFF"); }
  return lean_io_result_mk_ok(lean_box_uint32((uint32_t)fd));
}

LEAN_EXPORT lean_obj_res l2tpd_fd_read(uint32_t fd, lean_obj_arg w) {
  uint8_t buf[65536];
  ssize_t n = read((int)fd, buf, sizeof buf);
  if (n < 0) return io_err("read");
  return lean_io_result_mk_ok(mk_bytes(buf, (size_t)n));
}

LEAN_EXPORT lean_obj_res l2tpd_fd_write(uint32_t fd, b_lean_obj_arg data, lean_obj_arg w) {
  ssize_t r = write((int)fd, lean_sarray_cptr(data), lean_sarray_size(data));
  (void)r;
  return lean_io_result_mk_ok(lean_box(0));
}

// Bit 0: fd1 readable, bit 1: fd2 readable.
LEAN_EXPORT lean_obj_res l2tpd_poll2(uint32_t fd1, uint32_t fd2, uint32_t ms, lean_obj_arg w) {
  struct pollfd p[2] = {{(int)fd1, POLLIN, 0}, {(int)fd2, POLLIN, 0}};
  int r = poll(p, 2, (int)ms);
  uint32_t m = 0;
  if (r > 0) {
    if (p[0].revents & POLLIN) m |= 1;
    if (p[1].revents & POLLIN) m |= 2;
  }
  return lean_io_result_mk_ok(lean_box_uint32(m));
}

LEAN_EXPORT lean_obj_res l2tpd_now_ms(lean_obj_arg w) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return lean_io_result_mk_ok(lean_box_uint64((uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000));
}

LEAN_EXPORT lean_obj_res l2tpd_random(uint32_t n, lean_obj_arg w) {
  uint8_t buf[256];
  if (n > sizeof buf) n = sizeof buf;
  if (getrandom(buf, n, 0) != (ssize_t)n) return io_err("getrandom");
  return lean_io_result_mk_ok(mk_bytes(buf, n));
}
