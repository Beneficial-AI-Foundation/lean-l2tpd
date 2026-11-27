import socket, os, random, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
random.seed(1)
for i in range(20000):
    k = random.randint(0, 3)
    if k == 0: d = os.urandom(random.randint(0, 80))
    elif k == 1: d = struct.pack("!H", random.choice([0xC802, 0x0002, 0x4002, 0x0802, 0x0202])) + os.urandom(random.randint(0, 40))
    elif k == 2:  # SCCRQ-ish with random AVPs
        body = os.urandom(random.randint(0, 60))
        d = struct.pack("!HHHHHH", 0xC802, 12 + len(body), random.choice([0, 1, 2]), random.randint(0, 3), random.randint(0, 3), 0) + body
    else:  # data to tunnel 2 session 1 with random PPP
        d = struct.pack("!HHH", 0x0002, 2, 1) + bytes([0xff, 0x03]) + random.choice([b"\xc0\x21", b"\xc2\x23", b"\x80\x21", b"\x00\x21"]) + os.urandom(random.randint(0, 60))
    s.sendto(d, ("127.0.0.1", 1701))
print("sent 20000 fuzz packets")
