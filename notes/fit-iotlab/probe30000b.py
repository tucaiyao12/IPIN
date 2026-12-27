import socket
payloads=[b"\n",b"help\n",b"GET / HTTP/1.0\r\n\r\n",b"\x7f",b"$?#3f",b"\x00"]
for payload in payloads:
    s=socket.socket(); s.settimeout(3)
    try:
        s.connect(("m3-100",30000)); s.sendall(payload)
        try:
            print(repr(payload),"->",repr(s.recv(256)))
        except Exception as e:
            print(repr(payload),"no reply",type(e).__name__)
    except Exception as e:
        print(repr(payload),"connect fail",e)
    finally:
        s.close()
