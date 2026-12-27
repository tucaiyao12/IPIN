import socket
for node in ["m3-100","m3-101"]:
    s=socket.socket(); s.settimeout(4)
    try:
        s.connect((node,20000)); s.sendall(b"help\n")
        data=b""
        try:
            while len(data)<1024:
                chunk=s.recv(1024)
                if not chunk: break
                data+=chunk
        except socket.timeout:
            pass
        print(node,"serial reply",repr(data[:512]))
    except Exception as e:
        print(node,"fail",e)
    finally:
        s.close()
