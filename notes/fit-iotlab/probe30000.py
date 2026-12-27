import socket, sys
for node in ["m3-100","m3-101"]:
    for port in [20000,30000]:
        s=socket.socket(); s.settimeout(3)
        try:
            s.connect((node,port))
            # try gdb RSP query and telnet-ish newline, separately read first
            s.settimeout(2)
            try:
                data=s.recv(256)
                print(node,port,"banner",repr(data))
            except Exception as e:
                print(node,port,"no banner",e)
            if port==30000:
                s.sendall(b"$qSupported#37")
                try:
                    print(node,port,"rsp reply",repr(s.recv(512)))
                except Exception as e:
                    print(node,port,"rsp no reply",e)
        except Exception as e:
            print(node,port,"connect fail",e)
        finally:
            s.close()
