
import socket
import uuid
import hashlib
import json
import struct

HOST = "127.0.0.1"
PORT = 2525


def send(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv(sock):
    header = sock.recv(4)
    if len(header) != 4:
        raise ConnectionError("Server closed connection")

    size = struct.unpack("!I", header)[0]
    data = b""

    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Incomplete response")
        data += chunk

    return json.loads(data.decode())


s = socket.create_connection((HOST, PORT))

try:
    # ثبت‌نام کاربر آزمایشی
    send(s, {
        "type": "REGISTER",
        "user": "disconnect_user",
        "password": "test"
    })
    print("REGISTER:", recv(s))

    # ورود به حساب
    send(s, {
        "type": "LOGIN",
        "user": "disconnect_user",
        "password": "test"
    })
    print("LOGIN:", recv(s))

    # ساخت فایل آزمایشی یک مگابایتی
    data = b"A" * (1024 * 1024)

    message = {
        "type": "SEND",
        "msg_id": str(uuid.uuid4()),
        "to": "disconnect_user@a.test",
        "subject": "Disconnect test",
        "body": "Interrupted attachment test",
        "attachments": [{
            "name": "large_test.bin",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()
        }]
    }

    # ارسال درخواست پیام
    send(s, message)
    response = recv(s)
    print("SEND response:", response)

    if response.get("code") == 202:
        # ارسال فقط بخشی از فایل
        s.sendall(data[:1024])
        print("Only 1024 bytes sent. Closing connection.")

finally:
    s.close()
    print("Connection closed.")
