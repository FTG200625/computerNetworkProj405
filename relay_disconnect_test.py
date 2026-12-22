
import socket
import uuid
import hashlib
import json
import struct
import time

HOST = "127.0.0.1"
PORT = 2525
FILE_SIZE = 100 * 1024 * 1024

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

data = b"A" * FILE_SIZE
file_hash = hashlib.sha256(data).hexdigest()

with socket.create_connection((HOST, PORT)) as s:
    send(s, {
        "type": "LOGIN",
        "user": "disconnect_user",
        "password": "test"
    })
    print("LOGIN:", recv(s))

    send(s, {
        "type": "SEND",
        "msg_id": str(uuid.uuid4()),
        "to": "bob@b.test",
        "subject": "Relay disconnect test",
        "body": "Testing server-to-server interruption",
        "attachments": [{
            "name": "relay_test.bin",
            "size": FILE_SIZE,
            "sha256": file_hash
        }]
    })

    response = recv(s)
    print("SEND response:", response)

    if response.get("code") == 202:
        print("Uploading 100 MB attachment to server a...")
        s.sendall(data)
        print("Upload to a completed. Waiting for relay result...")

        try:
            print("Final response:", recv(s))
        except Exception as e:
            print("Connection error:", repr(e))
