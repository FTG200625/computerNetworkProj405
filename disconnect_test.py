import hashlib
import os
import socket
import uuid

from client import rpc
from wire import recv, send

HOST = os.getenv("MAIL_HOST_A", "127.0.0.1")
PORT = int(os.getenv("MAIL_PORT_A", "2525"))


def main():
    user = "disconnect_" + uuid.uuid4().hex[:10]
    password = uuid.uuid4().hex
    message_id = str(uuid.uuid4())
    data = b"A" * (1024 * 1024)

    with socket.create_connection((HOST, PORT), timeout=15) as sock:
        registration = rpc(sock, "REGISTER", user=user, password=password)
        print("REGISTER:", registration)
        if registration.get("code") != 200:
            raise RuntimeError("Could not create the temporary test account")
        login = rpc(sock, "LOGIN", user=user, password=password)
        print("LOGIN:", login)
        if login.get("code") != 200:
            raise RuntimeError("Could not log in to the temporary test account")

        send(sock, {
            "type": "SEND",
            "msg_id": message_id,
            "to": f"{user}@a.test",
            "subject": "Interrupted attachment test",
            "body": "The connection is closed before the attachment is complete.",
            "attachments": [{
                "name": "large_test.bin",
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }],
        })
        accepted = recv(sock)
        print("SEND response:", accepted)
        if accepted.get("code") != 202:
            raise RuntimeError(f"Expected SEND 202, received {accepted}")

        sock.sendall(data[:1024])
        print("Sent 1024 of", len(data), "bytes; closing the connection.")


  
    with socket.create_connection((HOST, PORT), timeout=15) as verify:
        verify.settimeout(15)
        login = rpc(verify, "LOGIN", user=user, password=password)
        print("Verification LOGIN:", login)
        if login.get("code") != 200:
            raise RuntimeError("Could not reconnect for inbox verification")
        listing = rpc(verify, "LIST")
        print("Verification LIST:", listing)
        if listing.get("code") != 200:
            raise RuntimeError("Could not list the test inbox")
        present = any(item.get("msg_id") == message_id for item in listing.get("messages", []))
        print("Incomplete message stored:", present)
        if present:
            raise AssertionError("The incomplete message was stored in the inbox")

    print("PASS: interrupted upload was not stored.")


if __name__ == "__main__":
    main()
