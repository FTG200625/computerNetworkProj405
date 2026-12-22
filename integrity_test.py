
import getpass
import socket
import uuid
from pathlib import Path

from client import rpc
from wire import Failure, transmit, recv

HOST = "127.0.0.1"
PORT = 2526
USER = "bob"


def main():
    password = getpass.getpass("Bob password: ")
    path = Path("sample.txt")

    if not path.is_file():
        print("ERROR: sample.txt not found")
        return

    try:
        with socket.create_connection((HOST, PORT), timeout=25) as s:

            # Login
            login = rpc(s, "LOGIN", user=USER, password=password)
            print("LOGIN:", login)

            if login.get("code") != 200:
                print("FAIL: Login failed!")
                return

            # Create message with incorrect SHA-256
            msg_id = str(uuid.uuid4())

            message = {
                "msg_id": msg_id,
                "to": "bob@b.test",
                "subject": "Wrong Hash Test",
                "body": "Testing incorrect SHA-256",
                "attachments": [{
                    "name": path.name,
                    "size": path.stat().st_size,
                    "sha256": "0" * 64
                }]
            }

            # Send request
            response = rpc(s, "SEND", **message)
            print("SEND:", response)

            if response.get("code") != 202:
                print("FAIL: Server did not accept attachment.")
                return

            # Transmit file bytes
            transmit(s, [path])

            # Receive final response
            result = recv(s)
            print("FINAL RESPONSE:", result)

            # Check connection using LIST on the same socket
            listing = rpc(s, "LIST")
            print("LIST:", listing)

            messages = listing.get("messages", [])

            stored = any(
                item.get("msg_id") == msg_id
                for item in messages
            )

            print("Message stored:", stored)

            # Final verification
            if (
                result.get("code") == 451
                and listing.get("code") == 200
                and not stored
            ):
                print(
                    "PASS: Wrong hash rejected; "
                    "connection remained usable; "
                    "message was not stored."
                )
            else:
                print("FAIL: Unexpected result.")

    except (OSError, EOFError, Failure) as e:
        print("FAIL: Connection or protocol error:", e)


if __name__ == "__main__":
    main()
