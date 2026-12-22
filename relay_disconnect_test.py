
import socket
import uuid
import hashlib
import json
import struct
import time
import subprocess
import threading

HOST = "127.0.0.1"
PORT = 2525
FILE_SIZE = 100 * 1024 * 1024
CONTAINER = "b"

relay_detected = threading.Event()
stop_error = []

def send(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack("!I", len(data)) + data)

def recv(sock):
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            raise ConnectionError("Server closed connection")
        header += chunk

    size = struct.unpack("!I", header)[0]
    data = b""

    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Incomplete response")
        data += chunk

    return json.loads(data.decode())

def stop_server_b():
    try:
        print("[WATCHER] Stopping server B...")
        result = subprocess.run(
            ["docker", "compose", "stop", CONTAINER],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:
            stop_error.append(result.stderr)
            print("[WATCHER] Stop failed:", result.stderr)
        else:
            print("[WATCHER] Server B stopped successfully.")

    except Exception as e:
        stop_error.append(str(e))
        print("[WATCHER] Error:", e)

def watch_server_b():
    process = subprocess.Popen(
        ["docker", "compose", "logs", "-f", "--no-color", CONTAINER],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    try:
        for line in process.stdout:
            print("[B LOG]", line.rstrip())

            if "RELAY 202" in line:
                print("[WATCHER] RELAY 202 detected.")
                relay_detected.set()

                # کمی فرصت برای شروع دریافت پیوست
                time.sleep(0.5)
                stop_server_b()
                break
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()

def main():
    print("Checking Docker Compose services...")

    status = subprocess.run(
        ["docker", "compose", "ps", "--status", "running", "-q", CONTAINER],
        capture_output=True,
        text=True
    )

    if not status.stdout.strip():
        print("ERROR: Server B is not running.")
        return

    data = b"A" * FILE_SIZE
    file_hash = hashlib.sha256(data).hexdigest()
    msg_id = str(uuid.uuid4())

    print("Test file size:", FILE_SIZE)
    print("Test file SHA-256:", file_hash)
    print("Message ID:", msg_id)

    watcher = threading.Thread(target=watch_server_b, daemon=True)
    watcher.start()

    time.sleep(1)

    try:
        with socket.create_connection((HOST, PORT), timeout=15) as s:
            s.settimeout(30)

            send(s, {
                "type": "LOGIN",
                "user": "disconnect_user",
                "password": "test"
            })
            print("LOGIN:", recv(s))

            send(s, {
                "type": "SEND",
                "msg_id": msg_id,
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
            print("Initial SEND response:", response)

            if response.get("code") != 202:
                print("FAIL: SEND was not accepted.")
                return

            print("Uploading attachment to server A...")
            s.sendall(data)
            print("Upload to A completed.")

            try:
                final_response = recv(s)
                print("Final SEND response:", final_response)

                if final_response.get("code") == 451:
                    print("PASS: Sender received temporary failure (451).")
                else:
                    print("FAIL: Expected response 451.")

            except (ConnectionError, socket.timeout) as e:
                print("Connection interrupted:", repr(e))
                print("Check server logs for the relay failure.")

    except Exception as e:
        print("TEST ERROR:", repr(e))

    watcher.join(timeout=10)

    if relay_detected.is_set() and not stop_error:
        print("PASS: Watcher detected RELAY 202 and stopped server B.")
    else:
        print("FAIL: Watcher did not successfully stop server B.")

    print("Restarting server B...")
    subprocess.run(["docker", "compose", "start", CONTAINER], check=True)
    print("Server B restarted.")

if __name__ == "__main__":
    main()
