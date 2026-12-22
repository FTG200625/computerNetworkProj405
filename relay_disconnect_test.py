import getpass
import hashlib
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent

A_HOST = "127.0.0.1"
A_PORT = 2525
B_HOST = "127.0.0.1"
B_PORT = 2526

SOURCE_USER = os.getenv("MINIMAIL_SOURCE_USER", "disconnect_user")
SOURCE_PASSWORD = os.getenv("MINIMAIL_SOURCE_PASSWORD", "test")
DEST_USER = os.getenv("MINIMAIL_DEST_USER", "bob")


FILE_SIZE = 100 * 1024 * 1024
CHUNK_SIZE = 64 * 1024
FRAME_LIMIT = 1024 * 1024


def send_message(sock, message):
    payload = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if not 0 < len(payload) <= FRAME_LIMIT:
        raise ValueError(f"Invalid JSON frame size: {len(payload)}")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_exact(sock, count):
    chunks = bytearray()
    while len(chunks) < count:
        part = sock.recv(count - len(chunks))
        if not part:
            raise ConnectionError("Peer closed the connection before the response was complete")
        chunks.extend(part)
    return bytes(chunks)


def recv_message(sock):
    size = struct.unpack("!I", recv_exact(sock, 4))[0]
    if not 0 < size <= FRAME_LIMIT:
        raise ValueError(f"Invalid response frame size: {size}")
    return json.loads(recv_exact(sock, size).decode("utf-8"))


def rpc(sock, command, **fields):
    send_message(sock, {"type": command, **fields})
    return recv_message(sock)


def run_compose(*args, timeout=30):
    command = ["docker", "compose", *args]
    return subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
    )


def make_test_file(path):
    remaining = FILE_SIZE
    block = b"R" * CHUNK_SIZE
    digest = hashlib.sha256()

    with path.open("wb") as output:
        while remaining:
            chunk = block[: min(CHUNK_SIZE, remaining)]
            output.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)

    return digest.hexdigest()


def send_file(sock, path):
    sent = 0
    with path.open("rb") as source:
        while True:
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break
            sock.sendall(chunk)
            sent += len(chunk)
    return sent


def wait_for_port(host, port, timeout=30):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.25)
    raise TimeoutError(f"{host}:{port} did not become available: {last_error}")


def start_relay_watcher(since_timestamp, state, finished):
    """Kill service b as soon as its server logs the RELAY 202 response."""
    command = [
        "docker", "compose", "logs", "--follow", "--no-color", "--timestamps",
        "--since", since_timestamp, "b",
    ]
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    def watch():
        try:
            assert process.stdout is not None
            for line in process.stdout:
                line = line.rstrip()
                if line:
                    print(f"[B LOG] {line}", flush=True)
                if "RELAY 202" in line.upper():
                    print("Detected RELAY 202 on server B; allowing the receive loop to start...", flush=True)
                    time.sleep(0.15)
                    print("Interrupting service b during attachment reception...", flush=True)
                    result = run_compose("kill", "-s", "SIGKILL", "b", timeout=20)
                    if result.returncode != 0:
                        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "docker compose kill failed")
                    state["stopped"] = True
                    print("Service b was interrupted during attachment reception.", flush=True)
                    return
        except Exception as exc:  
            state["error"] = str(exc)
        finally:
            finished.set()

    thread = threading.Thread(target=watch, daemon=True)
    thread.start()
    return process, thread


def verify_message_not_delivered(message_id, destination_password):
    print("Waiting for server B to restart...", flush=True)
    wait_for_port(B_HOST, B_PORT, timeout=30)

    with socket.create_connection((B_HOST, B_PORT), timeout=10) as sock:
        sock.settimeout(15)
        login = rpc(sock, "LOGIN", user=DEST_USER, password=destination_password)
        print("Bob LOGIN:", login, flush=True)
        if login.get("code") != 200:
            raise AssertionError("Could not log in as the recipient to verify the inbox")

        listing = rpc(sock, "LIST")
        print("Bob LIST response code:", listing.get("code"), flush=True)
        if listing.get("code") != 200:
            raise AssertionError("Could not inspect Bob's inbox after the interrupted RELAY")

        ids = {item.get("msg_id") for item in listing.get("messages", [])}
        delivered = message_id in ids
        print("Interrupted message present in Bob's inbox:", delivered, flush=True)
        return not delivered


def main():
    print("Checking Docker Compose services...", flush=True)
    check = run_compose("ps", "--status", "running", "--services")
    if check.returncode != 0:
        raise RuntimeError(check.stderr.strip() or "Could not query Docker Compose")
    running = set(check.stdout.split())
    if not {"a", "b", "dns"}.issubset(running):
        raise RuntimeError(
            "Services a, b and dns must be running first. Run: docker compose up -d a b dns"
        )

    destination_password = getpass.getpass("Bob password (b.test): ")
    message_id = str(uuid.uuid4())
    test_name = "relay_disconnect_test.bin"
    log_since = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")

    watcher_state = {"stopped": False, "error": None}
    watcher_finished = threading.Event()
    log_process = None
    watcher_thread = None
    service_restart_ok = False

    try:

        log_process, watcher_thread = start_relay_watcher(log_since, watcher_state, watcher_finished)
        time.sleep(0.5)

        with tempfile.TemporaryDirectory(prefix="minimail-relay-test-") as temp_dir:
            file_path = Path(temp_dir) / test_name
            file_hash = make_test_file(file_path)
            print(f"Test file size: {FILE_SIZE} bytes", flush=True)
            print(f"Test file SHA-256: {file_hash}", flush=True)
            print(f"Message ID: {message_id}", flush=True)

            with socket.create_connection((A_HOST, A_PORT), timeout=15) as sock:
                sock.settimeout(120)
                login = rpc(sock, "LOGIN", user=SOURCE_USER, password=SOURCE_PASSWORD)
                print("Alice LOGIN:", login, flush=True)
                if login.get("code") != 200:
                    raise AssertionError(
                        f"Source login failed for {SOURCE_USER!r}; check the credentials"
                    )

                send_message(sock, {
                    "type": "SEND",
                    "msg_id": message_id,
                    "to": f"{DEST_USER}@b.test",
                    "subject": "Relay disconnect test",
                    "body": "Testing interruption while server B receives an attachment",
                    "attachments": [{
                        "name": test_name,
                        "size": FILE_SIZE,
                        "sha256": file_hash,
                    }],
                })

                accepted = recv_message(sock)
                print("Initial SEND response:", accepted, flush=True)
                if accepted.get("type") != "SEND" or accepted.get("code") != 202:
                    raise AssertionError(f"Expected SEND 202 before upload, received: {accepted}")

                sent = send_file(sock, file_path)
                print(f"Uploaded {sent} bytes to server A.", flush=True)
                if sent != FILE_SIZE:
                    raise AssertionError(f"Expected to upload {FILE_SIZE} bytes, sent {sent}")

                final_response = recv_message(sock)
                print("Final SEND response:", final_response, flush=True)
                if final_response.get("type") != "SEND" or final_response.get("code") != 451:
                    raise AssertionError(
                        "Expected SEND 451 after server B was interrupted; "
                        f"received {final_response}"
                    )

        if watcher_state["error"]:
            raise RuntimeError(f"Relay log watcher failed: {watcher_state['error']}")
        if not watcher_state["stopped"]:
            raise AssertionError("The watcher did not interrupt server B after RELAY 202")

    finally:
        if log_process is not None:
            try:
                log_process.terminate()
                log_process.wait(timeout=5)
            except Exception:
                log_process.kill()


        restart = run_compose("start", "b", timeout=30)
        if restart.returncode == 0:
            try:
                wait_for_port(B_HOST, B_PORT, timeout=30)
                service_restart_ok = True
                print("Service b restarted successfully.", flush=True)
            except Exception as exc:
                print(f"WARNING: service b did not become ready: {exc}", flush=True)
        else:
            print("WARNING: could not restart service b:", restart.stderr.strip(), flush=True)

    if not service_restart_ok:
        raise RuntimeError("Server B must be restored before considering the test complete")

    inbox_ok = verify_message_not_delivered(message_id, destination_password)
    if not inbox_ok:
        raise AssertionError("The interrupted message was unexpectedly found in Bob's inbox")

    print("PASS: RELAY was interrupted, SEND returned 451, and no incomplete email appeared in Bob's inbox.", flush=True)

    logs = run_compose("logs", "--no-color", "--timestamps", "--since", log_since, "a", "b", timeout=30)
    print("--- Recent server A/B logs for this test ---", flush=True)
    print(logs.stdout.strip() or "(no logs returned)", flush=True)
    if logs.stderr.strip():
        print("Docker logs warning:", logs.stderr.strip(), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL: {exc}", flush=True)
        raise SystemExit(1)
