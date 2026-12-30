"""Force a mid-transfer failure during server-to-server RELAY.

The test uploads a 100 MiB attachment to server A. As soon as server B logs
that it accepted RELAY with code 202, a watcher immediately SIGKILLs B. Server A
should then report a temporary SEND failure (451) with the same msg_id.

Run from the project directory while the Docker Compose services are available:
    py -3.15 relay_disconnect_test.py
"""

import hashlib
import json
import socket
import struct
import subprocess
import threading
import time
import uuid

HOST = "127.0.0.1"
A_PORT = 2525
B_PORT = 2526
FILE_SIZE = 100 * 1024 * 1024
CONTAINER = "b"

relay_detected = threading.Event()
watcher_ready = threading.Event()
server_b_stopped = threading.Event()
stop_error = []


def send(sock, obj):
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("Server closed connection while reading response")
        data.extend(chunk)
    return bytes(data)


def recv(sock):
    header = recv_exact(sock, 4)
    (size,) = struct.unpack("!I", header)
    if not 0 < size <= 1_048_576:
        raise ValueError(f"Invalid response frame length: {size}")
    payload = recv_exact(sock, size)
    response = json.loads(payload.decode("utf-8"))
    if not isinstance(response, dict):
        raise ValueError("Expected a JSON object response")
    return response


def compose_running(service):
    result = subprocess.run(
        ["docker", "compose", "ps", "--status", "running", "-q", service],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"Could not inspect service {service}")
    return bool(result.stdout.strip())


def stop_server_b_immediately():
    """Kill B immediately; `compose stop` can wait for graceful shutdown."""
    try:
        print("[WATCHER] Killing server B immediately...")
        result = subprocess.run(
            ["docker", "compose", "kill", "--signal", "SIGKILL", CONTAINER],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode != 0:
            message = result.stderr.strip() or result.stdout.strip()
            stop_error.append(message or "docker compose kill failed")
            print("[WATCHER] Kill failed:", message)
            return

        # Confirm that B has actually stopped before considering the action done.
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if not compose_running(CONTAINER):
                server_b_stopped.set()
                print("[WATCHER] Server B stopped (SIGKILL confirmed).")
                return
            time.sleep(0.1)

        stop_error.append("Server B still appears to be running after SIGKILL")
        print("[WATCHER] ERROR: Server B did not stop in time.")
    except Exception as exc:  # Keep the watcher thread from failing silently.
        stop_error.append(str(exc))
        print("[WATCHER] Error while stopping B:", repr(exc))


def watch_server_b():
    """Follow only new B logs and kill B immediately after a fresh RELAY 202."""
    process = None
    try:
        process = subprocess.Popen(
            [
                "docker", "compose", "logs", "-f", "--since", "0s",
                "--no-color", CONTAINER,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        watcher_ready.set()

        if process.stdout is None:
            raise RuntimeError("Could not read Docker Compose logs")

        for line in process.stdout:
            line = line.rstrip()
            print("[B LOG]", line)

            # The --since 0s option prevents old RELAY 202 log lines from
            # triggering this test. Do not sleep here: stop B immediately.
            if "RELAY 202" in line:
                print("[WATCHER] Fresh RELAY 202 detected.")
                relay_detected.set()
                stop_server_b_immediately()
                break
    except Exception as exc:
        stop_error.append(str(exc))
        print("[WATCHER] Log watcher failed:", repr(exc))
    finally:
        watcher_ready.set()
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)


def restart_server_b():
    print("Restarting server B...")
    result = subprocess.run(
        ["docker", "compose", "start", CONTAINER],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Could not restart server B")

    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            if compose_running(CONTAINER):
                print("Server B container is running again.")
                return
        except Exception:
            pass
        time.sleep(0.25)
    raise RuntimeError("Server B did not return to running state")


def main():
    print("Checking Docker Compose services...")
    try:
        if not compose_running(CONTAINER):
            print("ERROR: Server B is not running. Start it before running this test.")
            return
    except Exception as exc:
        print("ERROR: Could not inspect Docker Compose:", repr(exc))
        return

    data = b"A" * FILE_SIZE
    file_hash = hashlib.sha256(data).hexdigest()
    msg_id = str(uuid.uuid4())

    print("Test file size:", FILE_SIZE)
    print("Test file SHA-256:", file_hash)
    print("Message ID:", msg_id)

    watcher = threading.Thread(target=watch_server_b, name="relay-log-watcher", daemon=True)
    watcher.start()

    if not watcher_ready.wait(timeout=8):
        print("FAIL: Docker log watcher did not start.")
        return
    if stop_error:
        print("FAIL: Could not start watcher:", "; ".join(stop_error))
        return

    # Give the log-follow process a brief moment to attach before SEND begins.
    time.sleep(0.2)
    test_passed = False

    try:
        with socket.create_connection((HOST, A_PORT), timeout=20) as sock:
            sock.settimeout(60)

            send(sock, {
                "type": "LOGIN",
                "user": "disconnect_user",
                "password": "test",
            })
            login_response = recv(sock)
            print("LOGIN:", login_response)
            if login_response.get("code") != 200:
                print("FAIL: Could not log in to server A.")
                return

            send(sock, {
                "type": "SEND",
                "msg_id": msg_id,
                "to": "bob@b.test",
                "subject": "Relay disconnect test",
                "body": "Testing server-to-server interruption",
                "attachments": [{
                    "name": "relay_test.bin",
                    "size": FILE_SIZE,
                    "sha256": file_hash,
                }],
            })

            initial_response = recv(sock)
            print("Initial SEND response:", initial_response)
            if initial_response.get("code") != 202:
                print("FAIL: SEND was not accepted for attachment transfer.")
                return

            print("Uploading attachment to server A...")
            sock.sendall(data)
            print("Upload to A completed.")

            try:
                final_response = recv(sock)
                print("Final SEND response:", final_response)

                # A can return 451 as soon as its connection to B fails,
                # while the watcher is still polling Docker to confirm B stopped.
                # Wait briefly for that confirmation before evaluating the result.
                stop_confirmed = server_b_stopped.wait(timeout=10)
                if not stop_confirmed:
                    print("FAIL: Server B stop was not confirmed:", "; ".join(stop_error) or "timeout")
                elif (
                    final_response.get("code") == 451
                    and final_response.get("msg_id") == msg_id
                    and relay_detected.is_set()
                ):
                    print("PASS: Server B was killed during RELAY and A returned 451 with the matching msg_id.")
                    test_passed = True
                else:
                    print("FAIL: Expected SEND 451 with matching msg_id after B was stopped.")
            except (ConnectionError, socket.timeout, OSError) as exc:
                print("FAIL: Could not receive the final SEND response:", repr(exc))

    except Exception as exc:
        print("TEST ERROR:", repr(exc))
    finally:
        watcher.join(timeout=5)
        try:
            if not compose_running(CONTAINER):
                restart_server_b()
            else:
                print("Server B is still running; no restart was needed.")
        except Exception as exc:
            print("ERROR restarting/checking server B:", repr(exc))
            stop_error.append(str(exc))

    if stop_error:
        print("Watcher/cleanup errors:", "; ".join(stop_error))
    if test_passed and not stop_error:
        print("FINAL RESULT: PASS")
    else:
        print("FINAL RESULT: FAIL")


if __name__ == "__main__":
    main()
