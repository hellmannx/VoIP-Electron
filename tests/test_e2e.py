#!/usr/bin/env python3
import json
import os
import queue
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_BIN = os.path.join(ROOT, "build", "voip_server")
ENGINE_BIN = os.path.join(ROOT, "build", "voip_engine")

UDP_PORT = 19000
SIG_PORT = 19001


class EngineProc:
    def __init__(self, name):
        self.name = name
        self.proc = subprocess.Popen(
            [ENGINE_BIN, "--tone"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.events = []
        self.q = queue.Queue()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self.q.put(json.loads(line))
            except json.JSONDecodeError:
                pass

    def send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def wait_event(self, pred, timeout=6.0):
        deadline = time.time() + timeout
        for ev in self.events:
            if pred(ev):
                return ev
        while time.time() < deadline:
            rem = max(0.05, deadline - time.time())
            try:
                ev = self.q.get(timeout=min(0.2, rem))
            except queue.Empty:
                continue
            self.events.append(ev)
            if pred(ev):
                return ev
        raise TimeoutError(f"[{self.name}] Timed out waiting for event; seen={self.events[-12:]}")

    def close(self):
        try:
            self.send({"cmd": "quit"})
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


def main():
    srv = subprocess.Popen(
        [SERVER_BIN, "-u", str(UDP_PORT), "-s", str(SIG_PORT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.3)
    alice = EngineProc("alice")
    bob = EngineProc("bob")

    try:
        alice.wait_event(lambda e: e.get("event") == "ready")
        bob.wait_event(lambda e: e.get("event") == "ready")

        alice.send({
            "cmd": "connect",
            "server": "127.0.0.1",
            "udp_port": UDP_PORT,
            "sig_port": SIG_PORT,
            "peer_id": "alice",
        })
        bob.send({
            "cmd": "connect",
            "server": "127.0.0.1",
            "udp_port": UDP_PORT,
            "sig_port": SIG_PORT,
            "peer_id": "bob",
        })

        alice.wait_event(lambda e: e.get("event") == "registered" and e.get("peer_id") == "alice")
        bob.wait_event(lambda e: e.get("event") == "registered" and e.get("peer_id") == "bob")

        ep_a = alice.wait_event(lambda e: e.get("event") == "pub_endpoint")
        ep_b = bob.wait_event(lambda e: e.get("event") == "pub_endpoint")
        print(f"[E2E] Alice NAT endpoint: {ep_a['ip']}:{ep_a['port']}")
        print(f"[E2E] Bob   NAT endpoint: {ep_b['ip']}:{ep_b['port']}")

        alice.wait_event(lambda e: e.get("event") == "peers" and "bob" in e.get("peers", []))

        alice.send({"cmd": "call", "peer_id": "bob", "device": "tone:440", "bitrate": 32000})
        inc = bob.wait_event(lambda e: e.get("event") == "incoming_call")
        assert inc["from"] == "alice"

        bob.send({"cmd": "accept", "peer_id": "alice", "device": "tone:440", "bitrate": 32000})

        conn_a = alice.wait_event(lambda e: e.get("event") == "call_state" and e.get("state") == "connected")
        conn_b = bob.wait_event(lambda e: e.get("event") == "call_state" and e.get("state") == "connected")
        assert conn_a["sas"] == conn_b["sas"] and len(conn_a["sas"]) == 9
        print(f"[E2E] Connected! SAS={conn_a['sas']} cipher={conn_a['cipher']} kex={conn_a['kex']}")

        # Wait until both sides exchange >= 25 SRTP-authenticated packets
        stats_a = alice.wait_event(
            lambda e: e.get("event") == "stats" and e.get("srtp_tx_ok", 0) >= 25 and e.get("srtp_rx_ok", 0) >= 25,
            timeout=6.0,
        )
        stats_b = bob.wait_event(
            lambda e: e.get("event") == "stats" and e.get("srtp_tx_ok", 0) >= 25 and e.get("srtp_rx_ok", 0) >= 25,
            timeout=6.0,
        )
        assert stats_a["srtp_auth_fail"] == 0 and stats_b["srtp_auth_fail"] == 0
        assert stats_a["spk_rms"] > 0.05 and stats_b["spk_rms"] > 0.05
        print(f"[E2E] Alice stats: tx={stats_a['srtp_tx_ok']} rx={stats_a['srtp_rx_ok']} "
              f"rms={stats_a['spk_rms']:.3f} rtt={stats_a['rtt_ms']:.1f}ms")
        print(f"[E2E] Bob   stats: tx={stats_b['srtp_tx_ok']} rx={stats_b['srtp_rx_ok']} "
              f"rms={stats_b['spk_rms']:.3f} rtt={stats_b['rtt_ms']:.1f}ms")

        alice.send({"cmd": "hangup"})
        bob.wait_event(lambda e: e.get("event") == "call_state" and e.get("state") == "ended")
        print("[E2E] ALL END-TO-END SIGNALING + UDP HOLE-PUNCH + SRTP + OPUS TESTS PASSED")
    finally:
        alice.close()
        bob.close()
        srv.terminate()
        srv.wait(timeout=3)


if __name__ == "__main__":
    main()
