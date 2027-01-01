# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Minimal QMP client (stdlib only) used by the SMM tooling and the UI companion."""

import contextlib
import json
import socket
from typing import Any, Dict, List


class Qmp:
    def __init__(self, addr: str, timeout: float = 5.0):
        if addr.startswith("unix:"):
            addr = addr[5:]
        if ":" in addr and not addr.startswith("/"):
            host, port = addr.rsplit(":", 1)
            self.s = socket.create_connection((host, int(port)), timeout)
        else:
            self.s = socket.socket(socket.AF_UNIX)
            self.s.settimeout(timeout)
            self.s.connect(addr)
        self.f = self.s.makefile("rw")
        self._read()
        self.cmd("qmp_capabilities")

    def _read(self) -> Dict[str, Any]:
        while True:
            line = self.f.readline()
            if not line:
                raise ConnectionError("QMP closed")
            m = json.loads(line)
            if "event" not in m:
                return m

    def cmd(self, name: str, **args) -> Any:
        self.f.write(json.dumps({"execute": name, "arguments": args} if args else {"execute": name}) + "\n")
        self.f.flush()
        r = self._read()
        if "error" in r:
            raise RuntimeError("%s: %s" % (name, r["error"].get("desc")))
        return r.get("return")

    def hmp(self, line: str) -> str:
        return self.cmd("human-monitor-command", **{"command-line": line})

    def cpus(self) -> List[Dict[str, Any]]:
        return self.cmd("query-cpus-fast")

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.s.close()
