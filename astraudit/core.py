"""Read-only audit primitives. No network calls or shell execution."""

import datetime as dt
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

VERSION = "0.2.0"
STATUSES = {"PASS", "WARN", "FAIL", "INFO", "SKIP"}

# Only one synchronous audit per process; file contents are never stored in trace.
_ACTIVE_TRACE = None


def set_active_trace(trace):
    global _ACTIVE_TRACE
    _ACTIVE_TRACE = trace



class Finding(object):
    """Individual audit finding. Python 3.5-compatible data class."""

    def __init__(self, id, category, title, status, detail,
                 recommendation="", severity="medium"):
        if status not in STATUSES:
            raise ValueError("invalid status: " + status)
        self.id = id
        self.category = category
        self.title = title
        self.status = status
        self.detail = detail
        self.recommendation = recommendation
        self.severity = severity

    def to_dict(self):
        return {
            "id": self.id,
            "category": self.category,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "severity": self.severity,
        }


class Context(object):
    def __init__(self, privileged, timeout=5.0, trace=None):
        self.privileged = privileged
        self.timeout = timeout
        self.trace = trace

    def command(self, args, timeout=None):
        """Run fixed argument vectors without a shell; optionally record evidence."""
        if not shutil.which(args[0]):
            if self.trace:
                self.trace.command(args, None, "program missing")
            return None, "program missing"
        try:
            env = dict(os.environ, LC_ALL="C", LANG="C")
            result = subprocess.run(
                args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=timeout or self.timeout, env=env, check=False
            )
            output = (result.stdout + b"\n" + result.stderr)[:12000].decode("utf-8", "replace").strip()
            if self.trace:
                self.trace.command(args, result.returncode, output)
            return result.returncode, output
        except (OSError, subprocess.TimeoutExpired) as exc:
            message = type(exc).__name__
            if self.trace:
                self.trace.command(args, None, message)
            return None, message


def read(path, limit=16000):
    try:
        with open(path, encoding="utf-8", errors="replace") as stream:
            data = stream.read(limit)
        if _ACTIVE_TRACE is not None:
            _ACTIVE_TRACE.file_read(path, True)
        return data
    except (OSError, UnicodeError):
        if _ACTIVE_TRACE is not None:
            _ACTIVE_TRACE.file_read(path, False)
        return None


def sysctl(key):
    value = read("/proc/sys/" + key.replace(".", "/"), 100)
    if value is None:
        return None
    try:
        return int(value.strip())
    except ValueError:
        return None


def service(ctx, name):
    if not shutil.which("systemctl") or not Path("/run/systemd/system").exists():
        return "unavailable", "systemd unavailable"
    rc, out = ctx.command(["systemctl", "is-active", name])
    if rc is None:
        return "unavailable", out
    if rc == 0 and out.strip() == "active":
        return "active", "active"
    if out.strip() in ("inactive", "failed", "activating", "deactivating"):
        return "inactive", out.strip()
    if "not-found" in out or "could not be found" in out or "not loaded" in out:
        return "missing", "not installed"
    return "unavailable", out[:80]


def finding(id, category, title, status, detail,
            recommendation="", severity="medium"):
    return Finding(id, category, title, status, detail, recommendation, severity)


CHECKS = []


def register(id, category, title):
    def deco(fn):
        CHECKS.append((id, category, title, fn))
        return fn
    return deco


def sanitize_one_line(text, maxlen=160):
    return re.sub(r"[\r\n\t]+", " ", text).strip()[:maxlen]


def summary(findings):
    counts = {s: 0 for s in ("PASS", "WARN", "FAIL", "INFO", "SKIP")}
    for item in findings:
        counts[item.status] += 1
    assessed = counts["PASS"] + counts["WARN"] + counts["FAIL"]
    counts["assessed"] = assessed
    counts["passed_percent"] = round(100 * counts["PASS"] / assessed, 1) if assessed else None
    return counts


def document(findings, selected_categories):
    info = {}
    data = read("/etc/os-release", 16000) or ""
    for key in ("ID", "VERSION_ID", "PRETTY_NAME"):
        match = re.search(r"^" + key + r"=(.*)$", data, re.MULTILINE)
        if match:
            info[key.lower()] = match.group(1).strip('"')[:90]
    # Never publish hostname, account names, IPs, password hashes or full command output.
    return {
        "tool": "AstraAudit",
        "version": VERSION,
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "platform": dict(info, kernel=platform.release()[:80], architecture=platform.machine()),
        "privileged": bool(hasattr(os, "geteuid") and os.geteuid() == 0),
        "categories": selected_categories,
        "summary": summary(findings),
        "findings": [x.to_dict() for x in findings],
        "note": "Local, point-in-time, non-invasive checks. Not a compliance certification.",
    }