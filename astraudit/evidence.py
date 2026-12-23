"""Private human-readable evidence for commands executed by audit checks.

Outputs of potentially sensitive commands are hidden by default. Raw mode is
explicit opt-in and should only be used on systems you administer.
"""
import shlex


class Evidence(object):
    def __init__(self, mode="safe"):
        if mode not in ("safe", "full"):
            raise ValueError("Invalid evidence mode")
        self.mode = mode
        self.entries = []
        self.active = None

    def begin(self, identifier, category, title, func_name):
        record = {
            "id": identifier, "category": category, "title": title,
            "func": func_name, "events": [], "status": "SKIP", "detail": "",
        }
        self.entries.append(record)
        self.active = record

    def command(self, args, code, output):
        if self.active is None:
            return
        self.active["events"].append({
            "kind": "command", "argv": list(args), "code": code,
            "output": output if self.mode == "full" else self._safe_output(args, output),
        })

    def file_read(self, path, success):
        if self.active is None:
            return
        self.active["events"].append({
            "kind": "read", "path": str(path), "success": bool(success),
        })

    def finish(self, finding):
        if self.active is not None:
            self.active["status"] = finding.status
            self.active["detail"] = finding.detail
        self.active = None

    @staticmethod
    def _safe_output(args, output):
        # Never store sensitive full configuration, firewall rules or local IPs.
        if not output:
            return "(empty output)"
        name = args[0].rsplit("/", 1)[-1]
        if name == "systemctl" and len(args) > 1 and args[1] == "is-active":
            return output[:160]
        if name == "lsblk" and len(args) >= 2 and args[1] == "-no":
            return output[:700]
        if name == "dpkg" and "--audit" in args:
            return "(empty output)" if not output else "(package details suppressed; see finding)"
        return "[OUTPUT REDACTED: use --trace-mode full locally if needed]"

    def render(self, document):
        out = ["AstraAudit | ЖУРНАЛ ПРОВЕРОК И КОМАНД", "=" * 68,
               "UTC: " + document["created_utc"],
               "Версия: " + document["version"],
               "Режим вывода: " + self.mode,
               "Режим работы: ТОЛЬКО ЧТЕНИЕ. Команды не изменяют ОС.",
               "Действия Python: вызовы файловой системы и библиотек отмечены как Python.",
               "Для конфиденциальных файлов сохраняется только факт чтения, не содержимое.",
               "Не публикуйте полный журнал без проверки на секретные сведения.", ""]
        for entry in self.entries:
            out.extend(["=" * 68,
                        "{id} | {category} | {title}".format(**entry),
                        "Python: " + entry["func"] + "(Context)"])
            if not entry["events"]:
                out.append("  (Внешних команд/чтений core.read не было; проверка выполнена через Python API)")
            for i, ev in enumerate(entry["events"], 1):
                if ev["kind"] == "command":
                    out.append("  {0}. $ {1}".format(i, " ".join(shlex.quote(str(s)) for s in ev["argv"])))
                    out.append("     exit_code: " + str(ev["code"]))
                    out.append("     output:")
                    out.extend("       " + ln for ln in ev["output"].splitlines())
                else:
                    out.append("  {0}. Python read: {1} ({2}; содержимое не сохраняется)".format(
                        i, ev["path"], "OK" if ev["success"] else "недоступно"))
            out.append("ИТОГ: " + entry["status"])
            out.append("ДЕТАЛИ: " + entry["detail"].replace("\n", " "))
            out.append("")
        stats = document["summary"]
        out.extend(["=" * 68,
                    "СВОДКА: PASS={PASS} WARN={WARN} FAIL={FAIL} INFO={INFO} SKIP={SKIP}".format(**stats),
                    "Только фактические команды; синтетические команды не добавляются.", ""])
        return "\n".join(out)
