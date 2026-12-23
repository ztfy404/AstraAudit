"""Main user-facing command line interface."""
import argparse
import os
import sys

from .core import CHECKS, Context, VERSION, document, set_active_trace
from . import checks  # register built-in checks
from .reports import write_reports
from .evidence import Evidence


def parser():
    p=argparse.ArgumentParser(prog="astraaudit",description="Read-only Astra Linux security baseline")
    p.add_argument("action",nargs="?",choices=("run","list","version"),default="run")
    p.add_argument("--output",default="./reports",help="Local output folder (default: ./reports)")
    p.add_argument("--category",action="append",default=[],help="Category, may be repeated")
    p.add_argument("--format",default="json,md,html",help="Comma-separated: json,md,html")
    p.add_argument("--strict",action="store_true",help="Return exit code 2 if any FAIL checks")
    p.add_argument("--trace-mode",choices=("safe","full"),default="safe",
                   help="Evidence file: safe redacted output (default), or full local output")
    p.add_argument("--no-trace",action="store_true",help="Do not create a commands trace file")
    return p


def main(argv=None):
    args=parser().parse_args(argv)
    if args.action=="version":
        print("AstraAudit",VERSION)
        return 0
    if args.action=="list":
        for id, category, title, _ in CHECKS:
            print("%s  %-18s %s"%(id,category,title))
        return 0
    categories=sorted(set(item[1] for item in CHECKS))
    unknown=set(args.category)-set(categories)
    if unknown:
        parser().error("Unknown categories: "+", ".join(sorted(unknown))+"; available: "+", ".join(categories))
    formats=[x.strip() for x in args.format.split(",") if x.strip()]
    if not formats or any(x not in ("json","md","html") for x in formats):
        parser().error("--format must contain json, md, or html")
    formats=list(dict.fromkeys(formats))
    chosen=args.category or categories
    evidence = None if args.no_trace else Evidence(args.trace_mode)
    context=Context(privileged=hasattr(os,"geteuid") and os.geteuid()==0,trace=evidence)
    findings=[]
    selected=[row for row in CHECKS if row[1] in chosen]
    print("AstraAudit %s | %d checks | read-only | no network requests"%(VERSION,len(selected)))
    for id, category, title, callback in selected:
        if evidence is not None:
            evidence.begin(id, category, title, callback.__name__)
            set_active_trace(evidence)
        try:
            item=callback(context)
        except Exception as exc:
            from .core import Finding
            item=Finding(id,category,title,"SKIP","Check raised "+type(exc).__name__+"; manual review required")
        finally:
            set_active_trace(None)
        findings.append(item)
        if evidence is not None:
            evidence.finish(item)
        print("[%-4s] %-8s %s"%(item.status,id,item.title))
    doc=document(findings,sorted(set(chosen)))
    try:
        locations=write_reports(args.output,doc,formats,
                                trace=evidence.render(doc) if evidence is not None else None)
    except OSError as exc:
        print("Cannot save reports: "+str(exc),file=sys.stderr)
        return 3
    counts=doc["summary"]
    print("Results: PASS={PASS}, WARN={WARN}, FAIL={FAIL}, INFO={INFO}, SKIP={SKIP}".format(**counts))
    for location in locations:
        print("Report:",location)
    return 2 if args.strict and counts["FAIL"] else 0