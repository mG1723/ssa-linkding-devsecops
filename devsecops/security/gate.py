#!/usr/bin/env python3
"""Security Gate do pipeline (linkding 1.46.2).

Lê os relatórios do Bandit, Trivy (fs e image) e ZAP, aplica a política
(policy.yml) e as exceções de risco ainda válidas (exceptions.yml) e decide:

  exit 0  -> PASS      (o pipeline continua)
  exit 10 -> UNSTABLE  (requer revisão / aceitação de risco)
  exit 1  -> FAIL      (o pipeline é bloqueado)

Princípio "fail closed": se um relatório obrigatório não existir, é FAIL.
"""
import argparse
import datetime
import json
import os
import sys

import yaml

PASS, UNSTABLE, FAIL = "PASS", "UNSTABLE", "FAIL"
ORDER = {PASS: 0, UNSTABLE: 1, FAIL: 2}
EXIT = {PASS: 0, UNSTABLE: 10, FAIL: 1}
LEVEL = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ZAP_RISK = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3}


def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def load_exceptions(path, today):
    """Devolve (válidas, expiradas). Uma exceção expirada deixa de se aplicar."""
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    valid, expired = [], []
    for e in data.get("exceptions", []):
        exp = e["expires"]
        if isinstance(exp, datetime.datetime):
            exp = exp.date()
        elif isinstance(exp, str):
            exp = datetime.date.fromisoformat(exp)
        (valid if exp >= today else expired).append(e)
    return valid, expired


def find_exception(tool, ident, filename, exceptions):
    for e in exceptions:
        if e["tool"] != tool or str(e["id"]) != str(ident):
            continue
        if "file" in e and e["file"] != (filename or "").replace("\\", "/"):
            continue
        return e
    return None


def finding(tool, ident, where, detail, decision, exceptions, filename=None):
    """Cria um finding; se houver exceção válida, passa a ACEITE (PASS)."""
    exc = find_exception(tool, ident, filename, exceptions) if decision != PASS else None
    return {
        "tool": tool, "id": str(ident), "where": where, "detail": detail,
        "decision": PASS if exc else decision,
        "accepted": bool(exc),
        "original_decision": decision,
    }


def missing(tool, name):
    return [{"tool": tool, "id": "REPORT", "where": name,
             "detail": "relatório ausente ou ilegível (fail closed)",
             "decision": FAIL, "accepted": False, "original_decision": FAIL}]


def eval_bandit(report, policy, exceptions):
    p = policy["bandit"]
    out = []
    for r in report.get("results", []):
        sev, conf = r["issue_severity"], r["issue_confidence"]
        decision = PASS
        if LEVEL[sev] >= LEVEL[p["fail"]["severity"]] and LEVEL[conf] >= LEVEL[p["fail"]["confidence"]]:
            decision = FAIL
        elif LEVEL[sev] >= LEVEL[p["unstable"]["severity"]] and LEVEL[conf] >= LEVEL[p["unstable"]["confidence"]]:
            decision = UNSTABLE
        out.append(finding("bandit", r["test_id"],
                           f'{r["filename"]}:{r["line_number"]}',
                           f"{sev}/{conf} {r['issue_text'][:60]}",
                           decision, exceptions, r["filename"]))
    return out


def eval_trivy(report, name, policy, exceptions):
    t = policy["trivy"]
    out, seen = [], set()
    for res in report.get("Results") or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            if t["vuln"].get("only_fixed") and not v.get("FixedVersion"):
                continue
            key = ("v", v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion"))
            if key in seen:
                continue
            seen.add(key)
            sev = v["Severity"]
            decision = FAIL if sev in t["vuln"]["fail"] else UNSTABLE if sev in t["vuln"]["unstable"] else PASS
            out.append(finding("trivy", v["VulnerabilityID"], f'{name}: {v["PkgName"]} {v.get("InstalledVersion")}',
                               f"{sev}, corrigido em {v.get('FixedVersion')}", decision, exceptions))
        for s in res.get("Secrets") or []:
            decision = FAIL if t["secrets"].get("fail_on_any") else UNSTABLE
            out.append(finding("trivy", s["RuleID"], f'{name}: {target}:{s.get("StartLine")}',
                               f'segredo ({s.get("Severity")})', decision, exceptions))
        for m in res.get("Misconfigurations") or []:
            sev = m["Severity"]
            decision = FAIL if sev in t["misconfig"]["fail"] else UNSTABLE if sev in t["misconfig"]["unstable"] else PASS
            key = ("m", m["ID"], target)
            if key in seen:
                continue
            seen.add(key)
            out.append(finding("trivy", m["ID"], f"{name}: {target}", f"{sev} {m.get('Title','')[:50]}",
                               decision, exceptions))
    return out


def eval_zap(report, policy, exceptions):
    p = policy["zap"]
    fail_at, unstable_at = ZAP_RISK[p["fail"]], ZAP_RISK[p["unstable"]]
    out = []
    for site in report.get("site", []):
        for a in site.get("alerts", []):
            risk = int(a["riskcode"])
            decision = FAIL if risk >= fail_at else UNSTABLE if risk >= unstable_at else PASS
            out.append(finding("zap", a["pluginid"], site.get("@name", ""),
                               f'risco {risk} {a["name"]}', decision, exceptions))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True)
    ap.add_argument("--exceptions", required=True)
    ap.add_argument("--reports", required=True)
    ap.add_argument("--today", help="AAAA-MM-DD (para testes)")
    a = ap.parse_args()

    today = datetime.date.fromisoformat(a.today) if a.today else datetime.date.today()
    with open(a.policy, encoding="utf-8") as f:
        policy = yaml.safe_load(f)
    exceptions, expired = load_exceptions(a.exceptions, today)

    findings = []
    jobs = [("bandit", "bandit.json", lambda r: eval_bandit(r, policy, exceptions)),
            ("trivy", "trivy-fs.json", lambda r: eval_trivy(r, "fs", policy, exceptions)),
            ("trivy", "trivy-image.json", lambda r: eval_trivy(r, "image", policy, exceptions)),
            ("zap", "zap.json", lambda r: eval_zap(r, policy, exceptions))]
    for tool, fname, fn in jobs:
        rep = load_json(os.path.join(a.reports, fname))
        findings += fn(rep) if rep is not None else missing(tool, fname)

    print(f"Security Gate - {today}  ({len(exceptions)} exceções válidas, {len(expired)} expiradas)")
    for e in expired:
        print(f"  AVISO: exceção EXPIRADA {e['tool']}:{e['id']} (expirou em {e['expires']})")
    print("\n%-8s %-6s %-9s %-9s %-8s" % ("FERRAM.", "TOTAL", "FAIL", "UNSTABLE", "ACEITES"))
    for tool in ("bandit", "trivy", "zap"):
        fs = [x for x in findings if x["tool"] == tool]
        print("%-8s %-6d %-9d %-9d %-8d" % (
            tool, len(fs),
            sum(x["decision"] == FAIL for x in fs),
            sum(x["decision"] == UNSTABLE for x in fs),
            sum(x["accepted"] for x in fs)))

    MAX_UNSTABLE = 15  # a lista completa fica em gate-summary.json
    print("\nDetalhe (FAIL, UNSTABLE e aceites):")
    shown_unstable = 0
    hidden = 0
    for x in sorted(findings, key=lambda x: -ORDER[x["decision"]]):
        if x["decision"] == PASS and not x["accepted"]:
            continue
        if x["decision"] == UNSTABLE:
            if shown_unstable >= MAX_UNSTABLE:
                hidden += 1
                continue
            shown_unstable += 1
        tag = "ACEITE" if x["accepted"] else x["decision"]
        print(f"  [{tag:8}] {x['tool']}:{x['id']}  {x['where']}  - {x['detail']}")
    if hidden:
        print(f"  ... mais {hidden} UNSTABLE (ver reports/gate-summary.json)")

    final = max((x["decision"] for x in findings), key=lambda d: ORDER[d], default=PASS)
    print(f"\nRESULTADO DO GATE: {final}")
    summary = {"date": str(today), "decision": final,
               "expired_exceptions": [f"{e['tool']}:{e['id']}" for e in expired],
               "findings": [x for x in findings if x["decision"] != PASS or x["accepted"]]}
    with open(os.path.join(a.reports, "gate-summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    sys.exit(EXIT[final])


if __name__ == "__main__":
    main()