#!/usr/bin/env python3
"""DevSecApp report toolkit (stdlib only, Python 3.8+).

Subcommands
  extract   pull ```devsecapp-findings``` / ```devsecapp-validation``` blocks out of agent reports
  merge     normalize, fingerprint and de-duplicate findings; apply validation scores
  baseline  mark findings new / existing, list fixed ones, drop accepted fingerprints
  score     grade each dimension A–E and append to history
  sarif     write SARIF 2.1.0 for GitHub code scanning
  report    render a Markdown report from findings + score
  eval      precision / recall / F1 against a ground-truth file
  freshness age, cadence and approval status of newer versions
  releases  freshness item from npm, pypi, maven, nuget, go, cargo, packagist, rubygems, pub, hex or deps.dev

Typical pipeline (paths relative to the audited project):
  devsec_report.py extract runs/<ts>/agents/*.md --out runs/<ts>/raw.json
  devsec_report.py merge --findings runs/<ts>/raw.json --validation runs/<ts>/validation.json --out runs/<ts>/findings.json
  devsec_report.py baseline --findings runs/<ts>/findings.json --dir .devsecapp --update
  devsec_report.py score --findings runs/<ts>/findings.json --dir .devsecapp --out runs/<ts>/score.json
  devsec_report.py sarif --findings runs/<ts>/findings.json --out runs/<ts>/results.sarif
  devsec_report.py report --findings runs/<ts>/findings.json --score runs/<ts>/score.json --out runs/<ts>/report.md
"""
import argparse
import datetime as _dt
import glob
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safe_files  # noqa: E402

VERSION = "0.7.0"
SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
PENALTY = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
DIMENSIONS = {
    "security": "Segurança",
    "ai-security": "Segurança de IA",
    "privacy": "Privacidade (LGPD)",
    "threat-model": "Modelo de ameaças",
    "review": "Code review",
    "code-health": "Saúde do código",
    "testing": "Testes",
    "a11y": "Acessibilidade",
    "ux": "Usabilidade",
    "gaps": "BaaS / Abuso / IA",
}
GAP_ITEMS = {
    "rls-missing": "RLS ausente (CWE-862)",
    "rls-permissive": "RLS permissiva / service_role exposta (CWE-284)",
    "storage-public": "Storage público (CWE-552)",
    "rate-limit": "Rate limit e DoS (CWE-770/CWE-799)",
    "tenant-scope": "Isolamento entre clientes (CWE-639)",
    "csrf": "CSRF em ações com cookie (CWE-352)",
    "webhook": "Webhook: assinatura e repetição (CWE-347/CWE-294)",
    "session-lifecycle": "Sessão e cargo revogados (CWE-613)",
    "mass-assignment": "Campo que o usuário não deveria alterar (CWE-915)",
    "ci-trust": "Código externo no CI (CWE-829)",
    "prompt-injection": "Prompt injection (OWASP LLM01)",
    "llm-output": "Saída de LLM sem validação / alucinação (OWASP LLM05, LLM09)",
    "slopsquatting": "Slopsquatting / dependência inexistente",
}
GAP_STATUS = {"ok": "✅ ok", "partial": "⚠️ parcial", "fail": "❌ ausente", "na": "N/A"}
GAP_ALIASES = {"✅": "ok", "pass": "ok", "⚠️": "partial", "warn": "partial", "unknown": "partial",
               "❌": "fail", "missing": "fail", "ausente": "fail", "n/a": "na", "none": "na"}
GAP_RANK = {"fail": 0, "partial": 1, "ok": 2, "na": 3}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
NOT_OPEN = ("refuted", "weakness")  # not a problem by itself: out of the grade, SARIF and main table
BLOCK_RE = re.compile(r"```(devsecapp-findings|devsecapp-validation|devsecapp-gaps|devsecapp-coverage)[^\n]*\n(.*?)```", re.S)


def _load(path, default=None):
    if not path or not os.path.exists(path):
        return default
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    return json.loads(text) if text else default


def _dump(obj, path):
    if path in (None, "-"):
        json.dump(obj, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return
    _write(path, json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def _write(path, text):
    """Write without following links inside the project."""
    if path.startswith("/dev/") or path == os.devnull:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return
    full = os.path.abspath(path)
    inside = full.startswith(os.getcwd() + os.sep)
    safe_files.write_text(full, os.getcwd() if inside else os.path.dirname(full), text)


def _now():
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _norm_path(p):
    p = (p or "").replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def _norm_title(t):
    t = (t or "").lower()
    t = re.sub(r"[`'\"]", "", t)
    t = re.sub(r"\d+", "#", t)
    return re.sub(r"\s+", " ", t).strip()


def fingerprint(f):
    """Stable id: survives line shifts and re-wording of numbers; changes when the file or rule changes."""
    key = "|".join([
        f.get("category", ""),
        (f.get("rule") or "").lower(),
        _norm_path(f.get("file")),
        _norm_title(f.get("title")),
    ])
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]  # identifier, not security; devsecapp:allow-risk


def normalize(f):
    f = dict(f)
    for key in ("file", "rule", "title", "category"):
        if f.get(key) is not None:
            f[key] = str(f[key])
    f["refs"] = [str(r) for r in f["refs"]] if isinstance(f.get("refs"), list) else []
    sev = str(f.get("severity", "info")).lower()
    f["severity"] = sev if sev in SEV_RANK else "info"
    f["file"] = _norm_path(f.get("file"))
    try:
        f["line"] = max(1, int(f.get("line") or 1))
    except (TypeError, ValueError):
        f["line"] = 1
    f.setdefault("category", "review")
    f.setdefault("refs", [])
    f.setdefault("evidence", "suspected")
    f["fingerprint"] = f.get("fingerprint") or fingerprint(f)
    return f


# ---------------------------------------------------------------- extract
def cmd_extract(a):
    findings, validation, gaps, coverage, errors = [], [], [], [], []
    paths = []
    for pattern in a.inputs:
        paths.extend(sorted(glob.glob(pattern)) or [pattern])
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for kind, body in BLOCK_RE.findall(text):
            try:
                data = json.loads(body)
            except json.JSONDecodeError as e:
                errors.append(f"{path}: invalid JSON in {kind} block ({e})")
                continue
            data = [data] if isinstance(data, dict) else data
            if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
                errors.append(f"{path}: {kind} block is not a list of objects; objects kept, the rest ignored")
                data = [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []
            {"devsecapp-findings": findings, "devsecapp-validation": validation, "devsecapp-gaps": gaps,
             "devsecapp-coverage": coverage}[kind].extend(data)
    _dump(findings, a.out)
    if a.validation_out:
        _dump(validation, a.validation_out)
    if getattr(a, "gaps_out", None):
        _dump(merge_gaps(gaps), a.gaps_out)
    if getattr(a, "coverage_out", None):
        _dump(coverage, a.coverage_out)
    for e in errors:
        print("warning:", e, file=sys.stderr)
    print(f"extracted {len(findings)} findings, {len(validation)} validations from {len(paths)} files", file=sys.stderr)


# ---------------------------------------------------------------- merge
def _overlaps(a, b, window=5):
    if a.get("sources") or b.get("sources"):  # a chain sits on the line of one of its links, but is another finding
        return False
    return a["file"] == b["file"] and abs(a["line"] - b["line"]) <= window and (
        (a.get("rule") and a.get("rule", "").lower() == (b.get("rule") or "").lower())
        or bool(set(a.get("refs", [])) & set(b.get("refs", [])) & {r for r in a.get("refs", []) if r.startswith("CWE-")})
    )


def merge_findings(raw, validation=None, threshold=80):
    items = [normalize(f) for f in raw]
    merged = []
    for f in sorted(items, key=lambda x: SEV_RANK[x["severity"]]):
        dup = next((m for m in merged if (m["fingerprint"] == f["fingerprint"] and m.get("sources") == f.get("sources")) or _overlaps(m, f)), None)
        if dup:
            agents = set(dup.get("agents", [dup.get("agent")])) | {f.get("agent")}
            dup["agents"] = sorted(a for a in agents if a)
            dup["refs"] = sorted(set(dup["refs"]) | set(f["refs"]))
            if f["evidence"] == "confirmed":
                dup["evidence"] = "confirmed"
            continue
        f["agents"] = [f.get("agent")] if f.get("agent") else []
        merged.append(f)
    # Two agents may use the same id, so the fingerprint decides. The id alone counts only when nobody else has it.
    answers = [v for v in validation or [] if isinstance(v, dict)]
    by_print = {v["fingerprint"]: v for v in answers if v.get("fingerprint")}
    by_id = {v.get("id"): v for v in answers if not v.get("fingerprint")}
    ids = [f.get("id") for f in merged]
    for f in merged:
        v = by_print.get(f["fingerprint"]) or (by_id.get(f.get("id")) if ids.count(f.get("id")) == 1 else None)
        if v is None:
            f.setdefault("confidence", None)
            f.setdefault("verdict", "unvalidated")
            continue
        try:
            f["confidence"] = max(0, min(100, int(float(str(v.get("confidence")).strip(" %")))))
        except ValueError:  # an answer without a readable score is no answer
            f["confidence"], f["verdict"] = None, "unvalidated"
            continue
        f["verdict"] = str(v.get("verdict") or "").strip().lower() or ("confirmed" if f["confidence"] >= threshold else "plausible" if f["confidence"] >= 50 else "refuted")
        f["validation_reason"] = v.get("reason", "")
        f.update({k: v[k] for k in ("needs", "gives") if v.get(k)})
        if isinstance(v.get("severity"), str) and v["severity"] in SEV_RANK and v["severity"] != f["severity"]:
            f["original_severity"] = f["severity"]
            f["severity"] = v["severity"]
    merged.sort(key=lambda x: (SEV_RANK[x["severity"]], -(x.get("confidence") or 0), x["file"], x["line"]))
    return merged


BLIND = ("id", "fingerprint", "category", "severity", "title", "file", "line", "end_line", "rule", "refs", "failure_scenario", "sources")


def cmd_batches(a):
    """Files for the validators, without the reasoning of who found it."""
    everything = _load(a.findings, [])
    place = {}
    for f in everything:  # two agents may use the same id: give every place
        place.setdefault(f.get("id"), []).append(f"{f.get('file')}:{f.get('line')}")
    todo = [f for f in everything if not a.pending or f.get("verdict") in (None, "unvalidated")]
    todo.sort(key=lambda f: SEV_RANK.get(f.get("severity"), len(SEV_RANK)))
    strong = [] if a.economy else [f for f in todo if f.get("category") in ("security", "ai-security") and f.get("severity") in ("critical", "high")][:a.size]
    rest = [f for f in todo if f not in strong]
    groups = ([("opus", strong)] if strong else []) + [("sonnet", rest[i:i + a.size]) for i in range(0, len(rest), a.size)]
    for n, (model, group) in enumerate(groups, 1):
        out = []
        for f in group:
            item = {k: f[k] for k in BLIND if f.get(k) not in (None, "", [])}
            if f.get("sources"):
                item["links"] = {str(s): " ou ".join(place.get(s, ["?"])) for s in f["sources"]}
            out.append(item)
        path = os.path.join(a.out_dir, f"{n}.json")
        _dump(out, path)
        print(f"{path}\t{model}\t{len(out)}")
    if not groups:
        print("Nada para validar.")


def cmd_merge(a):
    raw = _load(a.findings, [])
    validation = _load(a.validation, [])
    out = merge_findings(raw, validation, a.threshold)
    _dump(out, a.out)
    print(f"{len(raw)} raw → {len(out)} unique findings", file=sys.stderr)


# ---------------------------------------------------------------- baseline
def cmd_baseline(a):
    findings = _load(a.findings, [])
    base_path = os.path.join(a.dir, "baseline.json")
    acc_path = os.path.join(a.dir, "accepted.json")
    baseline = _load(base_path, {"fingerprints": {}})
    accepted = {x["fingerprint"] if isinstance(x, dict) else x for x in _load(acc_path, [])}
    known = baseline.get("fingerprints", {})
    kept, suppressed = [], 0
    for f in findings:
        if f["fingerprint"] in accepted:
            suppressed += 1
            continue
        f["status"] = "existing" if f["fingerprint"] in known else "new"
        kept.append(f)
    current = {f["fingerprint"] for f in kept if f.get("verdict") not in NOT_OPEN}
    fixed = [dict(known[fp], fingerprint=fp) for fp in known if fp not in current and fp not in accepted]
    _dump(kept, a.findings)
    live = [f for f in kept if f.get("verdict") not in NOT_OPEN]
    summary = {"new": sum(f["status"] == "new" for f in live), "existing": sum(f["status"] == "existing" for f in live),
               "fixed": fixed, "suppressed_accepted": suppressed}
    if a.update:
        now = _now()
        fps = {}
        for f in kept:
            if f.get("verdict") in NOT_OPEN:
                continue
            prev = known.get(f["fingerprint"], {})
            fps[f["fingerprint"]] = {"title": f.get("title"), "file": f.get("file"), "severity": f["severity"],
                                     "first_seen": prev.get("first_seen", now), "last_seen": now}
        _dump({"updated": now, "fingerprints": fps}, base_path)
    _dump(summary, a.summary_out)
    print(f"new {summary['new']} · existing {summary['existing']} · fixed {len(fixed)} · accepted {suppressed}", file=sys.stderr)


# ---------------------------------------------------------------- score
def _grade(points):
    return "A" if points >= 90 else "B" if points >= 75 else "C" if points >= 60 else "D" if points >= 40 else "E"


AGENT_DIMS = {"security-auditor": ["security"], "ai-security-auditor": ["ai-security"], "privacy-auditor": ["privacy"],
              "threat-modeler": ["threat-model"], "code-reviewer": ["review"], "code-analyzer": ["code-health"],
              "system-tester": ["testing"], "ux-tester": ["a11y", "ux"]}
AGENT_DIMS["security-auditor"].append("gaps")
AGENT_DIMS["ai-security-auditor"].append("gaps")


def compute_score(findings, threshold=80, agents_run=None):
    active = set(DIMENSIONS)
    if agents_run:
        active = {d for a in agents_run for d in AGENT_DIMS.get(a.strip(), [])} or active
    counted = [f for f in findings if f.get("verdict") not in NOT_OPEN
               and (f.get("confidence") is None or f["confidence"] >= threshold)]
    dims = {}
    for key, label in DIMENSIONS.items():
        fs = [f for f in counted if f.get("category") == key]
        pts = max(0, 100 - sum(PENALTY[f["severity"]] for f in fs))
        ran = key in active
        dims[key] = {"label": label, "ran": ran, "points": pts if ran else None, "grade": _grade(pts) if ran else "—",
                     "counts": {s: sum(f["severity"] == s for f in fs) for s in SEVERITIES}}
    ran_dims = [d for d in dims.values() if d["ran"]] or list(dims.values())
    avg = sum(d["points"] or 0 for d in ran_dims) / len(ran_dims)
    sec = [dims[k]["points"] for k in ("security", "ai-security", "privacy", "threat-model", "gaps") if dims[k]["ran"]]
    overall = min([avg] + sec)  # the weakest security dimension caps the overall grade
    if any(f["severity"] == "critical" for f in counted):
        overall = min(overall, 59)  # any open critical → at most D
    elif any(f["severity"] == "high" for f in counted):
        overall = min(overall, 74)  # any open high → at most C
    return {"generated": _now(), "threshold": threshold, "overall": {"points": round(overall, 1), "grade": _grade(overall)},
            "dimensions": dims, "totals": {s: sum(f["severity"] == s for f in counted) for s in SEVERITIES}}


def cmd_score(a):
    findings = _load(a.findings, [])
    score = compute_score(findings, a.threshold, a.agents.split(",") if a.agents else None)
    if a.dir:
        hist_path = os.path.join(a.dir, "history.json")
        hist = _load(hist_path, [])
        prev = hist[-1] if hist else None
        if prev:
            score["previous"] = {"generated": prev["generated"], "grade": prev["overall"]["grade"], "points": prev["overall"]["points"]}
        hist.append({"generated": score["generated"], "overall": score["overall"],
                     "dimensions": {k: v["grade"] for k, v in score["dimensions"].items()}})
        _dump(hist[-100:], hist_path)
    _dump(score, a.out)
    print(f"overall {score['overall']['grade']} ({score['overall']['points']})", file=sys.stderr)


# ---------------------------------------------------------------- sarif
def to_sarif(findings, threshold=80, include_unvalidated=True):
    rules, results = {}, []
    for f in findings:
        if f.get("verdict") in NOT_OPEN:
            continue
        conf = f.get("confidence")
        if conf is not None and conf < threshold:
            continue
        if conf is None and not include_unvalidated:
            continue
        rule_id = f"devsecapp/{f.get('category')}/{(f.get('rule') or 'finding').replace(' ', '-')}"
        if rule_id not in rules:
            tags = sorted({f.get("category", "")} | set(f.get("refs", [])))
            rules[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]", "", (f.get("rule") or "Finding").title()) or "Finding",
                "shortDescription": {"text": f.get("title", "")[:200]},
                "help": {"text": f.get("fix", ""), "markdown": f"**Fix:** {f.get('fix', '')}\n\n**Verify:** {f.get('verify', '')}"},
                "properties": {"tags": [t for t in tags if t], "security-severity": SARIF_SCORE[f["severity"]],
                               "precision": "very-high" if (conf or 0) >= 90 else "high"},
            }
        region = {"startLine": f["line"]}
        if f.get("end_line") and int(f["end_line"]) >= f["line"]:
            region["endLine"] = int(f["end_line"])
        msg = f"{f.get('title', '')}. {f.get('failure_scenario', '')}".strip()
        results.append({
            "ruleId": rule_id,
            "level": SARIF_LEVEL[f["severity"]],
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"] or "unknown"}, "region": region}}],
            "partialFingerprints": {"devsecapp/v1": f["fingerprint"]},
            "properties": {"severity": f["severity"], "confidence": conf, "agents": f.get("agents", []),
                           "evidence": f.get("evidence"), "status": f.get("status")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "DevSecApp", "version": VERSION,
                                      "rules": list(rules.values())}},
                  "results": results}],
    }


def cmd_sarif(a):
    findings = _load(a.findings, [])
    sarif = to_sarif(findings, a.threshold)
    _dump(sarif, a.out)
    print(f"SARIF with {len(sarif['runs'][0]['results'])} results", file=sys.stderr)



# ---------------------------------------------------------------- gaps
def _gap_status(v):
    v = str(v or "").strip().lower()
    v = GAP_ALIASES.get(v, v)
    return v if v in GAP_STATUS else "partial"


def merge_gaps(items):
    """Normaliza o bloco de gap checks: um item por chave, o pior status vence, toda chave presente."""
    out = {}
    for g in items or []:
        if not isinstance(g, dict):
            continue
        key = str(g.get("item", "")).strip().lower()
        if not key:
            continue
        cur = {"item": key, "status": _gap_status(g.get("status")), "evidence": g.get("evidence", "") or "", "fix": g.get("fix", "") or ""}
        prev = out.get(key)
        if prev is None or GAP_RANK[cur["status"]] < GAP_RANK[prev["status"]]:
            out[key] = cur
        elif GAP_RANK[cur["status"]] == GAP_RANK[prev["status"]] and cur["evidence"] and cur["evidence"] not in prev["evidence"]:
            prev["evidence"] = "; ".join(x for x in (prev["evidence"], cur["evidence"]) if x)
    for key in GAP_ITEMS:
        out.setdefault(key, {"item": key, "status": "partial", "evidence": "não verificado nesta execução", "fix": ""})
    order = list(GAP_ITEMS) + sorted(k for k in out if k not in GAP_ITEMS)
    return [out[k] for k in order]


def render_gaps(gaps):
    L = ["## BaaS / Abuse / AI", "", "| Item | Status | Evidência | Correção |", "|---|---|---|---|"]
    cell = lambda t: str(t or "—").replace("|", "\\|").replace("\n", " ")
    for g in merge_gaps(gaps):
        L.append(f"| {GAP_ITEMS.get(g['item'], g['item'])} | {GAP_STATUS[g['status']]} | {cell(g['evidence'])} | {cell(g['fix'])} |")
    return L + [""]


# ---------------------------------------------------------------- coverage
SENSITIVE = re.compile(r"(?i)auth|login|session|senha|password|permiss|role|admin|webhook|payment|pagamento|checkout|middleware|proxy\.|token|upload|"
                       r"\.github/workflows|migrations?/|\.rules$")


def render_coverage(blocks, root):
    """What the agents say they read against the project's files. What nobody read is shown, never assumed fine."""
    L = ["## Cobertura", ""]
    blocks = [b for b in blocks or [] if isinstance(b, dict)]
    if not blocks:
        return L + ["Nenhum agente informou o que leu. Não conclua que o restante está seguro.", ""]
    listed = lambda key: [x for b in blocks for x in (b.get(key) if isinstance(b.get(key), list) else [])]
    top = os.path.abspath(root).replace(os.sep, "/") + "/"
    def clean(x):
        x = _norm_path(x.strip().strip("`"))
        return re.sub(r":\d+$", "", x[len(top):] if x.startswith(top) else x)

    # "file:1-80" is a partial reading: it does not count as read in full
    done = {clean(x) for x in listed("read") if isinstance(x, str) and not re.search(r":\d+-\d+`?$", x.strip())}
    try:
        index = json.loads(safe_files.read_text(os.path.join(root, ".devsecapp", "map", "index.json"), root)).get("files", {})
    except (OSError, ValueError, AttributeError):
        index = {}
    index = {n: f for n, f in index.items() if isinstance(f, dict)} if isinstance(index, dict) else {}
    code = {n for n, f in index.items() if f.get("symbols") or f.get("routes") or SENSITIVE.search(n)}
    if code:
        left = sorted(code - done, key=lambda n: (not index[n].get("routes"), not SENSITIVE.search(n), n))
        first = [n for n in left if index[n].get("routes") or SENSITIVE.search(n)]
        L += [f"Lidos por inteiro, segundo os agentes: {len(code & done)} de {len(code)} arquivos de código. O restante **não foi verificado**.", ""]
        if first:
            L += [f"Sensíveis que ninguém leu ({len(first)}):", ""] + [f"- `{n}`" for n in first[:30]]
            L += [f"- e mais {len(first) - 30}"] if len(first) > 30 else []
            L.append("")
    else:
        L += [f"{len(done)} arquivos lidos por inteiro, segundo os agentes. Sem o mapa do projeto, não há como dizer quanto faltou.", ""]
    skipped = [x for x in listed("skipped") if isinstance(x, dict)]
    if skipped:
        L += ["Deixado de fora:", ""] + [f"- {x.get('area', '—')}: {x.get('reason', 'sem motivo informado')}" for x in skipped] + [""]
    return L


# ---------------------------------------------------------------- report
ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪", "info": "·"}


def brief(a, score, baseline, main, review, refuted):
    """What goes to the chat, so that nobody has to read the whole report to tell it."""
    before = f" (antes: {score['previous']['grade']})" if score.get("previous") else ""
    L = [f"Nota geral: {score['overall']['grade']}{before} · {len(main)} achados, {len(review)} para revisão humana, {refuted} descartados"]
    if baseline:
        L.append(f"Novos: {baseline.get('new', 0)} · já conhecidos: {baseline.get('existing', 0)} · corrigidos: {len(baseline.get('fixed', []))}")
    L += [f"{ICON[f['severity']]} {f.get('id', '')} {f['file']}:{f['line']} — {str(f.get('title', ''))[:110]}" for f in main[:10]]
    if len(main) > 10:
        L.append(f"… e mais {len(main) - 10} no relatório")
    gaps = merge_gaps(_load(a.gaps, []) or [])
    for status, label in (("fail", "Checagens com falha"), ("partial", "Checagens não verificadas por completo")):
        names = [g["item"] for g in gaps if g["status"] == status]
        if names:
            L.append(f"{label}: {', '.join(names)}")
    unread = next((x for x in render_coverage(_load(a.coverage, None), a.root) if x.startswith(("Sensíveis", "Nenhum agente"))), None)
    if unread:
        L.append(unread.rstrip(":"))
    return "\n".join(L + [f"Relatório completo: {a.out}"])


def cmd_report(a):
    findings = _load(a.findings, [])
    score = _load(a.score, None) or compute_score(findings, a.threshold)
    baseline = _load(a.baseline_summary, {}) or {}
    th = score.get("threshold", a.threshold)
    main = [f for f in findings if f.get("verdict") not in NOT_OPEN and (f.get("confidence") is None or f["confidence"] >= th)]
    review = [f for f in findings if f.get("verdict") not in NOT_OPEN and f.get("confidence") is not None and 50 <= f["confidence"] < th]
    refuted = [f for f in findings if f.get("verdict") == "refuted"]
    L = [f"# DevSecApp — {a.target}", "",
         f"{score['generated']} · DevSecApp {VERSION} · limite de confiança {th}", "",
         f"## Nota geral: **{score['overall']['grade']}** ({score['overall']['points']}/100)"]
    if score.get("previous"):
        L.append(f"Execução anterior: {score['previous']['grade']} ({score['previous']['points']}) em {score['previous']['generated']}")
    if baseline:
        L.append(f"Novos: {baseline.get('new', 0)} · Já conhecidos: {baseline.get('existing', 0)} · Corrigidos desde a última execução: {len(baseline.get('fixed', []))} · Aceitos (ocultos): {baseline.get('suppressed_accepted', 0)}")
    L += ["", "| Dimensão | Nota | 🔴 | 🟠 | 🟡 | ⚪ |", "|---|---|---|---|---|---|"]
    for d in score["dimensions"].values():
        c = d["counts"]
        if not d.get("ran", True):
            L.append(f"| {d['label']} | — (não executado) | | | | |")
            continue
        L.append(f"| {d['label']} | {d['grade']} | {c['critical']} | {c['high']} | {c['medium']} | {c['low']} |")
    L.append("")
    L += render_gaps(_load(getattr(a, "gaps", None), []) or [])
    L += render_coverage(_load(a.coverage, None), a.root)
    L += ["## Achados", "", "| # | Sev | Conf | Status | Área | Local | Achado | Agentes |", "|---|---|---|---|---|---|---|---|"]
    for i, f in enumerate(main, 1):
        conf = "—" if f.get("confidence") is None else str(f["confidence"])
        L.append(f"| {i} | {ICON[f['severity']]} {f['severity']} | {conf} | {f.get('status', '')} | {f.get('category')} | `{f['file']}:{f['line']}` | {f.get('title', '')} | {', '.join(f.get('agents', []))} |")
    L.append("")
    for i, f in enumerate(main, 1):
        L += [f"### {i}. {f.get('title', '')}",
              f"- **Onde:** `{f['file']}:{f['line']}` · **Referências:** {', '.join(f.get('refs', [])) or '—'} · **Evidência:** {f.get('evidence')}",
              f"- **Cenário de falha:** {f.get('failure_scenario', '')}",
              f"- **Correção:** {f.get('fix', '')}",
              f"- **Como verificar:** {f.get('verify', '')}"]
        if f.get("validation_reason"):
            L.append(f"- **Validador:** {f['validation_reason']}")
        if f.get("sources"):
            L.append(f"- **Combina:** {' → '.join(map(str, f['sources']))}")
        L.append(f"- Id: {f.get('id', '—')} · Fingerprint: `{f['fingerprint']}`")
        L.append("")
    if review:
        L += ["## Precisa de revisão humana (confiança 50–%d)" % (th - 1), ""]
        L += [f"- {ICON[f['severity']]} `{f['file']}:{f['line']}` — {f.get('title', '')} ({f['confidence']}): {f.get('validation_reason', '')}" for f in review]
        L.append("")
    weak = [f for f in findings if f.get("verdict") == "weakness"]
    if weak:
        L += ["## Fraquezas que não se exploram sozinhas", "", "Fora da nota. Importam quando outra falha entrega o que falta.", ""]
        L += [f"- {f.get('id', '')} `{f['file']}:{f['line']}` — {f.get('title', '')}. Precisa de: {f.get('needs', '—')}. Entrega: {f.get('gives', '—')}." for f in weak]
        L.append("")
    if baseline.get("fixed"):
        L += ["## Corrigidos desde a última execução", ""] + [f"- ✅ {x.get('title')} (`{x.get('file')}`)" for x in baseline["fixed"]] + [""]
    if refuted:
        L += ["<details><summary>Refutados pelo validador (%d)</summary>" % len(refuted), ""]
        L += [f"- `{f['file']}:{f['line']}` — {f.get('title', '')}: {f.get('validation_reason', '')}" for f in refuted]
        L += ["", "</details>", ""]
    text = "\n".join(L)
    if a.out in (None, "-"):
        sys.stdout.write(text)
    else:
        _write(a.out, text)
        print(brief(a, score, baseline, main, review, len(refuted)))
    print(f"report: {len(main)} findings, {len(review)} for review, {len(refuted)} refuted", file=sys.stderr)


# ---------------------------------------------------------------- eval
def cmd_eval(a):
    findings = [normalize(f) for f in _load(a.findings, [])]
    truth = _load(a.truth, {})
    expected = truth.get("expected", [])
    clean_files = set(_norm_path(p) for p in truth.get("clean_files", []))
    th = a.threshold
    reported = [f for f in findings if f.get("verdict") != "refuted" and (f.get("confidence") is None or f["confidence"] >= th)]
    matched_reported, hits, misses = set(), [], []
    for exp in expected:
        exp_file = _norm_path(exp["file"])
        cwes = set(exp.get("cwe", []))
        cats = set(exp.get("category", []))
        found = None
        for idx, f in enumerate(reported):
            if f["file"] != exp_file:
                continue
            line_ok = "lines" not in exp or exp["lines"][0] - 3 <= f["line"] <= exp["lines"][1] + 3
            tag_ok = (cwes & set(f.get("refs", []) + [f.get("rule", "")])) or (f.get("category") in cats)
            if line_ok and tag_ok:
                found = idx
                break
        if found is None:
            misses.append(exp["id"])
        else:
            matched_reported.add(found)
            hits.append(exp["id"])
    fp = [f for i, f in enumerate(reported) if i not in matched_reported and f["file"] in clean_files]
    unmatched_other = [f for i, f in enumerate(reported) if i not in matched_reported and f["file"] not in clean_files]
    tp = len(hits)
    precision = tp / (tp + len(fp)) if (tp + len(fp)) else 0.0
    recall = tp / len(expected) if expected else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    result = {"benchmark": truth.get("name", a.truth), "generated": _now(), "threshold": th,
              "expected": len(expected), "true_positives": tp, "false_positives_on_clean_files": len(fp),
              "other_unmatched_findings": len(unmatched_other),
              "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
              "missed": misses, "false_positives": [{"file": f["file"], "line": f["line"], "title": f.get("title")} for f in fp]}
    _dump(result, a.out)
    print(f"precision {result['precision']} · recall {result['recall']} · F1 {result['f1']}", file=sys.stderr)


# ---------------------------------------------------------------- freshness
_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def _parse_date(s):
    if not s:
        return None
    try:
        return _dt.date.fromisoformat(str(s)[:10])
    except ValueError:
        return None


def _age_pt(days):
    if days is None:
        return "data desconhecida"
    if days < 1:
        return "hoje"
    if days < 2:
        return "há 1 dia"
    if days < 31:
        return f"há {days} dias"
    months = round(days / 30.44)
    if months < 12:
        return "há 1 mês" if months == 1 else f"há {months} meses"
    years, rem = divmod(months, 12)
    y = "1 ano" if years == 1 else f"{years} anos"
    return f"há {y}" + (f" e {rem} {'mês' if rem == 1 else 'meses'}" if rem else "")


def cadence(dates, today):
    """Classify update frequency from release dates (any order)."""
    ds = sorted(d for d in dates if d)
    last12 = sum(1 for d in ds if (today - d).days <= 365)
    gaps = [(b - a).days for a, b in zip(ds, ds[1:])]
    recent = gaps[-6:]
    median = sorted(recent)[len(recent) // 2] if recent else None
    if median is None:
        label = "sem histórico suficiente"
    elif median <= 14:
        label = "muito frequente (semanal)"
    elif median <= 45:
        label = "frequente (mensal)"
    elif median <= 120:
        label = "regular (trimestral)"
    elif median <= 400:
        label = "anual"
    else:
        label = f"rara (a cada ~{round(median / 365, 1)} anos)"
    since_last = (today - ds[-1]).days if ds else None
    stalled = bool(median and since_last and since_last > 3 * median and since_last > 365)
    return {"releases_last_12_months": last12, "median_interval_days": median, "cadence": label,
            "maintenance": "parado / possivelmente abandonado" if stalled else "ativo" if ds else "desconhecido"}


def assess(item, today):
    """item: {id, name, kind, in_use, latest?, releases:[{version,date,draft?}]}"""
    rels = [r for r in item.get("releases", []) if r.get("version")]
    finals = [r for r in rels if not r.get("draft") and not r.get("prerelease")]
    dated = sorted(finals, key=lambda r: _parse_date(r.get("date")) or _dt.date.min, reverse=True)
    # "latest" is filled at run time from the official source; without it, assume the plugin is current.
    latest = item.get("latest") or item.get("in_use")
    latest_rel = next((r for r in finals if r["version"] == latest), None)
    latest_date = _parse_date((latest_rel or {}).get("date") or item.get("latest_date"))
    in_use = item.get("in_use")
    in_use_rel = next((r for r in rels if r["version"] == in_use), None)
    in_use_date = _parse_date((in_use_rel or {}).get("date"))
    behind_n = None
    if in_use_rel and latest_rel:
        behind_n = sum(1 for r in finals if (_parse_date(r.get("date")) or _dt.date.min) > (in_use_date or _dt.date.min))
    drafts = [r for r in rels if r.get("draft") or r.get("prerelease")]
    newest_draft = max(drafts, key=lambda r: _parse_date(r.get("date")) or _dt.date.min) if drafts else None
    if newest_draft and latest_date and (_parse_date(newest_draft.get("date")) or _dt.date.min) <= latest_date:
        newest_draft = None
    outdated = bool(latest and in_use and str(latest) != str(in_use) and in_use != "installed")
    days = (today - latest_date).days if latest_date else None
    out = {
        "id": item.get("id"), "name": item.get("name"), "kind": item.get("kind"),
        "in_use": in_use, "latest": latest, "outdated": outdated,
        "latest_released": latest_date.isoformat() if latest_date else None,
        "latest_age_days": days, "latest_age": _age_pt(days),
        "in_use_age": _age_pt((today - in_use_date).days) if in_use_date else None,
        "versions_behind": behind_n,
        "draft_available": newest_draft["version"] if newest_draft else None,
        "draft_date": newest_draft.get("date") if newest_draft else None,
        "source": item.get("source"),
    }
    out.update(cadence([_parse_date(r.get("date")) for r in finals], today))
    lv = _parse_date(item.get("last_verified"))
    out["verification_stale"] = lv is None or (today - lv).days > int(item.get("freshness_days", 30))
    return out


def cmd_freshness(a):
    data = _load(a.items, [])
    if isinstance(data, dict):
        days = data.get("freshness_days", 30)
        data = data.get("items", [])
        for it in data:
            it.setdefault("freshness_days", days)
    today = _parse_date(a.today) or _dt.date.today()
    res = [assess(it, today) for it in data]
    overrides = _load(a.overrides, {}) or {}
    for r in res:
        dec = overrides.get(r["id"])
        r["decision"] = None
        if dec and dec.get("version") == r["latest"]:
            r["decision"] = dec.get("decision")
        r["needs_approval"] = (r["outdated"] or bool(r["draft_available"])) and r["decision"] is None
    _dump(res, a.out)
    if a.markdown:
        rows = [r for r in res if r["outdated"] or r["draft_available"]]
        L = ["| Item | Em uso | Nova versão | Saiu | Versões atrás | Frequência | Lançamentos em 12 meses | Manutenção | Situação |", "|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            new = r["latest"] if r["outdated"] else f"{r['draft_available']} (rascunho)"
            when = r["latest_age"] if r["outdated"] else _age_pt((today - _parse_date(r["draft_date"])).days) if r["draft_date"] else "—"
            sit = "decisão: " + r["decision"] if r["decision"] else ("aguarda aprovação" if r["needs_approval"] else "—")
            behind = r["versions_behind"] if r["versions_behind"] is not None else "—"
            L.append(f"| {r['name']} | {r['in_use']} | {new} | {when} | {behind} | {r['cadence']} | {r['releases_last_12_months']} | {r['maintenance']} | {sit} |")
        _write(a.markdown, "\n".join(L) + "\n" if rows else "Nenhuma versão nova encontrada.\n")
    print(f"{sum(r['outdated'] for r in res)} outdated, {sum(bool(r['draft_available']) for r in res)} drafts, "
          f"{sum(r['needs_approval'] for r in res)} need approval, {sum(r['verification_stale'] for r in res)} stale checks", file=sys.stderr)


_STABLE = re.compile(r"^v?(\d+(?:\.\d+){0,3})(?:[.-](?:Final|RELEASE|GA))?$")
REGISTRY_URL = {
    "npm": "https://www.npmjs.com/package/{p}?activeTab=versions",
    "pypi": "https://pypi.org/project/{p}/#history",
    "maven": "https://central.sonatype.com/artifact/{p}",
    "nuget": "https://www.nuget.org/packages/{p}#versions-body-tab",
    "go": "https://pkg.go.dev/{p}?tab=versions",
    "cargo": "https://crates.io/crates/{p}/versions",
    "packagist": "https://packagist.org/packages/{p}",
    "rubygems": "https://rubygems.org/gems/{p}/versions",
    "pub": "https://pub.dev/packages/{p}/versions",
    "hex": "https://hex.pm/packages/{p}",
}
DEPSDEV_SYSTEM = {"npm": "NPM", "pypi": "PYPI", "maven": "MAVEN", "nuget": "NUGET", "go": "GO", "cargo": "CARGO"}


def _vtuple(v):
    m = _STABLE.match(str(v))
    return tuple(int(x) for x in m.group(1).split(".")) if m else ()


def parse_registry(eco, data, package=""):
    """Converte a resposta do registry em [(versão, data ISO, pré-release?)]."""
    out = []
    add = lambda v, d, pre=False: out.append((str(v), str(d or "")[:10], bool(pre) or not _STABLE.match(str(v))))
    if isinstance(data, dict) and isinstance(data.get("versions"), list) and data["versions"] and "versionKey" in data["versions"][0]:
        for v in data["versions"]:
            add(v["versionKey"].get("version"), v.get("publishedAt"))
        return out
    if eco == "npm":
        for v, ts in (data or {}).items():
            if v not in ("created", "modified"):
                add(v, ts)
    elif eco == "pypi":
        for v, files in (data.get("releases") or {}).items():
            ts = min((f.get("upload_time_iso_8601") or f.get("upload_time") or "" for f in files), default="")
            if ts:
                add(v, ts, all(f.get("yanked") for f in files))
    elif eco == "rubygems":
        for v in data or []:
            add(v.get("number"), v.get("created_at"), v.get("prerelease"))
    elif eco == "cargo":
        for v in data.get("versions") or []:
            add(v.get("num"), v.get("created_at"), v.get("yanked"))
    elif eco == "packagist":
        pk = data.get("packages") or {}
        for v in pk.get(package) or next(iter(pk.values()), []):
            add(str(v.get("version", "")).lstrip("v"), v.get("time"))
    elif eco == "nuget":
        for page in data.get("items") or []:
            for leaf in page.get("items") or []:
                ce = leaf.get("catalogEntry") or {}
                add(ce.get("version"), ce.get("published"), ce.get("listed") is False)
    elif eco == "pub":
        for v in data.get("versions") or []:
            add(v.get("version"), v.get("published"), v.get("retracted"))
    elif eco == "hex":
        for v in data.get("releases") or []:
            add(v.get("version"), v.get("inserted_at"))
    elif eco == "go":
        for v in data.get("Versions") or data.get("versions") or []:
            if isinstance(v, dict):
                add(v.get("Version") or v.get("version"), v.get("Time") or v.get("time"))
    elif eco == "maven":
        for d in (data.get("response") or {}).get("docs") or []:
            ts = d.get("timestamp")
            add(d.get("v"), _dt.datetime.fromtimestamp(ts / 1000, _dt.timezone.utc).isoformat() if ts else "")
    else:
        raise SystemExit(f"unknown ecosystem: {eco}")
    return out


def build_release_item(eco, package, data, in_use=None, major_only=False):
    rels = [{"version": v, "date": d, "prerelease": pre} for v, d, pre in parse_registry(eco, data, package) if v]
    rels.sort(key=lambda r: r["date"], reverse=True)
    stable = [r for r in rels if not r["prerelease"]]
    if major_only:
        seen, majors = set(), []
        for r in sorted(stable, key=lambda r: r["date"]):
            mj = r["version"].lstrip("v").split(".")[0]
            if mj not in seen:
                seen.add(mj)
                majors.append(r)
        stable_hist = sorted(majors, key=lambda r: r["date"], reverse=True)
    else:
        stable_hist = stable
    latest = max(stable, key=lambda r: _vtuple(r["version"])) if stable else None
    prefix = "npm" if eco == "npm" else eco
    item = {"id": f"{prefix}:{package}", "name": package, "kind": "dependency", "ecosystem": eco, "in_use": in_use,
            "latest": latest["version"] if latest else None, "latest_date": latest["date"] if latest else None,
            "releases": stable_hist[:40] + ([r for r in stable if r["version"] == in_use] if in_use else []),
            "source": REGISTRY_URL.get(eco, "https://deps.dev").format(p=package), "last_verified": _now()[:10]}
    seen = set()
    item["releases"] = [r for r in item["releases"] if not (r["version"] in seen or seen.add(r["version"]))]
    return item


def cmd_npm_releases(a):
    """Turn `npm view <pkg> time --json` output into a freshness item."""
    _dump(build_release_item("npm", a.package, _load(a.time_json, {}), a.in_use, a.major_only), a.out)


def cmd_releases(a):
    """Freshness item from any registry (npm, pypi, maven, nuget, go, cargo, packagist, rubygems, pub, hex) or deps.dev."""
    _dump(build_release_item(a.ecosystem, a.package, _load(a.json, {}), a.in_use, a.major_only), a.out)


def main(argv=None):
    p = argparse.ArgumentParser(prog="devsec_report.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("extract"); s.add_argument("inputs", nargs="+"); s.add_argument("--out", default="-")
    s.add_argument("--validation-out"); s.add_argument("--gaps-out", help="write the merged devsecapp-gaps block")
    s.add_argument("--coverage-out", help="write the devsecapp-coverage blocks")
    s.set_defaults(fn=cmd_extract)

    s = sub.add_parser("merge"); s.add_argument("--findings", required=True); s.add_argument("--validation")
    s.add_argument("--threshold", type=int, default=80); s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_merge)

    s = sub.add_parser("batches"); s.add_argument("--findings", required=True); s.add_argument("--out-dir", required=True)
    s.add_argument("--size", type=int, default=15); s.add_argument("--pending", action="store_true", help="only findings without a verdict")
    s.add_argument("--economy", action="store_true", help="no batch on opus"); s.set_defaults(fn=cmd_batches)

    s = sub.add_parser("baseline"); s.add_argument("--findings", required=True); s.add_argument("--dir", default=".devsecapp")
    s.add_argument("--update", action="store_true"); s.add_argument("--summary-out", default="-"); s.set_defaults(fn=cmd_baseline)

    s = sub.add_parser("score"); s.add_argument("--findings", required=True); s.add_argument("--dir")
    s.add_argument("--agents", help="comma-separated agents that ran; other dimensions show as not run")
    s.add_argument("--threshold", type=int, default=80); s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_score)

    s = sub.add_parser("sarif"); s.add_argument("--findings", required=True); s.add_argument("--threshold", type=int, default=80)
    s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_sarif)

    s = sub.add_parser("report"); s.add_argument("--findings", required=True); s.add_argument("--score")
    s.add_argument("--baseline-summary"); s.add_argument("--gaps", help="gaps.json (BaaS / Abuse / AI block)")
    s.add_argument("--coverage", help="coverage.json"); s.add_argument("--root", default=".", help="project root, to compare with its map")
    s.add_argument("--target", default="project")
    s.add_argument("--threshold", type=int, default=80); s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_report)

    s = sub.add_parser("eval"); s.add_argument("--findings", required=True); s.add_argument("--truth", required=True)
    s.add_argument("--threshold", type=int, default=80); s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_eval)

    s = sub.add_parser("freshness", help="age, cadence and approval status of newer versions")
    s.add_argument("--items", required=True, help="knowledge.json or a JSON list of items")
    s.add_argument("--overrides", help=".devsecapp/knowledge-overrides.json")
    s.add_argument("--today"); s.add_argument("--markdown"); s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_freshness)

    s = sub.add_parser("npm-releases", help="build a freshness item from `npm view <pkg> time --json`")
    s.add_argument("--time-json", required=True); s.add_argument("--package", required=True); s.add_argument("--in-use")
    s.add_argument("--major-only", action="store_true", help="cadence from major releases only")
    s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_npm_releases)

    s = sub.add_parser("releases", help="build a freshness item from a registry or deps.dev JSON response")
    s.add_argument("--ecosystem", required=True, choices=sorted(REGISTRY_URL)); s.add_argument("--json", required=True)
    s.add_argument("--package", required=True); s.add_argument("--in-use")
    s.add_argument("--major-only", action="store_true"); s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_releases)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
