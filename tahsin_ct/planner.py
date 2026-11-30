"""Module 9: Migration Planner. Plan = ordered tasks; editable; validation tests can be re-run after changes."""
import copy, json
from .model import now

TEAM = {"library_limitation": "Platform / infrastructure", "unsupported_algorithm": "Platform / infrastructure", "test_failure": "Application owner + security engineering",
        "dependency_conflict": "Platform / infrastructure", "unverified_assumption": "Security architecture", "missing_evidence": "QA / test engineering",
        "shared_failure_point": "Application owner", "message_size": "Network engineering", "protocol_combination": "Security architecture"}
PRIORITY = {"library_limitation": 1, "unsupported_algorithm": 1, "dependency_conflict": 2, "test_failure": 2, "shared_failure_point": 3, "missing_evidence": 3, "unverified_assumption": 4, "message_size": 5, "protocol_combination": 6}
# Effort in person-days with explicit assumptions; these are planning assumptions set by Tahsin, not measurements. Users can edit.
EFFORT = {"library_limitation": (3, "one service; build and base image already under CI; no code changes beyond upgrade"), "unsupported_algorithm": (2, "algorithm available once library is upgraded"),
          "dependency_conflict": (2, "versions consolidated without API breaks"), "test_failure": (2, "root cause is configuration, not code"), "shared_failure_point": (3, "dependents can be staged"),
          "missing_evidence": (1, "test environment exists"), "unverified_assumption": (1, "owner reachable"), "message_size": (2, "network path testable in staging"), "protocol_combination": (0.5, "documentation / baseline change only")}

def build_plan(scenario, findings, scenario_ref):
    tasks = []
    for f in sorted(findings, key=lambda f: (PRIORITY.get(f.category, 9), f.id)):
        eff, assume = EFFORT.get(f.category, (1, "default"))
        t = {"id": f"T{len(tasks)+1:02d}", "title": f"{f.category}: {f.explanation[:90]}", "finding_ids": [f.id], "priority": PRIORITY.get(f.category, 9), "prerequisites": [], "depends_on": [],
             "team": TEAM.get(f.category, "Security architecture"), "team_is_suggestion": True, "effort_days": eff, "effort_assumptions": assume,
             "validation_criteria": f"Re-run listed tests; finding {f.id} must no longer be reproduced by an executed test" , "validation_tests": [], "status": "open"}
        tasks.append(t)
    lib = [t for t in tasks if t["title"].startswith(("library_limitation", "unsupported_algorithm"))]
    for t in tasks:
        if t["priority"] > 1 and lib: t["depends_on"] = [x["id"] for x in lib]; t["prerequisites"] = ["Library/runtime upgrade completed and verified (tasks %s)" % ",".join(x["id"] for x in lib)]
    # final gate task
    tasks.append({"id": f"T{len(tasks)+1:02d}", "title": "Cutover gate: full compatibility + benchmark re-run, then approval", "finding_ids": [], "priority": 9, "prerequisites": ["All earlier tasks closed"], "depends_on": [t["id"] for t in tasks],
                  "team": "Change advisory / system owner", "team_is_suggestion": True, "effort_days": 1, "effort_assumptions": "tests already automated", "validation_criteria": "All validation tests PASS in staging; no unresolved high findings", "validation_tests": [], "status": "open"})
    return {"scenario": scenario_ref, "created_at": now(), "version": 1, "tasks": tasks, "history": [],
            "rollback": {"steps": ["Keep the classical-only configuration (group list without hybrid/PQ groups) as the deployable fallback.", "Deploy the PQ change to one staging node, then a canary subset; revert by restoring the previous config/image tag.", "Revert trigger: any handshake failure or alert above the agreed threshold in the canary.", "Do not change production certificates and key exchange in the same step."], "note": "Template; owner must adapt to their environment."},
            "approvals": [{"gate": "Security architecture sign-off before staging rollout", "required": True, "approved_by": None, "approved_at": None},
                          {"gate": "System owner / change board approval before production", "required": True, "approved_by": None, "approved_at": None}],
            "total_effort_days": round(sum(t["effort_days"] for t in tasks), 1), "effort_disclaimer": "Estimates use the listed assumptions and are not measured; edit them."}

def modify(plan, task_id, **changes):
    p = copy.deepcopy(plan); t = next(x for x in p["tasks"] if x["id"] == task_id)
    for k, v in changes.items():
        if k not in t or k == "id": raise KeyError(f"cannot change {k}")
        p["history"].append({"at": now(), "task": task_id, "field": k, "old": t[k], "new": v}); t[k] = v
    p["version"] += 1; p["total_effort_days"] = round(sum(x["effort_days"] for x in p["tasks"]), 1); return p

def approve(plan, gate_index, who):
    p = copy.deepcopy(plan); g = p["approvals"][gate_index]
    if not who: raise ValueError("approver required")
    g["approved_by"] = who; g["approved_at"] = now(); p["history"].append({"at": now(), "approval": g["gate"], "by": who}); return p

def can_proceed(plan): return all(a["approved_by"] for a in plan["approvals"] if a["required"])

def rerun(plan, engine, task_id):
    """Re-run the task's validation_tests with the engine; record results in history. Status becomes 'validated' only if every test PASSed and at least one exists."""
    p = copy.deepcopy(plan); t = next(x for x in p["tasks"] if x["id"] == task_id); out = []
    for spec in t["validation_tests"]:
        r = getattr(engine, spec["method"])(**spec.get("kwargs", {})); out.append({"test_id": r.test_id, "status": r.status})
    ok = bool(out) and all(o["status"] == "PASS" for o in out)
    t["status"] = "validated" if ok else ("retest_failed" if out else "no_tests_defined")
    p["history"].append({"at": now(), "task": task_id, "rerun": out, "result": t["status"]}); p["version"] += 1; return p
