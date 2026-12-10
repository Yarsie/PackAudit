from importlib.resources import files
import json
from urllib.parse import quote
from jsonschema import Draft202012Validator, Draft7Validator

def validate_report(report):
    schema = json.loads(files("packaudit").joinpath("schemas/report.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(report)

def location(path, line):
    return {"physicalLocation": {"artifactLocation": {"uri": quote(path, safe="/")},
            "region": {"startLine": max(1, line)}}}

def sarif(report):
    rules = sorted({e["rule_id"] for e in report["events"]})
    results = []
    for event in report["events"]:
        result = {"ruleId": event["rule_id"], "ruleIndex": rules.index(event["rule_id"]),
            "level": "warning" if event["certainty"] == "confirmed" else "note",
            "message": {"text": event["message"] + (": " + event["api"] if event["api"] else "")},
            "locations": [location(event["path"], event["line"])],
            "partialFingerprints": {"packaudit/v1": event["id"]},
            "properties": {"activation": event["activation"], "certainty": event["certainty"],
                "scope": event["scope"], "group": event["group"], "contour": event["contour"]}}
        if event["trace"]:
            result["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {**location(step["path"], step["line"]), "message": {"text": step["kind"]}},
                 "executionOrder": i + 1} for i, step in enumerate(event["trace"])]}]}]
        results.append(result)
    notifications = []
    for problem in report["issues"]:
        item = {"descriptor": {"id": problem["code"]}, "level": "warning", "message": {"text": problem["message"]}}
        if problem["path"]:
            item["locations"] = [location(problem["path"], problem["line"])]
        notifications.append(item)
    value = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "PackAudit", "version": report["tool"]["version"],
            "rules": [{"id": r, "shortDescription": {"text": r.replace("_", " ")}} for r in rules]}},
        "invocations": [{"executionSuccessful": report["coverage"]["complete"], "toolExecutionNotifications": notifications}],
        "results": results, "properties": {"artifact": report["artifact"], "decision": report["decision"],
            "coverage": report["coverage"], "semantic_sha256": report["semantic_sha256"]}}]}
    schema_path = files("packaudit").joinpath("schemas/sarif-2.1.0.schema.json")
    Draft7Validator(json.loads(schema_path.read_text(encoding="utf-8"))).validate(value)
    return value
