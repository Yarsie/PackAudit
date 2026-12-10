import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from packaudit.config import Config
from packaudit.isolation import apply_limits, deny_external_effects, peak_memory
from packaudit.engine import analyze_core, failed_report

def main():
    request = json.loads(sys.stdin.buffer.read(16 * 1024 * 1024))
    config = Config.from_dict(request["config"])
    try:
        mechanism = apply_limits(config)
    except OSError:
        report = failed_report(request["path"], config, "isolation_unavailable", "OS memory limit could not be applied; analysis was not started")
    else:
        deny_external_effects()
        try:
            report = analyze_core(request["path"], config, request.get("snapshot"), request.get("reference"))
        except (MemoryError, RecursionError, Exception) as exc:
            
            report = failed_report(request["path"], config, "analysis_error", f"Analysis did not complete ({type(exc).__name__})")
        report["telemetry"] = {"isolation": mechanism, "peak_memory_bytes": peak_memory()}
    sys.stdout.write(json.dumps(report, ensure_ascii=True, sort_keys=True, allow_nan=False))

if __name__ == "__main__":
    main()
