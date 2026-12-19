import json
import csv
from pathlib import Path
from datetime import datetime, timezone


REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"

REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def export_json(results, summary, filename="scan_latest.json"):

    report = {
        "scan_date": datetime.now(timezone.utc).isoformat(),
        "environment": "LocalStack",
        "summary": summary,
        "findings": results
    }

    filepath = REPORTS_DIR / filename

    with open(filepath, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"[OK] JSON report: {filepath}")


def export_csv(results, filename="scan_latest.csv"):

    filepath = REPORTS_DIR / filename

    fieldnames = [
        "check_id",
        "service",
        "resource",
        "title",
        "severity",
        "status",
        "details"
    ]

    with open(filepath, "w", newline="", encoding="utf-8-sig") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
            extrasaction="ignore"
        )

        writer.writeheader()

        for result in results:

            row = result.copy()

            if isinstance(row.get("details"), (list, dict)):
                row["details"] = json.dumps(
                    row["details"],
                    ensure_ascii=False
                )

            writer.writerow(row)

    print(f"[OK] CSV report: {filepath}")