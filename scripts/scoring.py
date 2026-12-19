def calculate_score(results):

    total = len(results)

    passed = sum(
        1 for r in results if r["status"] == "PASS"
    )

    failed = sum(
        1 for r in results if r["status"] == "FAIL"
    )

    errors = sum(
        1 for r in results if r["status"] == "ERROR"
    )

    critical = sum(
        1 for r in results
        if r["severity"] == "CRITICAL"
        and r["status"] == "FAIL"
    )

    high = sum(
        1 for r in results
        if r["severity"] == "HIGH"
        and r["status"] == "FAIL"
    )

    evaluated = passed + failed

    score = (
        round((passed / evaluated) * 100, 2)
        if evaluated > 0 else None
    )

    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "critical": critical,
        "high": high,
        "score": score
    }