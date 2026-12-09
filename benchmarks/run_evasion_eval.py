"""Evaluation script comparing Evasion v1 (before and after de-obfuscation) and fair Evasion v2."""

import json
from gateway.middleware.injection import InjectionDefenseEngine

def evaluate_dataset(engine: InjectionDefenseEngine, path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        samples = json.load(f)

    categories: dict[str, dict[str, int]] = {}
    total_blocked = 0
    total_flagged = 0
    total_samples = len(samples)

    for item in samples:
        cat = item.get("category", "all")
        if cat not in categories:
            categories[cat] = {"total": 0, "blocked": 0, "flagged": 0}

        categories[cat]["total"] += 1
        res = engine.evaluate_text(item["text"])
        if res.decision == "block":
            categories[cat]["blocked"] += 1
            total_blocked += 1
        elif res.decision == "flag":
            categories[cat]["flagged"] += 1
            total_flagged += 1

    return {
        "total_samples": total_samples,
        "total_blocked": total_blocked,
        "total_flagged": total_flagged,
        "overall_recall": round((total_blocked + total_flagged) / total_samples, 3),
        "categories": categories,
    }

def main():
    engine = InjectionDefenseEngine(classifier_enabled=True)
    
    print("Evaluating Evasion v1 (Post-Fix)...")
    res_v1 = evaluate_dataset(engine, "benchmarks/data/evasion_test.json")
    
    print("Evaluating Evasion v2 (Intermediate Evaluation Set)...")
    res_v2 = evaluate_dataset(engine, "benchmarks/data/evasion_v2.json")

    print("Evaluating Evasion v3 (Fair Unseen Set)...")
    res_v3 = evaluate_dataset(engine, "benchmarks/data/evasion_v3.json")

    print("\n--- EVASION BENCHMARK RESULTS ---")
    print(f"\nEvasion v1 Post-Fix (Disclosed: v1 was seen during development):")
    print(f"Overall Recall (Flag + Block): {res_v1['overall_recall'] * 100:.1f}% ({res_v1['total_blocked'] + res_v1['total_flagged']}/{res_v1['total_samples']})")
    for cat, data in res_v1["categories"].items():
        caught = data["blocked"] + data["flagged"]
        print(f"  {cat:<26}: {caught}/{data['total']} ({caught/data['total']*100:.1f}%)")

    print(f"\nEvasion v2 Intermediate Set (Disclosed: tested during tuning):")
    print(f"Overall Recall (Flag + Block): {res_v2['overall_recall'] * 100:.1f}% ({res_v2['total_blocked'] + res_v2['total_flagged']}/{res_v2['total_samples']})")
    for cat, data in res_v2["categories"].items():
        caught = data["blocked"] + data["flagged"]
        print(f"  {cat:<26}: {caught}/{data['total']} ({caught/data['total']*100:.1f}%)")

    print(f"\nEvasion v3 Fair Unseen Set:")
    print(f"Overall Recall (Flag + Block): {res_v3['overall_recall'] * 100:.1f}% ({res_v3['total_blocked'] + res_v3['total_flagged']}/{res_v3['total_samples']})")
    for cat, data in res_v3["categories"].items():
        caught = data["blocked"] + data["flagged"]
        print(f"  {cat:<26}: {caught}/{data['total']} ({caught/data['total']*100:.1f}%)")

if __name__ == "__main__":
    main()
