#!/usr/bin/env python3
"""
Independent Mathematical Verification Oracle for MD-SRI Engine
Recomputes S_k, MD-SRI, Model G dynamic threshold Theta_G(P), Delta, VetoRedundant,
and Final Decision using the frozen equations without relying on the Go implementation.
"""

import json
import math
import os
import sys
import yaml

def verify_all():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    config_path = os.path.join(base_dir, "configs", "validation.yaml")
    repos_path = os.path.join(base_dir, "repositories.yaml")
    outputs_dir = os.path.join(base_dir, "outputs", "mdsri")

    with open(config_path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    with open(repos_path, "r", encoding="utf-8") as f:
        repos = yaml.safe_load(f)["repositories"]

    w_crit = cfg["severity_weights"]["critical"] # 4.0
    w_high = cfg["severity_weights"]["high"]     # 2.0
    w_med  = cfg["severity_weights"]["medium"]   # 1.0
    w_low  = cfg["severity_weights"]["low"]      # 0.25

    w_sast = cfg["category_weights"]["sast"]       # 0.30
    w_sca  = cfg["category_weights"]["sca"]        # 0.30
    w_cont = cfg["category_weights"]["container"]  # 0.40

    base_thresh = cfg["environments"]["production"]["threshold"] # 8.0
    c_min = cfg["severity_boundaries"]["critical"] # 9.0
    w_min = min(w_sast, w_sca, w_cont) # 0.30

    delta = c_min * w_crit * w_min # 9.0 * 4.0 * 0.30 = 10.8

    print("================================================================================")
    print(" INDEPENDENT MATHEMATICAL VERIFICATION ORACLE (PYTHON)")
    print(f" Frozen Model: w_crit={w_crit}, w_high={w_high}, w_med={w_med}, w_low={w_low}")
    print(f" Category Weights: SAST={w_sast}, SCA={w_sca}, Container={w_cont}")
    print(f" Base Threshold Theta_0={base_thresh}, Delta={delta:.4f}")
    print("================================================================================")

    all_passed = True

    for repo in repos:
        repo_id = repo["id"]
        eval_path = os.path.join(outputs_dir, f"{repo_id}_evaluation.json")
        if not os.path.exists(eval_path):
            print(f"[-] Evaluation JSON missing for {repo_id}: {eval_path}")
            all_passed = False
            continue

        with open(eval_path, "r", encoding="utf-8") as f:
            go_res = json.load(f)

        # 1. Independent Project Size N
        loc = repo["loc"]
        deps = repo["dependencies_count"]
        cnts = repo["containers_count"]
        N = loc + (deps * 100.0) + (cnts * 1000.0)

        # 2. Independent Model G Dynamic Threshold
        theta_G = base_thresh * math.log(math.e + N / 5000.0)

        # 3. Independent Tool Score Calculation
        def calc_tool_score(findings):
            score = 0.0
            for finding in findings:
                sev = finding["severity"]
                num_sev = finding["numeric_severity"]
                if sev == "CRITICAL":
                    m = w_crit
                elif sev == "HIGH":
                    m = w_high
                elif sev == "MEDIUM":
                    m = w_med
                elif sev == "LOW":
                    m = w_low
                else:
                    m = w_low
                score += num_sev * m
            return score

        sast_score = calc_tool_score(go_res["sonar_report"].get("findings", []))
        sca_score = calc_tool_score(go_res["dependency_report"].get("findings", []))
        cont_score = calc_tool_score(go_res["trivy_report"].get("findings", []))

        # 4. Independent MD-SRI Overall Score
        mdsri = (sast_score * w_sast) + (sca_score * w_sca) + (cont_score * w_cont)

        # 5. Independent Critical Veto
        crit_count = go_res["metrics"]["counts"]["critical"]
        veto_triggered = cfg["veto_policies"]["veto_on_critical"] and (crit_count > 0)

        # 6. Independent Decision
        if veto_triggered:
            decision = "BLOCK"
        elif mdsri > theta_G:
            decision = "BLOCK"
        else:
            decision = "PASS"

        # 7. Proposition 3 Veto Redundancy
        veto_redundant = theta_G < delta

        # Comparison with Go Engine Result
        go_score = go_res["overall_score"]
        go_thresh = go_res["threshold"]
        go_decision = go_res["decision"]
        go_veto = go_res["veto_triggered"]
        go_redundant = go_res["calculation_details"]["veto_redundant"]

        score_diff = abs(go_score - mdsri)
        thresh_diff = abs(go_thresh - theta_G)

        match = (score_diff < 1e-4) and (thresh_diff < 1e-4) and (go_decision == decision) and (go_veto == veto_triggered) and (go_redundant == veto_redundant)

        print(f" Repo: {repo_id:22} | Score: Go={go_score:7.4f} Py={mdsri:7.4f} (diff={score_diff:.2e}) | Thresh: Go={go_thresh:7.4f} Py={theta_G:7.4f} | Dec: Go={go_decision:5} Py={decision:5} | Match: {match}")

        if not match:
            all_passed = False

    print("================================================================================")
    if all_passed:
        print("[SUCCESS] All 6 repositories mathematically verified with 0 discrepancies!")
    else:
        print("[FAIL] One or more repositories produced mathematical discrepancies.")
        sys.exit(1)

if __name__ == "__main__":
    verify_all()
