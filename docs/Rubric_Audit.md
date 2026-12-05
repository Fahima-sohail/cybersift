# AI2002 Path A rubric audit

Audit basis: the supplied project statement and Software Category rubric, plus the current repository, saved models, reports, and test evidence. This is a project-readiness check; the evaluator assigns marks during the viva and demo.

| Rubric checkpoint | Current evidence | Status | Remaining action |
|---|---|---|---|
| 1. Problem definition (6) | README and project report identify a network-security analyst, flow input, attack-risk output, and triage decision. | Covered in project artifacts | Team must explain who uses the score and why human review remains necessary. |
| 2. Dataset and preprocessing (8) | CIC-IDS2017 source documented; loader/cleaner, 69-feature contract, duplicate removal before splitting, train/validation/test and day-shift splits implemented. | Implemented and documented | Ensure raw dataset source is cited in the final report/slides. |
| 3. Algorithm understanding (20) | Random Forest, parameters, input/output, baselines, feature explanation, and why it fits tabular flow data are documented. | Code present; viva-dependent | Every member must be able to explain tree votes, class weighting, median imputation, threshold selection, and limitations without reading slides. |
| 4. Model implementation (15) | Saved 100-tree RF Pipeline, shared `prepare_features()`, 69 saved features, `score_flows()` inference; outputs come from the artifact. | Implemented | Do not replace the saved model or preprocess differently for the demo. |
| 5. Model evaluation (12) | `reports/metrics.json`, comparison table, curves, confusion matrix, per-label detection, day-shift results, ablation, and error CSVs. | Implemented with interpretation | Present both the random test result and the much weaker Friday result; do not present only F1. |
| 6. Streamlit application (20) | CSV input, demo traffic, model scoring, risk results, explanation, validation, and saved report views are implemented. | Application implemented; Cloud not verified | **Manual:** deploy on Streamlit Community Cloud, verify it works from the deployed URL, and add that URL to the report/README/slides. Deployment is mandatory for full compliance. |
| 7. Testing and reliability (12) | 18 pytest cases; `reports/test_log.txt` and `reports/tables/test_cases.csv`; saved run reports all pass. | Evidence present | Re-run the evidence script after final changes and include both evidence files in the submission. |
| 8. Individual viva (10) | Cannot be established by repository files. | Team-dependent | Each member must trace one row through validation, feature ordering, imputation, forest score, threshold, and explanation. |
| 9. Live modification (10) | The project is runnable locally and code is organized into short modules. | Team-dependent | **Manual:** rehearse a safe runtime change (threshold or an explanation label), apply it live, and explain the effect. |
| 10. Report, code, and presentation (12) | Source tree, README, project report, and presentation deck are prepared. | Prepared; identifiers need completion | **Manual:** add group number, section, member names/roll numbers; check report/deck against final Cloud URL. |
| 11. Technical demonstration (10) | Threat Desk, Inspect a Flow, Live Monitor, and Model Report Card support the live workflow. | Demonstrable locally; Cloud status unknown | **Manual:** rehearse with the model and demo CSV present. Each member must bring a laptop with the project running in parallel, as the rubric states. |

## Mandatory deliverables from the project statement

| Deliverable | Repository status |
|---|---|
| Complete source code | Present, including `src/`, `scripts/`, tests, saved model, demo sample, and report evidence. |
| Project report | Added under `docs/Project_Report.md` and as an editable document when generated. |
| Live Path A Streamlit demonstration | Local app implemented. A working Community Cloud deployment and URL are still manual and unverified here. |
| Presentation slides | Added under `docs/` as an editable deck when generated. |
| Path A ML evaluation evidence | Present under `reports/`; Path B video requirement does not apply. |
| Single ZIP submitted to GCR | A draft archive is ready at `dist/CyberSift_AI2002_Submission_DRAFT.zip`; it excludes raw and processed data. The final archive is blocked until team details and the verified Cloud URL replace the placeholders, then one group member must upload it to GCR. |

## Submission blockers and manual checklist

1. Confirm the group has exactly 2–3 members; fill group number, section, names, and roll numbers in the report, slides, and submission cover sheet.
2. Deploy `app.py` to Streamlit Community Cloud from the GitHub repository. Use Python 3.13 and root `requirements.txt`; confirm the model, demo sample, and `reports/` are included. Open the public URL and score demo traffic before submission.
3. Add the verified app URL to all deliverables that contain the placeholder.
4. Re-run `python scripts/run_tests_with_evidence.py`; ensure all cases pass and package the current log and case table.
5. Rehearse the live app and viva. Every member should explain the model and make a small code/runtime change. Each member brings a laptop with the project running in parallel.
6. After filling all placeholders and confirming the Cloud URL, run `python scripts/package_submission.py` to create the final ZIP. It checks for unfinished fields and excludes raw/processed data, virtual environments, and temporary builds. Have one group member upload that single ZIP to GCR by the date in the statement.

The project statement lists the final project submission deadline as 6 December 2026 and presentations/demonstrations as 7–9 December 2026. Confirm the current GCR submission state with the group because it cannot be checked from this repository.

## App enhancement recommendation

The required user flow is present, so extra modeling complexity is not needed for rubric compliance. The main presentation risk is that the five tabs and the dense Threat Desk do not tell an examiner where to begin. A guided Exhibition Mode with a 2-minute walkthrough and a “guess the attack, then reveal the model score and label” challenge would make the existing real data and saved predictions easier to demonstrate. Keep it clearly labeled as a demo and do not use it to tune or retrain on test rows.
