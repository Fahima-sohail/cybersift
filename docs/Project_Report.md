# CyberSift – Filtering Network Noise, Finding Threats

**AI2002 Artificial Intelligence, Semester Project, Fall 2026**  
**Project path:** Path A, software-based machine learning  
**Group number:** [FILL IN]  
**Section:** [FILL IN]  
**Members:** [FILL IN 2–3 member names and roll numbers]  
**Live application:** [ADD STREAMLIT COMMUNITY CLOUD URL AFTER DEPLOYMENT]

## Abstract

CyberSift helps a network security analyst prioritize large collections of network-flow records. Its saved Random Forest pipeline scores each flow, flags scores above an adjustable threshold, ranks flagged flows, and shows an approximate explanation based on departures from benign training values. The project uses CIC-IDS2017 labeled flow CSVs, 69 cleaned numeric features, a median imputer fitted inside the training pipeline, and a binary target that distinguishes benign from attack traffic. On the held-out random test split, the Random Forest reached 99.65% F1 and 99.98% PR-AUC. A separate Monday–Thursday-to-Friday evaluation reached only 36.77% recall, which demonstrates a substantial day-shift limitation. CyberSift is a human-review aid; it does not block network traffic.

## 1. Problem, users, and objectives

Security operations analysts and network administrators receive more connection records than they can inspect one by one. They need a way to prioritize suspicious conversations for review while keeping false alarms visible. CyberSift addresses this triage task by reading flow summaries, ranking the highest-risk rows, and showing which measured values differ most from benign training traffic.

The project has four measurable objectives:

1. Accept a CIC-IDS2017-style CSV or the included demo sample and validate its required feature columns.
2. Produce a bounded attack risk score for each row and flag flows using an operator-selected threshold.
3. Present a ranked review queue and a short, understandable explanation for an individual flow.
4. Evaluate precision, recall, F1, PR-AUC, false-positive rate, per-attack recall, workload, and common error cases on saved evaluation splits.

The intended decision is which flows an analyst should review first. The model does not identify an attacker, infer intent, or take an automatic blocking action.

## 2. Dataset and target

CyberSift uses the labeled machine-learning flow CSVs from CIC-IDS2017, published by the Canadian Institute for Cybersecurity at the University of New Brunswick. The dataset records benign activity and several simulated attack families across five weekdays. The official source page provides the dataset description and access to the machine-learning CSV archive: [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).

The source files contain numeric flow measurements and an original `Label`. Measurements describe connection duration, packet and byte counts, packet timing, flags, ports, and related flow properties. The model target is derived as `is_attack = 0` when `Label` is `BENIGN` and `1` for every other label. The original label remains available for per-attack evaluation and explanation in the demo.

### Preprocessing

The loader reads weekday CSVs one at a time, stores numeric columns as float32, strips whitespace from column names, and adds the weekday from each filename. Cleaning normalizes malformed dash characters in labels, converts positive and negative infinity to missing values, removes exact duplicate rows before any split, and drops the duplicate `Fwd Header Length.1` column plus columns detected as constant. The resulting model feature contract is 69 ordered numeric columns.

Feature preparation uses the same `prepare_features()` function during training and inference. It strips column-name whitespace, checks for missing required features, restores the saved feature order, converts invalid numeric text to missing values, and replaces infinities with missing values. A `SimpleImputer(strategy="median")` is the first step of each sklearn pipeline, so its medians are learned from training rows only. The model does not impute using validation, test, or uploaded rows.

### Splits and leakage controls

Exact duplicate removal happens before split assignment. The random protocol first creates an 80/20 label-stratified train/test split. It then takes 15% of the train portion as label-stratified validation data. The saved main Random Forest is fitted on a stratified training subset capped at 500,000 rows. The validation split is used to compare tuning configurations and select the default probability threshold by F1. The random test split is reserved for final evaluation.

A separate day-shift protocol trains on Monday through Thursday and tests on Friday. These results are reported separately because weekday traffic composition differs. `random_state=42` is used for data sampling and model fitting where applicable.

## 3. Algorithm choice and model

The main classifier is a scikit-learn `RandomForestClassifier`. Each decision tree learns a sequence of feature-based splits; the forest combines the trees' attack votes into a score. A forest is appropriate for this tabular flow data because traffic signals can interact nonlinearly, and tree ensembles can represent such interactions without requiring feature scaling. `class_weight="balanced"` addresses the benign/attack class imbalance during fitting.

The saved main pipeline contains:

| Component | Setting | Purpose |
|---|---|---|
| Input features | 69 ordered numeric flow fields | Consistent training and inference inputs |
| Missing-value step | Median `SimpleImputer`, fit in the pipeline | Replace missing or infinite-derived values using training medians |
| Classifier | 100 trees, maximum depth 20, minimum leaf size 1 | Learn a bounded-complexity ensemble from sampled flows |
| Feature sampling | `max_features="sqrt"` | Give each tree a varied subset of candidate features at a split |
| Class handling | `class_weight="balanced"` | Increase the influence of the minority class during fitting |
| Reproducibility | `random_state=42`, `n_jobs=-1` | Make fitting reproducible and use available CPU cores |

The selected tree depth and leaf size come from validation tuning. The default alert threshold, approximately 0.5051, is the validation-probability threshold that maximized F1. The user can adjust it in the application to change the review-volume versus missed-attack trade-off; the application does not retrain the model.

Logistic Regression and a Decision Tree provide reference baselines. A fixed four-rule baseline provides a simple hand-written comparison. All model outputs in the app come from the saved pipeline or the saved rules; predictions are not hardcoded.

## 4. System architecture and workflow

```text
CIC-IDS2017 CSV or demo sample
        |
Column cleanup, duplicate removal, label normalization
        |
Shared prepare_features() and saved 69-feature order
        |
Training-fitted median imputer -> saved Random Forest
        |
Risk score -> selected alert threshold -> ranked flagged flows
        |
Analyst review, approximate feature explanation, CSV export
```

The Streamlit application provides five views: Threat Desk, Live Defence, Inspect, Report Card, and How it works. Threat Desk accepts the included labeled demo sample or a CSV upload capped at 200,000 rows, scores rows through `score_flows()`, and shows review KPIs, a risk histogram, a priority queue, flagged-flow table, targeted services, and data-quality warnings. When the input includes `Label`, the examiner may reveal ground truth for verification.

Inspect a Flow can reuse a row selected from the flagged-flow table or score an edited flow created from an actual demo preset. The explanation ranks features using Random Forest feature importance multiplied by a capped robust deviation from benign training medians, with median absolute deviation as the scale. This is an approximation for interpretation, not SHAP and not a causal explanation.

Live Defence animates 600 deterministic flows sampled from the labeled demo data across normal, mixed flood, normal, and mixed port-scan phases. It scores the rows with the saved pipeline; it does not create or transmit network traffic. Model Report Card reads saved evaluation outputs and never retrains.

## 5. Training and evaluation method

The training script fits Logistic Regression and Decision Tree baselines, tunes four Random Forest depth/leaf configurations on a stratified 150,000-row training subset, and fits the final Random Forest on a stratified 500,000-row subset. The final Random Forest uses 100 trees. A separate day-shift Random Forest is saved for Friday evaluation. Validation determines the saved main-model threshold. Evaluation scores the saved artifacts against untouched random test rows and Friday rows, then saves tables, figures, workload calculations, and false-positive/false-negative examples.

The project reports precision, recall, F1, ROC-AUC, PR-AUC, false-positive rate, confusion matrices, recall by original attack label, workload reduction, and example errors. PR-AUC and per-attack recall supplement F1 because the data are imbalanced and aggregate metrics can hide rare-label failures.

## 6. Results

### Random held-out test split

The test split contains 512,904 rows. The metrics below are loaded from `reports/metrics.json` and `reports/tables/model_comparison.csv`.

| Model | Precision | Recall | F1 | PR-AUC | False-positive rate |
|---|---:|---:|---:|---:|---:|
| Fixed rules | 0.7989 | 0.7083 | 0.7509 | 0.6143 | 0.0355 |
| Logistic Regression | 0.8381 | 0.9318 | 0.8825 | 0.9427 | 0.0358 |
| Decision Tree | 0.9894 | 0.9895 | 0.9895 | 0.9936 | 0.0021 |
| Random Forest | **0.9949** | **0.9981** | **0.9965** | **0.9998** | **0.0010** |

At the saved RF threshold, the confusion matrix is TN 427,291; FP 440; FN 160; TP 85,013. The model flags 85,453 of 512,904 flows (16.66%) and catches 99.81% of attacks in this random test split. Precision among flagged flows is 99.49%. These results apply to the test distribution and should not be presented as a guarantee for current network traffic.

### Detection by attack label

| Attack label | Test rows | RF recall | Interpretation |
|---|---:|---:|---|
| Bot | 391 | 84.40% | Lower than the other common labels |
| DDoS | 25,603 | 99.95% | Strong on this random split |
| DoS GoldenEye | 2,056 | 99.56% | Strong on this random split |
| DoS Hulk | 34,570 | 99.86% | Strong on this random split |
| DoS Slowhttptest | 1,046 | 99.43% | Strong on this random split |
| DoS slowloris | 1,075 | 99.44% | Strong on this random split |
| FTP-Patator | 1,187 | 100.00% | Strong on this random split |
| Heartbleed | 2 | 100.00% | Too rare for a reliable estimate |
| Infiltration | 7 | 71.43% | Too rare for a reliable estimate |
| PortScan | 18,164 | 99.98% | Strong on this random split |
| SSH-Patator | 644 | 99.38% | Strong on this random split |
| Web Attack - Brute Force | 294 | 98.98% | Limited support |
| Web Attack - Sql Injection | 4 | 0.00% | Too rare for a reliable estimate |
| Web Attack - XSS | 130 | 98.46% | Small support |

The evaluation marks attack labels with fewer than 100 test rows as too rare. Very high recall on two Heartbleed rows does not establish reliable detection of that attack family.

### Day-shift evaluation

When the separate model trains on Monday–Thursday and evaluates on 615,881 Friday flows, it reaches 99.81% precision, 36.77% recall, 53.74% F1, and 74.13% PR-AUC at threshold 0.5. Recall is 63.27% for DDoS, 0.20% for PortScan, and 0% for Bot. The result warns that the model can miss traffic patterns that differ by day, even when random-split results look strong.

### Workload, ablation, and errors

On the random test split, the main RF threshold sends 16.66% of flows for review while catching 99.81% of labeled attacks. Precision among the top 1,000 and top 10,000 highest-risk flows is 100% in the saved evaluation. An ablation trained on the same 300,000-row sample reports F1 of 0.9960 with Destination Port and 0.9948 without it.

The RF has 440 false positives and 160 false negatives on the random test split. False negatives include 61 Bot and 48 DoS Hulk flows, followed by 12 DDoS flows. The saved error-analysis CSVs contain 20 false-negative and 20 false-positive examples with their original labels, scores, and five largest deviations from benign training values. These examples make the failure modes reviewable rather than hiding them behind one score.

## 7. Testing and reliability evidence

The saved pytest run reports 18 passing tests. It checks the saved artifact's 69-feature contract, representative benign and per-label attack rows, finite scores in [0, 1], empty and missing-column errors, non-numeric and all-NaN input, infinity repair, unknown columns, reordered/spaced column names, zero/negative/large values, threshold endpoints, deterministic repeat scoring, and single-row versus batch consistency. The evidence files are `reports/test_log.txt` and `reports/tables/test_cases.csv`.

The demo test samples 20 rows per attack label; if a label has fewer than 20 unique demo rows, rows are repeated. Its per-label test rates are demonstrations on this small selected sample, not fresh independent estimates. In the saved run DDoS and PortScan each had 100% detection; the rare-label rates are not reliable estimates.

## 8. Limitations and responsible use

- CIC-IDS2017 is 2017 laboratory data with simulated attacks. Its traffic does not represent every current organization or attack.
- The dataset has known labeling problems, and some classes contain very few rows.
- The Friday day-shift result is weak, especially for PortScan and Bot. Operators should not assume random-split performance transfers to new environments.
- The app uses flow summaries rather than packet payloads. It cannot inspect message content or confirm attacker intent.
- The explanation is a feature-importance-weighted deviation heuristic. It does not show a causal reason or a SHAP value.
- Forest vote scores are useful for ranking and thresholding in this project, but the project does not claim to calibrate them as real-world probabilities.
- This prototype supports human triage; it does not block connections or replace a production intrusion-detection workflow.
- Traffic changes over time. Any operational use would require monitoring, representative evaluation, and a governed retraining process.

## 9. Conclusion

CyberSift implements an end-to-end Path A machine-learning workflow: labeled flow input, duplicate-safe splitting, shared feature preparation, train-only imputation, a saved Random Forest, Streamlit inference, explanations, representative tests, and held-out evaluation. The random test results show that the model can sharply prioritize this dataset's flows. The Friday evaluation shows why analysts still need human review and ongoing validation before applying such a model to unfamiliar traffic.

## References

1. Canadian Institute for Cybersecurity, University of New Brunswick, [CIC-IDS2017 dataset page](https://www.unb.ca/cic/datasets/ids-2017.html). Includes the dataset description, weekday attack schedule, and links to labeled flow CSVs.
2. I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018. Dataset paper cited by the CIC-IDS2017 source page.
3. Project implementation and saved results: `src/cybersift/`, `scripts/`, `models/cybersift_rf.joblib`, `reports/metrics.json`, and `reports/tables/`.

## Submission fields to complete

Before submitting, replace the group number, section, names and roll numbers, and live app URL on the cover. Confirm there are 2–3 team members. All members must review this report and be able to explain their contribution and the full input-to-prediction path.
