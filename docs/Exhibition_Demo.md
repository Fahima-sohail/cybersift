# CyberSift exhibition walkthrough

## Before visitors arrive

1. Start `streamlit run app.py` or open the verified Community Cloud URL.
2. Confirm the sidebar says **Demo traffic**, the model is ready, and the demo sample loads.
3. Leave the alert threshold at the saved default (about 0.505) for the first run.
4. Keep the priority queue, Inspect, Live Defence, and Report Card ready in separate tabs or browser views.

## Two-minute script

### 1. State the problem

“A security analyst receives too many network connections to inspect manually. CyberSift scores flow summaries and ranks the connections most worth reviewing. It supports analyst triage; it does not block traffic.”

### 2. Show the Threat Desk

Point to the number of flows scanned, alert count, review load, and the histogram threshold line. Explain that moving the threshold changes which flows are flagged, while the saved model scores stay the same. Show the top priority cards and say that each card is a real row from the labeled demo sample.

### 3. Explain one flow

Open **All flagged flows**, select a row, then open **Inspect a Flow**. Show the saved RF risk score and the leading feature differences from benign training traffic. Say: “This explanation is a feature-importance-weighted deviation, not SHAP and not a causal reason.”

### 4. Replay a scenario

Open **Live Defence** and let the animation autoplay. Point out how ordinary flows pass through the shield, flagged flows fall into quarantine, and missed attacks keep a red outline. Name the normal, mixed flood, normal, and mixed port-scan phases. State that this replays labeled sample rows; it does not send network traffic.

### 5. End with the honest evaluation

Open **Model Report Card**. On the random test split, the RF reached 99.65% F1 and 99.98% PR-AUC. Then show the separate Friday day-shift result: recall fell to 36.77%, and PortScan recall was about 0.20%. Conclude: “The model performs very well on a similar held-out split, but the day-shift test shows why this needs human review and evaluation on the traffic where it will be used.”

## Likely examiner questions

- **Why Random Forest?** It works with tabular numeric flow features and can learn nonlinear feature interactions. The forest combines 100 tree votes. The project also compares rules, Logistic Regression, and a Decision Tree.
- **Where does imputation happen?** The median imputer is the first step in the saved sklearn Pipeline; it is fitted on training rows only. Inference calls the same `prepare_features()` function as training.
- **How was the threshold selected?** The default maximizes F1 on validation probabilities. The test rows are reserved for final evaluation.
- **Why is Friday recall lower?** The Friday traffic distribution differs from the Monday–Thursday training distribution. Treat it as evidence of limited transfer, not a result to hide.
- **Is the explanation causal?** No. It ranks feature deviations using saved importances and benign medians/MADs; it is an approximation, not SHAP.
- **Would you block traffic automatically?** No. The project only prioritizes flows for human review and has not been validated as an automatic prevention system.

## Manual demonstration requirement

The Software Category rubric says every member should bring a laptop with the project running in parallel. Check the exact team count and presentation logistics with the instructor. Every member should practice the full input → preprocessing → model → threshold → explanation path and one small runtime modification.
