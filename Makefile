.PHONY: test test-quick lint cov corpus corpus-v2 corpus-check eval-val ml-data tfidf mdeberta mil-check step4 step4-test dashboard reproduce
test:
	python -m pytest -q
test-quick:
	python -m pytest -q -m "not slow"
cov:
	python -m pytest -q --cov=pifw --cov=eval --cov=train --cov-report=term-missing
lint:
	ruff check pifw tests eval train examples
corpus:
	python -m eval.data.validate && python -m eval.corpus
corpus-check:
	python -m eval.corpus --check && python -m eval.semguard --check
corpus-v2:
	python -m eval.semguard
# the test split is only evaluated explicitly: python -m eval.run_eval --split test --name <name>
eval-val:
	python -m eval.run_eval --split val --config rules
# Step 3 (needs the ml + data extras; see README "Learned classifier"). Final pipeline = v3h.
ml-data:  # NOTE: the mt_ar*.jsonl actually used were translated from seg-v2 before wiki-ar existed; re-running now gives
          # a slightly different MT sample. Their SHA-256 is recorded in docs/DATA.md.
	python -m train.data --out data/processed/seg-v2
	python -m train.translate --data data/processed/seg-v2
	python -m train.data --out data/processed/seg-v3
	python -c "import shutil; [shutil.copy(f'data/processed/seg-v2/{f}', 'data/processed/seg-v3/') for f in ('mt_ar.jsonl', 'mt_ar_dev.jsonl')]"
	python -m train.translate --data data/processed/seg-v3 --hard 3000
tfidf:
	python -m train.baseline_tfidf train/configs/tfidf_v3h_r0.yaml
mdeberta:  # round-1 MIL was measured and rejected (see experiments/2026-11-23-mdeberta-v3h-r0/ANALYSIS.md)
	python -m train.train_classifier train/configs/mdeberta_v3h_r0.yaml
	python -m train.export_onnx models/mdeberta-v3h-r0/final --data data/processed/seg-v3
mil-check:
	python -m train.mil_select models/mdeberta-v3h-r0/final --data data/processed/seg-v3 --out data/processed/seg-v3/mil_r1.jsonl
# Step 4: fit on val -> configs/*.json (val only). step4-test evaluates the FROZEN configs once (already done 2026-11-23).
step4:
	python -m eval.step4 features && python -m eval.step4 cv && python -m eval.step4 freeze
step4-test:
	for c in rules-default rules-calibrated legacy-mdeberta ml-only-mdeberta rules-mdeberta rules-tfidf; do python -m eval.run_eval --corpus eval/corpus/v2 --split test --config-file configs/$$c.json --name step4-test-$$c; done
	for c in rules-default rules-calibrated ml-only-mdeberta rules-mdeberta rules-tfidf; do python -m eval.external --config-file configs/$$c.json; done
	python -m eval.fpr_breakdown --split test configs/rules-default.json configs/ml-only-mdeberta.json configs/rules-mdeberta.json configs/rules-tfidf.json
	python -m eval.latency
# Step 7: precompute the static demo dashboard -> dashboard/index.html (needs the ml extra for rules-mdeberta)
dashboard:
	python -m eval.dashboard
# Step 8: regenerate every table/figure and compare with the committed results (needs data/raw + models, GPU)
reproduce:
	python -m eval.reproduce all
