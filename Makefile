.PHONY: test lint cov corpus corpus-v2 corpus-check eval-val ml-data tfidf mdeberta mil-check
test:
	python -m pytest -q
cov:
	python -m pytest -q --cov=pifw --cov=eval --cov=train --cov-report=term-missing
lint:
	ruff check pifw tests eval train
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
