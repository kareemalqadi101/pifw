.PHONY: test lint cov corpus corpus-v2 corpus-check eval-val ml-data tfidf mdeberta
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
# Step 3 (needs the ml + data extras; see README "Learned classifier")
ml-data:
	python -m train.data && python -m train.translate
tfidf:
	python -m train.baseline_tfidf train/configs/tfidf_r1.yaml
mdeberta:
	python -m train.train_classifier train/configs/mdeberta_r0.yaml && 	python -m train.mil_select models/mdeberta-r0/final --out data/processed/seg-v2/mil_r1.jsonl && 	python -m train.train_classifier train/configs/mdeberta_r1.yaml && 	python -m train.export_onnx models/mdeberta-r1/final
