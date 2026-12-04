.PHONY: verify test demo train coverage ingest up down
verify:
	python scripts/verify.py
test:
	PYTHONPATH=ai-service python -m pytest ai-service/tests -q
train:
	PYTHONPATH=ai-service python -m ml.train
download-data:
	python scripts/download_data.py
coverage:
	PYTHONPATH=ai-service python -m simulation.coverage
ingest:
	cd ai-service && python -m rag.ingest
demo:
	cd ai-service && python -m simulation.demo
up:
	docker compose --profile demo up --build
down:
	docker compose down
