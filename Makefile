PY=.venv/bin/python
test:
	$(PY) -m pytest -q
lint:
	.venv/bin/ruff check soar tests
	.venv/bin/mypy --strict soar/common soar/ai
