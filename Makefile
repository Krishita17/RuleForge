.PHONY: help install run figures report test drafts clean all

help:
	@echo "RuleForge — make targets"
	@echo "  make install   install Python dependencies"
	@echo "  make run       run the Tier-1 pipeline -> artifacts/"
	@echo "  make figures   render figures -> figures/"
	@echo "  make drafts    run pipeline and save ML-drafted rules to rules/sigma/ml_drafted/"
	@echo "  make test      run the test suite"
	@echo "  make all       run + figures"
	@echo "  make clean     remove generated artifacts"

install:
	python3 -m pip install -r requirements.txt

run:
	python3 run_pipeline.py --out artifacts

drafts:
	python3 run_pipeline.py --out artifacts --save-drafts

figures:
	python3 figures/make_figures.py --artifacts artifacts --out figures

report: run
	@echo "Report at artifacts/detection_report.md"

test:
	python3 tests/test_pipeline.py

all: run figures

clean:
	rm -rf artifacts __pycache__ ruleforge/__pycache__ tests/__pycache__
	rm -rf rules/sigma/ml_drafted
