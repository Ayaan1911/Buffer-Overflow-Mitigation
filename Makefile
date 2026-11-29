CC := gcc
PYTHON := python3
.PHONY: doctor test build evaluate demo
doctor:
	$(PYTHON) -m bomlab doctor --cc $(CC)
test:
	$(PYTHON) -m unittest discover -s tests -v
build:
	$(PYTHON) -m bomlab build --cc $(CC)
evaluate:
	$(PYTHON) -m bomlab evaluate --cc $(CC)
demo: evaluate
