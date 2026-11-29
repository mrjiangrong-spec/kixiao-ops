.PHONY: check help

help:
	@echo "kixiao-ops available targets:"
	@echo "  make check   运行三域巡检（kixiao.cn / xuanpin / work）"

check:
	python src/automation/site_check.py
