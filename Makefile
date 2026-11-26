.PHONY: test demo docker serve clean
test:
	PYTHONPATH=.:tests python3 -m unittest discover -s tests -v
demo:
	./scripts/demo.sh
serve:
	python3 -m driftguard serve
docker:
	docker build -t driftguard:latest .
clean:
	rm -rf .state .state-demo
