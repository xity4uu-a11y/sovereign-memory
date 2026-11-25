.PHONY: build test clippy ui-install ui-test ui-build validate-plugins check clean

build:
	cargo build --release -p sovereign-core

test:
	cargo test -p sovereign-core -- --nocapture

clippy:
	cargo clippy -p sovereign-core --all-targets -- -D warnings

validate-plugins:
	node scripts/validate-plugins.mjs

ui-install:
	cd ui && npm install

ui-test:
	cd ui && npm run typecheck && npm test

ui-build:
	cd ui && npm run build

check: test clippy validate-plugins ui-test ui-build

clean:
	cargo clean
	rm -rf dist ui/dist
