# Shortcuts. CI runs the same commands.
CHART := deploy/helm/culprit
PRICES := config/prices.example.toml

.PHONY: build check chart image e2e check-kernel

build: ## release binary, eBPF object included
	cargo build --release --locked

check: chart
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cargo test --workspace --locked
	shellcheck -S error e2e/*.sh e2e/*/*.sh

chart: ## must render, and must refuse to install without prices
	helm lint --strict $(CHART) --set-file config=$(PRICES)
	helm template t $(CHART) --set-file config=$(PRICES) --set clickhouse.secretName=ch,otlp.secretName=otel > /dev/null
	! helm template t $(CHART) > /dev/null 2>&1

image:
	docker build -t culprit:e2e .

e2e: image
	docker save culprit:e2e -o agent-image.tar
	docker run --rm --privileged --pid=host --cgroupns=host -v "$(CURDIR):/src" ubuntu:24.04 /src/e2e/all.sh

check-kernel: ## can this machine run the agent?
	@test -r /sys/kernel/btf/vmlinux && echo "BTF: yes" || { echo "BTF: no"; exit 1; }
	@test -f /sys/fs/cgroup/cgroup.controllers && echo "cgroup v2: yes" || { echo "cgroup v2: no"; exit 1; }
	@uname -r | awk -F. '{ ok = $$1 > 5 || ($$1 == 5 && $$2 >= 15); print "kernel " $$0 ": " (ok ? "yes" : "too old, needs 5.15"); exit !ok }'
