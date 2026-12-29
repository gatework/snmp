include standard.mk

CHECK_EXTRA := modverify catalog generator offline coverage fuzz
export MIB_INPUTS
export FUZZTIME
export GO

.PHONY: modverify catalog generator offline coverage fuzz verify-mib-sources
modverify:
	$(GO) mod verify
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
		$(GO) mod vendor -o "$$tmp" && $(GO) run tools/verify_vendor.go "$$tmp"

generator:
	$(GO) -C internal/cmd/mibgen mod tidy -diff
	$(GO) -C internal/cmd/mibgen mod verify
	$(GO) -C internal/cmd/mibgen vet ./...
	$(GO) -C internal/cmd/mibgen test -race -shuffle=on -count=1 ./...

catalog:
	$(GO) test -count=1 ./internal/mib ./internal/mibcompile ./internal/catalog ./internal/schema ./internal/indexcodec
ifneq ($(strip $(MIB_INPUTS)),)
	@$(MAKE) --no-print-directory verify-mib-sources
else
	@echo "MIB sources NOT VERIFIED in this job (MIB_INPUTS unset). Run make verify-mib-sources with the locked inputs."
endif

verify-mib-sources:
	@test -n "$$MIB_INPUTS" || { echo "MIB sources NOT VERIFIED: MIB_INPUTS is required" >&2; exit 1; }
	@inputs=$$(cd "$$MIB_INPUTS" && pwd) && \
		$(GO) -C internal/cmd/mibgen run . --check --mibs "$$inputs/snmp-mibs-4065" \
			--extra "$$inputs/snmp-mibs-extra-310" --extra "$$inputs/snmp-mibs-extra-vendors"
	$(GO) test -count=1 -run '^TestNetdisco(Inputs|RuntimeLibrary)$$' ./internal/mibcompile .

offline:
	sh tools/check.sh

coverage:
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
		GOFLAGS=-mod=vendor GOPROXY=off $(GO) test -count=1 -coverpkg=./... -coverprofile="$$tmp/coverage.out" ./... && \
		GOFLAGS=-mod=vendor GOPROXY=off $(GO) tool cover -func="$$tmp/coverage.out" >"$$tmp/functions" && \
		tail -n 1 "$$tmp/functions"

fuzz:
	sh tools/fuzz.sh
