#
# Commands
#

export GIT ?= git
export GO ?= go
export MKDIR_P ?= mkdir -p
export RM ?= rm -f
export SHA256SUM ?= shasum -a 256
export SHELLCHECK ?= shellcheck
export TAR ?= tar
export ZIP_Q ?= zip -q

#
# Variables
#

export GOFLAGS ?=

PLUGIN := secrets-oauthapp
REGISTRY ?= ghcr.io/openbao
TARGETS ?= darwin-amd64 darwin-arm64 windows-amd64 windows-386 linux-amd64 linux-386 linux-arm64 linux-arm freebsd-amd64 freebsd-386 freebsd-arm netbsd-amd64 netbsd-386 openbsd-amd64 openbsd-386 solaris-amd64

#
#
#

PLUGIN_DIST_NAME := openbao-plugin-$(PLUGIN)
PLUGIN_DIST_TARGETS := $(addprefix dist-bin-,$(TARGETS))
VERSION ?= $(shell $(GIT) describe --tags --always)

ARTIFACTS_DIR := artifacts
BIN_DIR := bin

#
# Targets
#

.PHONY: all
all: build

$(ARTIFACTS_DIR) $(BIN_DIR):
	$(MKDIR_P) $@

.PHONY: generate
generate:
	$(GO) generate ./...

.PHONY: build
build: generate $(BIN_DIR)
	$(GO) build $(GOFLAGS) -o $(BIN_DIR)/$(PLUGIN_DIST_NAME) ./cmd/openbao-plugin-secrets-oauthapp

.PHONY: check
check: generate
	scripts/check

.PHONY: test
test: generate
	scripts/test

.PHONY: dist
dist: $(PLUGIN_DIST_TARGETS)

.PHONY: clean
clean:
	$(RM) -r $(ARTIFACTS_DIR)/
	$(RM) -r $(BIN_DIR)/

.PHONY: $(PLUGIN_DIST_TARGETS)
$(PLUGIN_DIST_TARGETS): export CGO_ENABLED := 0
$(PLUGIN_DIST_TARGETS): export GOFLAGS += -a
$(PLUGIN_DIST_TARGETS): export GOOS = $(word 1,$(subst -, ,$*))
$(PLUGIN_DIST_TARGETS): export GOARCH = $(word 2,$(subst -, ,$*))
$(PLUGIN_DIST_TARGETS): export LDFLAGS += -extldflags "-static"
$(PLUGIN_DIST_TARGETS): dist-bin-%: $(ARTIFACTS_DIR)
	scripts/dist $(PLUGIN_DIST_NAME) $(VERSION)

.PHONY: image
image: Containerfile
	buildah manifest rm $(REGISTRY)/$(PLUGIN_DIST_NAME):$(VERSION) || true
	buildah manifest create $(REGISTRY)/$(PLUGIN_DIST_NAME):$(VERSION)
	# Need to use envsubst for $(PLUGIN) or the entry point doesn't
	# get substituted
	${foreach target,$(TARGETS),set -x; targetsuffix=""; case $(target) in windows*) targetsuffix=.exe;; esac; variant=""; case $(target) in *arm64) variant="/v8";; *arm) variant="/6";; *amd64) variant="/v1";; esac; cat $< | PLUGIN=$(PLUGIN) envsubst '$$PLUGIN' | buildah build -f - --platform $(subst -,/,$(target))$$variant --build-arg VERSION=$(VERSION) --build-arg TARGETSUFFIX=$$targetsuffix -t $(REGISTRY)/$(PLUGIN_DIST_NAME):$(VERSION)_$(target);}
	$(foreach target,$(TARGETS),buildah manifest add $(REGISTRY)/$(PLUGIN_DIST_NAME):$(VERSION) $(REGISTRY)/$(PLUGIN_DIST_NAME):$(VERSION)_$(target);)

.PHONY: push
push: image
	buildah manifest push --all $(REGISTRY)/$(PLUGIN_DIST_NAME):$(VERSION)
