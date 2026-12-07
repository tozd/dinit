SHELL = /usr/bin/env bash -o pipefail

.PHONY: build build-static test test-ci test-e2e test-e2e-ci lint lint-ci fmt fmt-ci upgrade clean release lint-docs lint-docs-ci audit encrypt decrypt sops

build:
	go build $(DINIT_BUILD_FLAGS) -trimpath -ldflags "-s -w" -o dinit gitlab.com/tozd/dinit/cmd/dinit

build-static:
	go build $(DINIT_BUILD_FLAGS) -trimpath -ldflags "-s -w -linkmode external -extldflags '-static'" -o dinit gitlab.com/tozd/dinit/cmd/dinit

test:
	gotestsum --format pkgname --packages ./... -- -race -timeout 10m -cover -covermode atomic

test-ci:
	gotestsum --format pkgname --packages ./... --junitfile tests.xml -- -race -timeout 10m -coverprofile=coverage.txt -covermode atomic
	gocover-cobertura < coverage.txt > coverage.xml
	go tool cover -html=coverage.txt -o coverage.html

# End-to-end tests run dinit in Docker containers.
test-e2e:
	docker build --tag dinit-e2e --build-arg DINIT_BUILD_FLAGS="-race -cover -covermode atomic" .
	DINIT_TEST_IMAGE=dinit-e2e gotestsum --format pkgname --packages ./internal/e2e/... -- -count 1 -timeout 10m

# TODO: Use go tool covdata percent to obtain total coverage instead of the workaround with go tool cover -func.
#       See: https://github.com/golang/go/issues/66506
test-e2e-ci:
	docker build --tag dinit-e2e --build-arg DINIT_BUILD_FLAGS="-race -cover -covermode atomic" .
	rm -rf coverage
	mkdir -p coverage
	DINIT_TEST_IMAGE=dinit-e2e DINIT_TEST_COVERDIR="$(CURDIR)/coverage" gotestsum --format pkgname --packages ./internal/e2e/... --junitfile tests-e2e.xml -- -count 1 -timeout 10m
	go tool covdata textfmt -i=coverage -o coverage.txt
	gocover-cobertura < coverage.txt > coverage.xml
	go tool cover -html=coverage.txt -o coverage.html
	go tool cover -func=coverage.txt

lint:
	golangci-lint run --output.text.colors --allow-parallel-runners --fix

lint-ci:
	golangci-lint run --output.text.path=stdout --output.code-climate.path=codeclimate.json

fmt:
	go mod tidy
	git ls-files --cached --modified --other --exclude-standard -z | grep -z -Z '.go$$' | xargs -0 gofumpt -w
	git ls-files --cached --modified --other --exclude-standard -z | grep -z -Z '.go$$' | xargs -0 goimports -w -local gitlab.com/tozd/dinit

fmt-ci: fmt
	git diff --exit-code --color=always

upgrade:
	go run github.com/icholy/gomajor@v0.15.0 get all
	go mod tidy

clean:
	rm -rf coverage.* codeclimate.json tests.xml tests-e2e.xml dinit coverage

release:
	npx --yes --package 'release-it@19.0.5' --package '@release-it/keep-a-changelog@7.0.0' -- release-it

lint-docs:
	npx --yes --package 'markdownlint-cli@~0.45.0' -- markdownlint --ignore-path .gitignore --ignore testdata/ --fix '**/*.md'

lint-docs-ci: lint-docs
	git diff --exit-code --color=always

audit:
	go list -json -deps ./... | nancy sleuth --skip-update-check

encrypt:
	gitlab-config sops --encrypt --mac-only-encrypted --in-place --encrypted-comment-regex sops:enc .gitlab-conf.yml

decrypt:
	SOPS_AGE_KEY_FILE=keys.txt gitlab-config sops --decrypt --in-place .gitlab-conf.yml

sops:
	SOPS_AGE_KEY_FILE=keys.txt gitlab-config sops .gitlab-conf.yml
