ANSIBLE_USER ?= wazuh
BOOTSTRAP    ?= 0
VAULT        ?= 0
INVENTORY    ?= inventory/hosts.yml
EXTRA_ARGS   ?=

EFFECTIVE_USER := $(if $(filter 1,$(BOOTSTRAP)),root,$(ANSIBLE_USER))
VAULT_FLAGS    := $(if $(filter 1,$(VAULT)),--ask-vault-pass,)
ANSIBLE_FLAGS  := -i $(INVENTORY) -u $(EFFECTIVE_USER) $(VAULT_FLAGS) $(EXTRA_ARGS)

.PHONY: help bootstrap bootstrap-user bootstrap-oidc firewall deploy check test secrets lint audit

help:
	@echo "Targets:"
	@echo "  make bootstrap       First-time full deployment connecting as root (BOOTSTRAP=1)"
	@echo "  make bootstrap-user  Create the $(ANSIBLE_USER) admin user and SSH keys as root"
	@echo "  make bootstrap-oidc  Run OIDC and Pocket ID bootstrap tasks (--tags oidc)"
	@echo "  make firewall        Update host firewall and container ingress rules (--tags firewall)"
	@echo "  make deploy          Run full site.yml as $(ANSIBLE_USER) (set VAULT=1 for Vault)"
	@echo "  make check           Dry-run site.yml with --check --diff"
	@echo "  make test            Run Python syntax, CI guards, regression tests, and Compose variants"
	@echo "  make secrets         Scan working tree and git history with Gitleaks"
	@echo "  make lint            Run make test and make secrets"
	@echo "  make audit           Run the published-port audit (--tags audit)"

bootstrap:
	@$(MAKE) deploy BOOTSTRAP=1 VAULT=$(VAULT) INVENTORY=$(INVENTORY) EXTRA_ARGS="$(EXTRA_ARGS)"

bootstrap-user:
	ansible-playbook site.yml -i $(INVENTORY) -u root $(VAULT_FLAGS) --tags user $(EXTRA_ARGS)

bootstrap-oidc:
	ansible-playbook site.yml $(ANSIBLE_FLAGS) --tags oidc

firewall:
	ansible-playbook site.yml $(ANSIBLE_FLAGS) --tags firewall

deploy:
	ansible-playbook site.yml $(ANSIBLE_FLAGS)

check:
	ansible-playbook site.yml $(ANSIBLE_FLAGS) --check --diff

test:
	python3 -m py_compile scripts/*.py
	python3 scripts/test-ci-guards.py
	python3 scripts/test-regressions.py
	python3 scripts/validate-compose-variants.py

secrets:
	gitleaks dir --config .gitleaks.toml --redact --no-banner .
	gitleaks git --config .gitleaks.toml --redact --no-banner .

lint: test secrets

audit:
	ansible-playbook site.yml $(ANSIBLE_FLAGS) --tags audit
