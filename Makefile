PREFIX ?= /usr
DESTDIR ?=
SYSCONFDIR ?= /etc
PYTHON ?= /usr/bin/python3

LIB_DIR = $(DESTDIR)$(PREFIX)/lib/helix
BIN_DIR = $(DESTDIR)$(PREFIX)/bin
CONF_DIR = $(DESTDIR)$(SYSCONFDIR)/helix
USER_UNIT_DIR = $(DESTDIR)$(PREFIX)/lib/systemd/user
SYSTEM_UNIT_DIR = $(DESTDIR)$(PREFIX)/lib/systemd/system
SYSUSERS_DIR = $(DESTDIR)$(PREFIX)/lib/sysusers.d
TMPFILES_DIR = $(DESTDIR)$(PREFIX)/lib/tmpfiles.d

.PHONY: test compile install uninstall

test:
	PYTHONPATH=src $(PYTHON) -W error::ResourceWarning -m unittest discover -s tests -v

compile:
	$(PYTHON) -m compileall -q src/helix

install:
	install -d -m 0755 $(LIB_DIR)/helix $(BIN_DIR) $(CONF_DIR) \
		$(USER_UNIT_DIR) $(SYSTEM_UNIT_DIR) $(SYSUSERS_DIR) $(TMPFILES_DIR)
	cp -a src/helix/. $(LIB_DIR)/helix/
	find $(LIB_DIR)/helix -type d -name __pycache__ -exec rm -rf {} +
	$(PYTHON) -m compileall -q -d $(PREFIX)/lib/helix/helix $(LIB_DIR)/helix
	install -m 0755 bin/helixd $(BIN_DIR)/helixd
	install -m 0644 config/config.toml $(CONF_DIR)/config.toml
	install -m 0644 systemd/helix-user.service $(USER_UNIT_DIR)/helix.service
	install -m 0644 systemd/helix.service $(SYSTEM_UNIT_DIR)/helix.service
	install -m 0644 systemd/sysusers-helix.conf $(SYSUSERS_DIR)/helix.conf
	install -m 0644 systemd/tmpfiles-helix.conf $(TMPFILES_DIR)/helix.conf

uninstall:
	rm -rf $(LIB_DIR)
	rm -f $(BIN_DIR)/helixd
	rm -f $(USER_UNIT_DIR)/helix.service
	rm -f $(SYSTEM_UNIT_DIR)/helix.service
	rm -f $(SYSUSERS_DIR)/helix.conf
	rm -f $(TMPFILES_DIR)/helix.conf
	@echo "Note: $(CONF_DIR)/config.toml was preserved. Remove manually if desired."
