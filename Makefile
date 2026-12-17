CARGO ?= cargo
PREFIX ?= /usr
DESTDIR ?=

.PHONY: build release test check fmt install

build:
	$(CARGO) build --locked

release:
	$(CARGO) build --release --locked

test:
	$(CARGO) test --locked

check:
	$(CARGO) fmt --check
	$(CARGO) clippy --all-targets --locked -- -D warnings

fmt:
	$(CARGO) fmt

install: release
	install -Dm755 target/release/luwe-services $(DESTDIR)$(PREFIX)/bin/luwe-services
	install -Dm644 packaging/systemd/luwe-services.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/user/luwe-services.service
	install -Dm644 packaging/dbus/org.luwe.Services.service \
		$(DESTDIR)$(PREFIX)/share/dbus-1/services/org.luwe.Services.service
	install -Dm644 packaging/dbus/org.luwe.Services1.service \
		$(DESTDIR)$(PREFIX)/share/dbus-1/services/org.luwe.Services1.service
