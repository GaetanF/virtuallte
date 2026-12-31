CC ?= gcc

TARGET := virtuallte

# The ctl_cmd.o rules below come before `all`: keep `make` building the daemon.
.DEFAULT_GOAL := all

SRC := \
	$(wildcard src/acm/*.c) \
	$(wildcard src/at/*.c) \
	$(wildcard src/apn_context/*.c) \
	$(wildcard src/common/*.c) \
	$(wildcard src/ep0/*.c) \
	$(wildcard src/ims_service/*.c) \
	$(wildcard src/mbim_frontend/*.c) \
	$(wildcard src/modem_state/*.c) \
	$(wildcard src/state_bridge/*.c) \
	$(wildcard src/uac/*.c) \
	$(wildcard src/ue_engine/*.c) \
	$(wildcard src/usb/*.c) \
	$(wildcard src/voice/*.c) \
	src/ctl/ctl_cmd.c \
	src/ctl/ctl_port.c \
	src/runtime/instance.c \
	src/runtime/ue_instance_config.c src/runtime/ue_plmn.c \
	src/runtime/ue_timers.c \
	src/core.c \
	src/main.c

SRC := $(sort $(SRC))

OBJ := $(SRC:.c=.o)

# CFLAGS/CPPFLAGS/LDFLAGS may be provided by the environment (e.g. Debian's
# dpkg-buildflags for hardening); the language standard, warnings and include
# path are always appended via override so the build stays correct.
CFLAGS  ?= -O2 -g
LDLIBS  ?= -pthread
override CPPFLAGS += -Isrc
override CFLAGS   += -std=gnu11 -Wall -Wextra

# Version reported by the control socket's hello: debian/changelog's. Only
# [0-9A-Za-z.+~:-] is accepted (it becomes a C string literal); anything
# else, or no changelog, leaves ctl_cmd.c's "unknown".
# (the sed script sits in a variable: its parentheses would end $(shell).)
VLTE_VERSION_SED := 1s/^[^(]*(\([0-9A-Za-z.+~:-]*\)).*/\1/p
VLTE_PKG_VERSION := $(shell sed -n '$(VLTE_VERSION_SED)' '$(CURDIR)/debian/changelog' 2>/dev/null)
VLTE_VERSION_DEF := $(if $(VLTE_PKG_VERSION),-DVLTE_VERSION='"$(VLTE_PKG_VERSION)"')
src/ctl/ctl_cmd.o: override CPPFLAGS += $(VLTE_VERSION_DEF)
src/ctl/ctl_cmd.o: $(wildcard $(CURDIR)/debian/changelog)

# Install layout (overridable; Debian's dh sets DESTDIR).
DESTDIR        ?=
prefix         ?= /usr
sbindir        ?= $(prefix)/sbin
bindir         ?= $(prefix)/bin
sysconfdir     ?= /etc
unitdir        ?= /lib/systemd/system
modprobedir    ?= $(sysconfdir)/modprobe.d
libexecdir     ?= $(prefix)/libexec
confdir        := $(sysconfdir)/virtuallte
sysusersdir    ?= $(prefix)/lib/sysusers.d
tmpfilesdir    ?= $(prefix)/lib/tmpfiles.d
# The vlte package: tools/vlte* add this directory to sys.path.
pythondir      ?= $(prefix)/lib/virtuallte/python

# Standalone unit tests (compiled+run by `make check`). ue_network_backend_test
# is intentionally excluded: it depends on headers that are not in the tree.
# IMS service sources plus the shared helpers they need outside src/ims_service.
IMS_SRC := $(wildcard src/ims_service/*.c) src/common/sms_address.c src/voice/voice_audio.c src/voice/usb_pcm.c

TESTS := ims_ip_test ue_plmn_test apn_context_test ue_rls_test mbim_ntb_test ue_nas_security_test ue_instance_config_test mbim_indications_test ue_nas_codec_test mbim_sms_store_test mbim_connect_test mbim_voice_test voice_audio_test ims_call_util_test ims_rpdata_test ims_sms_tracker_test ims_registration_test ims_media_test ue_radio_initial_test ims_shutdown_test ims_register_identity_test ims_sip_flow_test ims_call_flow_test ims_call_end_test ue_worker_test ue_autonomous_integration_test usb_worker_test pcap_writer_test usb_descriptors_test usb_dev_test usbip_engine_test usbip_server_test at_engine_test at_redact_test usb_pcm_test mbim_pin_test mbim_sim_identity_test mbim_subscriptions_test uac_port_test ims_aka_conformance_test log_test ims_clock_step_test
TESTS += mbim_core_queues_test instance_test ctl_port_test ctl_cmd_test mono_wait_test
TESTS += ue_ran_transport_test ue_engine_ran_test ue_mm_test ue_sm_test nas_dl_builder_test ue_forbidden_test ue_rrc_test
TESTS += ims_secagree_test ue_sm_backoff_test ue_qos_test ims_levels_test ims_rearm_test ims_regevent_test ims_regevent_corpus_test ims_regevent_nonnull_test ims_regsub_test
TESTS += fake_core_suci_test fake_core_nas_auth_test
TESTS += ue_usim_sqn_test usim_state_bridge_test
TESTS += ims_sip_tools_test ims_sip_recovery_test ims_cireg_test ims_regevent_flow_test
# The same scenarios with the UE and the P-CSCF on IPv6 (tests/sip_peer_v6.h).
IMS_V6_TESTS := ims_sip_flow_v6_test ims_call_flow_v6_test ims_call_end_v6_test ims_sip_recovery_v6_test
# And with the first P-CSCF on IPv6, the others on IPv4.
IMS_DUAL_TESTS := ims_call_end_dual_test ims_sip_recovery_dual_test
IPSEC_FAMILY_TESTS := ims_service_ipsec_v6_test ims_service_ipsec_dual_test
TESTS += $(IMS_V6_TESTS) $(IMS_DUAL_TESTS) ims_dual_stack_test
TESTS += esp_test_peer_test ims_service_ipsec_test $(IPSEC_FAMILY_TESTS) ims_ipsec_enable_test
TESTS += ipv4_frag_test ipv6_frag_test ue_up_frag_test
TESTS += ue_ip_addr_test ue_slaac_test ue_up_ipv6_test

# --- PJSIP detection -------------------------------------------------------
# The IMS SIP engine (src/ims_service/ims_sip_engine.c) is built on PJSIP, so
# anything that links the whole of src/ims_service/ needs it, found through
# pkg-config (libpjproject). When the package is absent the
# dependent tests SKIP -- they are never reported as passing -- and the product
# binary stops with an actionable message, since it cannot be built without its
# SIP engine.
# Which libpjproject: PJPROJECT_PREFIX (make or environment variable, the
# prefix tools/build-pjproject.sh takes) names one explicitly; else the tree's
# own, third_party/pjproject (tools/build-pjproject.sh's default: no Linux
# distribution ships libpjproject-dev), comes first when it is built for this
# build's target; else whatever pkg-config finds (PKG_CONFIG_PATH, Homebrew's
# on macOS).
# An install's target is in its library names (-lpj-<GNU triplet> in
# libpjproject.pc). The build's is DEB_HOST_GNU_TYPE under dpkg-buildpackage,
# else what $(CC) -dumpmachine reports, so a cross compiler is honoured. Two
# triplets match on the architecture (arm64 = aarch64, amd64 = x86_64) and the
# kernel (linux, darwin), not on the vendor or the OS version. A tree install
# built for another target (a copy from another machine) is left out, with one
# line saying so; one selected otherwise (PJPROJECT_PREFIX, PKG_CONFIG_PATH,
# the system's) stops the build: it could not link.
# (tests/makefile_pjproject_local_test.sh)
PKG_CONFIG ?= pkg-config
PJPROJECT_TARGET := $(or $(DEB_HOST_GNU_TYPE),$(shell $(CC) -dumpmachine 2>/dev/null))
vlte_pj_arch = $(if $(filter arm64 aarch64,$(1)),aarch64,$(if $(filter amd64 x86_64,$(1)),x86_64,$(1)))
vlte_pj_kernel = $(if $(findstring -linux,$(1)),linux,$(if $(findstring -darwin,$(1)),darwin,$(1)))
vlte_pj_key = $(call vlte_pj_arch,$(firstword $(subst -, ,$(1))))-$(call vlte_pj_kernel,$(1))
# Non-empty when the triplet $(1) is known and matches the build's target.
vlte_pj_matches = $(and $(1),$(PJPROJECT_TARGET),$(filter $(call vlte_pj_key,$(PJPROJECT_TARGET)),$(call vlte_pj_key,$(1))))
# The triplet in a .pc file's, or pkg-config --libs's, -lpj-<triplet>.
VLTE_PJ_TARGET_SED := s/.*-lpj-\([^ ]*\).*/\1/p
# The goals that compile or link something: `make clean` never stops here.
VLTE_PJ_ENFORCE := $(if $(MAKECMDGOALS),$(filter-out clean clean-test-logs,$(MAKECMDGOALS)),all)
PJPROJECT_LOCAL := $(CURDIR)/third_party/pjproject/lib/pkgconfig
ifneq ($(PJPROJECT_PREFIX),)
VLTE_PJ_PC_DIR := $(PJPROJECT_PREFIX)/lib/pkgconfig
ifeq ($(wildcard $(VLTE_PJ_PC_DIR)/libpjproject.pc),)
ifneq ($(VLTE_PJ_ENFORCE),)
$(error PJPROJECT_PREFIX=$(PJPROJECT_PREFIX) holds no lib/pkgconfig/libpjproject.pc (tools/build-pjproject.sh installs one with PJPROJECT_PREFIX set))
endif
endif
else ifneq ($(wildcard $(PJPROJECT_LOCAL)/libpjproject.pc),)
VLTE_PJ_TREE_TARGET := $(shell sed -n '$(VLTE_PJ_TARGET_SED)' '$(PJPROJECT_LOCAL)/libpjproject.pc' 2>/dev/null)
ifneq ($(call vlte_pj_matches,$(VLTE_PJ_TREE_TARGET)),)
VLTE_PJ_PC_DIR := $(PJPROJECT_LOCAL)
else ifeq ($(MAKELEVEL),0)
$(info make: third_party/pjproject left out: built for $(or $(VLTE_PJ_TREE_TARGET),an unrecorded target), not for this build's $(or $(PJPROJECT_TARGET),unknown target) ($(if $(DEB_HOST_GNU_TYPE),DEB_HOST_GNU_TYPE,$(CC) -dumpmachine)); PJPROJECT_PREFIX selects an install explicitly)
endif
endif
ifneq ($(VLTE_PJ_PC_DIR),)
export PKG_CONFIG_PATH := $(VLTE_PJ_PC_DIR)$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))
endif
# GNU make before 4.4 (3.81 on macOS, 4.3 on Ubuntu 24.04) does not hand
# the variables it exports to $(shell ...): every pkg-config call made from
# this Makefile carries the path itself (tests/makefile_pjproject_local_test.sh).
PKG_CONFIG_CMD := $(if $(PKG_CONFIG_PATH),PKG_CONFIG_PATH='$(PKG_CONFIG_PATH)' )$(PKG_CONFIG)
HAVE_PJSIP := $(shell $(PKG_CONFIG_CMD) --exists libpjproject 2>/dev/null && echo 1 || echo 0)
# The install pkg-config found must be built for this build's target; one
# that records no target, or a build target unknown, is not judged.
ifeq ($(HAVE_PJSIP),1)
VLTE_PJ_FOUND_TARGET := $(shell $(PKG_CONFIG_CMD) --libs libpjproject 2>/dev/null | sed -n '$(VLTE_PJ_TARGET_SED)')
ifneq ($(and $(VLTE_PJ_ENFORCE),$(VLTE_PJ_FOUND_TARGET),$(PJPROJECT_TARGET)),)
ifeq ($(call vlte_pj_matches,$(VLTE_PJ_FOUND_TARGET)),)
$(error the libpjproject selected ($(shell $(PKG_CONFIG_CMD) --variable=pcfiledir libpjproject 2>/dev/null)/libpjproject.pc, through $(if $(PJPROJECT_PREFIX),PJPROJECT_PREFIX,PKG_CONFIG_PATH or the system's pkg-config path)) is built for $(VLTE_PJ_FOUND_TARGET), but this build targets $(PJPROJECT_TARGET) ($(if $(DEB_HOST_GNU_TYPE),DEB_HOST_GNU_TYPE,$(CC) -dumpmachine)): name one built for $(PJPROJECT_TARGET) with PJPROJECT_PREFIX, or rebuild it with tools/build-pjproject.sh where $(PJPROJECT_TARGET) is native)
endif
endif
endif

# Tests whose sources pull in $(wildcard src/ims_service/*.c), and therefore
# PJSIP at both compile and link time.
PJSIP_TESTS := ims_shutdown_test ims_clock_step_test ims_sip_tools_test ims_sip_recovery_test ims_cireg_test ims_regevent_flow_test ims_register_identity_test ims_sip_flow_test ims_call_flow_test ims_call_end_test ims_media_test ims_aka_conformance_test \
	       ue_worker_test ue_autonomous_integration_test mbim_core_queues_test usim_state_bridge_test \
	       esp_test_peer_test ims_service_ipsec_test $(IPSEC_FAMILY_TESTS) ims_ipsec_enable_test $(IMS_V6_TESTS) $(IMS_DUAL_TESTS) ims_dual_stack_test

UNAME_S := $(shell uname -s)

ifeq ($(HAVE_PJSIP),1)
override CPPFLAGS += $(shell $(PKG_CONFIG_CMD) --cflags libpjproject)
ifeq ($(UNAME_S),Darwin)
# Homebrew's pjproject is static: once PJMEDIA is linked it needs its
# Libs.private (srtp, CoreAudio frameworks, OpenSSL). CoreFoundation (GUIDs)
# is not listed, and -lssl comes without the OpenSSL keg path: the libcrypto
# block below adds that keg's -L (the same keg, so one libcrypto).
override LDLIBS += $(shell $(PKG_CONFIG_CMD) --libs --static libpjproject) -framework CoreFoundation \
	-Wl,-no_warn_duplicate_libraries
else
# The static view of the .pc carries Libs.private (libm for fmod, librt,
# pthread, OpenSSL) that plain --libs omits; the static pjproject archives need
# them at link time.
override LDLIBS += $(shell $(PKG_CONFIG_CMD) --libs --static libpjproject)
endif
else
TESTS := $(filter-out $(PJSIP_TESTS),$(TESTS))
endif

# --- libcrypto (OpenSSL >= 3.0) detection -----------------------------------
# src/common/vlte_crypto.c, the only file that includes <openssl/...>, wraps
# OpenSSL's EVP for IMS IPsec (HMAC, AES-GCM/CBC). macOS: Homebrew's openssl
# keg, the one pjproject already links; Linux: libssl-dev.
HAVE_LIBCRYPTO := $(shell $(PKG_CONFIG_CMD) --exists 'libcrypto >= 3.0' 2>/dev/null && echo 1 || echo 0)
CRYPTO_TESTS := fake_core_sip_test vlte_crypto_test ims_ipsec_kdf_test ims_esp_test ims_ipsec_test ims_digest_test ue_usim_state_test usim_state_bridge_prod_test
# Tests listed above that link the crypto facade too: the engine tests
# through the USIM state module, the registration test through the IMS
# digest.
CRYPTO_ENGINE_TESTS := ue_engine_ran_test ue_mm_test ue_radio_initial_test ims_registration_test
TESTS += $(CRYPTO_TESTS)
ifeq ($(HAVE_LIBCRYPTO),1)
override CPPFLAGS += $(shell $(PKG_CONFIG_CMD) --cflags libcrypto)
override LDLIBS   += $(shell $(PKG_CONFIG_CMD) --libs libcrypto)
else
TESTS := $(filter-out $(CRYPTO_TESTS) $(CRYPTO_ENGINE_TESTS) $(PJSIP_TESTS),$(TESTS))
endif
# The IMS sources ($(wildcard src/ims_service/*.c)) call the crypto facade.
IMS_SRC += src/common/vlte_crypto.c
# The inner capture ([pcap] inner_path), written by the IMS worker.
IMS_SRC += src/common/pcap_writer.c

# libmbim's own parser on the SMS_SEND replies, where its development package
# is installed (not a build dependency).
HAVE_MBIM_GLIB := $(shell $(PKG_CONFIG_CMD) --exists mbim-glib 2>/dev/null && echo 1 || echo 0)
ifeq ($(HAVE_MBIM_GLIB),1)
TESTS += mbim_sms_send_libmbim_test mbim_sim_libmbim_test mbim_context_type_libmbim_test
endif

TEST_BINS := $(addprefix tests/,$(TESTS))

# Test-only seams (the engine clock's advance, ...) compile in the test
# binaries alone: each builds from sources, never from the daemon's objects,
# and the daemon's flags never carry this define.
$(TEST_BINS): override CPPFLAGS += -DVLTE_TEST_HOOKS

# Every test's log, the seed and the run conditions are kept under
# $(TEST_LOG_ROOT)/<run>/ and never deleted (`make clean-test-logs` is manual).
# TSAN labels the run: 1 when the build flags enable ThreadSanitizer.
TEST_LOG_ROOT ?= test-logs
TSAN := $(if $(findstring -fsanitize=thread,$(CFLAGS) $(LDFLAGS)),1,0)
RUN_TESTS = CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS)" TSAN=$(TSAN) tools/run-tests
# Runs a suite in the current run directory (VLTE_TEST_RUNDIR, set by
# `check`), or in a new one when the suite is made on its own.
RUN_IN = $(RUN_TESTS) --in "$${VLTE_TEST_RUNDIR:-$$($(RUN_TESTS) --init $(TEST_LOG_ROOT))}"

.PHONY: all clean clean-test-logs install check test check-tools check-daemon check-instances pjproject

# The pinned pjproject release (download, SHA-256 check, static build) into
# third_party/pjproject, where the next make finds it. Explicit, never a
# prerequisite of `all`: a plain make does not reach the network. Built with
# IPv6, which distributions' and Homebrew's packages leave out.
pjproject:
	tools/build-pjproject.sh

# Guard runs before $(TARGET) so a missing PJSIP reports the reason instead of
# a wall of "pjsip/pjsip_module.h: No such file" errors.
ifeq ($(HAVE_PJSIP),0)
.PHONY: require-pjsip
require-pjsip:
	@echo "make: *** pkg-config libpjproject not found." >&2
	@echo "      The IMS SIP engine (src/ims_service/ims_sip_engine.c) requires PJSIP;" >&2
	@echo "      run 'make pjproject' (pinned, checksum-verified), then make." >&2
	@exit 1
endif
ifeq ($(HAVE_LIBCRYPTO),0)
.PHONY: require-libcrypto
require-libcrypto:
	@echo "make: *** pkg-config 'libcrypto >= 3.0' not found." >&2
	@echo "      The crypto facade (src/common/vlte_crypto.c) requires OpenSSL >= 3.0;" >&2
	@echo "      Linux: apt install libssl-dev." >&2
	@echo "      macOS: brew install openssl (the same keg pjproject uses)." >&2
	@exit 1
endif
all: $(if $(filter 0,$(HAVE_PJSIP)),require-pjsip) $(if $(filter 0,$(HAVE_LIBCRYPTO)),require-libcrypto) $(TARGET) virtuallte-usim

$(TARGET): $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# Header dependencies: the daemon's objects list the headers they include
# (-MMD -MP, in src/**/*.d); the tests and tools, built straight from their
# sources, depend on every header of the tree (coarse, never stale).
%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

-include $(OBJ:.o=.d)

HDRS := $(wildcard src/*.h src/*/*.h tests/*.h)

install: $(TARGET) virtuallte-usim
	install -D -m 0755 $(TARGET) $(DESTDIR)$(sbindir)/virtuallte
	install -D -m 0755 virtuallte-usim $(DESTDIR)$(sbindir)/virtuallte-usim
	install -D -m 0644 packaging/virtuallte@.service \
		$(DESTDIR)$(unitdir)/virtuallte@.service
	install -D -m 0644 packaging/virtuallte-attach@.service \
		$(DESTDIR)$(unitdir)/virtuallte-attach@.service
	install -D -m 0644 packaging/virtuallte-gadget@.service \
		$(DESTDIR)$(unitdir)/virtuallte-gadget@.service
	install -D -m 0755 packaging/virtuallte-usb-setup \
		$(DESTDIR)$(libexecdir)/virtuallte/usb-setup
	# Shipped DISABLED: modprobe.d only loads *.conf, so the .example suffix
	# keeps the CDC-driver blacklist inert until the admin renames it.
	install -D -m 0644 packaging/virtuallte.blacklist.conf \
		$(DESTDIR)$(modprobedir)/virtuallte.conf.example
	install -d -m 0755 $(DESTDIR)$(confdir)
	install -D -m 0644 packaging/ue.conf.example \
		$(DESTDIR)$(confdir)/ue1.conf.example
	# Group of the control and audio sockets (virtuallte@.service Group=).
	install -D -m 0644 packaging/virtuallte.sysusers \
		$(DESTDIR)$(sysusersdir)/virtuallte.conf
	# Create it now on a live install; a staged one (DESTDIR, packages)
	# leaves that to the package or to `systemd-sysusers` on the target.
	$(if $(DESTDIR),,command -v systemd-sysusers >/dev/null && \
		systemd-sysusers $(sysusersdir)/virtuallte.conf || true)
	# The USIM registry and locks: their group, then their
	# directories (3770 root:virtuallte-usim). Live install: created now;
	# a staged one leaves them to the package or to systemd-sysusers and
	# systemd-tmpfiles --create on the target.
	install -D -m 0644 packaging/virtuallte-usim.sysusers \
		$(DESTDIR)$(sysusersdir)/virtuallte-usim.conf
	install -D -m 0644 packaging/virtuallte-usim.tmpfiles \
		$(DESTDIR)$(tmpfilesdir)/virtuallte-usim.conf
	$(if $(DESTDIR),,command -v systemd-sysusers >/dev/null && \
		systemd-sysusers $(sysusersdir)/virtuallte-usim.conf || true)
	$(if $(DESTDIR),,command -v systemd-tmpfiles >/dev/null && \
		systemd-tmpfiles --create $(tmpfilesdir)/virtuallte-usim.conf || true)
	# vlte and the legacy vlte-voice/vlte-audio (Debian: virtuallte-tools).
	install -d -m 0755 $(DESTDIR)$(bindir) $(DESTDIR)$(pythondir)/vlte
	install -m 0755 tools/vlte tools/vlte-voice tools/vlte-audio \
		$(DESTDIR)$(bindir)/
	install -m 0644 $(wildcard tools/python/vlte/*.py) \
		$(DESTDIR)$(pythondir)/vlte/

# `make check`/`test` (the latter is what Debian's dh_auto_test runs).
check test: $(TEST_BINS)
ifeq ($(HAVE_PJSIP),0)
	@for t in $(PJSIP_TESTS); do \
	  echo "SKIP $$t: pkg-config libpjproject not found"; \
	done
endif
ifeq ($(HAVE_LIBCRYPTO),0)
	@for t in $(CRYPTO_TESTS) $(CRYPTO_ENGINE_TESTS) $(if $(filter 1,$(HAVE_PJSIP)),$(PJSIP_TESTS)); do \
	  echo "SKIP $$t: pkg-config 'libcrypto >= 3.0' not found"; \
	done
endif
ifeq ($(HAVE_MBIM_GLIB),0)
	@echo "SKIP mbim_sms_send_libmbim_test: pkg-config mbim-glib not found"
	@echo "SKIP mbim_sim_libmbim_test: pkg-config mbim-glib not found"
	@echo "SKIP mbim_context_type_libmbim_test: pkg-config mbim-glib not found"
endif
	@rd=$$($(RUN_TESTS) --init $(TEST_LOG_ROOT)) || exit 1; export VLTE_TEST_RUNDIR=$$rd; rc=0; \
	$(RUN_TESTS) --in $$rd $(TEST_BINS) || rc=1; \
	$(if $(filter 1,$(HAVE_LIBCRYPTO)),if [ $$rc = 0 ]; then \
	  $(RUN_TESTS) --in $$rd --name vlte_crypto_first_init_race -- ./tests/vlte_crypto_test --first-init-race || rc=1; \
	fi; \
	)if [ $$rc = 0 ]; then \
	  $(MAKE) -k --no-print-directory check-tools check-daemon check-instances || rc=1; \
	else \
	  for s in check-tools check-daemon check-instances; do \
	    echo "not run: $$s (the unit tests failed)" | tee -a $$rd/NOT_RUN; \
	  done; \
	fi; \
	if [ $$rc = 0 ]; then echo "All tests passed"; else echo "FAILED: see $$rd"; fi; \
	exit $$rc

# Tests of the daemon binary itself (control socket collision). The
# daemon is built first wherever it can be (Linux with PJSIP); elsewhere
# this SKIPs with the reason.
ifeq ($(UNAME_S),Darwin)
check-daemon:
	@$(RUN_IN) --name ctl_daemon_test -- echo "SKIP tests/ctl_daemon_test.sh: the daemon does not build on $(UNAME_S) (needs <linux/usb/raw_gadget.h>)"
else ifeq ($(HAVE_PJSIP),0)
check-daemon:
	@$(RUN_IN) --name ctl_daemon_test -- echo "SKIP tests/ctl_daemon_test.sh: the daemon needs PJSIP (pkg-config libpjproject not found)"
else ifeq ($(HAVE_LIBCRYPTO),0)
check-daemon:
	@$(RUN_IN) --name ctl_daemon_test -- echo "SKIP tests/ctl_daemon_test.sh: the daemon needs OpenSSL (pkg-config 'libcrypto >= 3.0' not found)"
else
check-daemon: $(TARGET)
	@$(RUN_IN) --name ctl_daemon_test -- tests/ctl_daemon_test.sh ./$(TARGET)
endif

# Several real daemons driven by the vlte CLI (about 2 s), then four of them
# against one scripted gNB, each with its own RLS link identity (about 10 s).
ifeq ($(UNAME_S),Darwin)
check-instances:
	@$(RUN_IN) --name vlte_multi_instance_test -- echo "SKIP tests/vlte_multi_instance_test.sh: the daemon does not build on $(UNAME_S) (needs <linux/usb/raw_gadget.h>)"
	@$(RUN_IN) --name vlte_sti_instances_test -- echo "SKIP tests/vlte_sti_instances_test.sh: the daemon does not build on $(UNAME_S) (needs <linux/usb/raw_gadget.h>)"
	@$(RUN_IN) --name vlte_ip_type_test -- echo "SKIP tests/vlte_ip_type_test.sh: the daemon does not build on $(UNAME_S) (needs <linux/usb/raw_gadget.h>)"
else ifeq ($(HAVE_PJSIP),0)
check-instances:
	@$(RUN_IN) --name vlte_multi_instance_test -- echo "SKIP tests/vlte_multi_instance_test.sh: the daemon needs PJSIP (pkg-config libpjproject not found)"
	@$(RUN_IN) --name vlte_sti_instances_test -- echo "SKIP tests/vlte_sti_instances_test.sh: the daemon needs PJSIP (pkg-config libpjproject not found)"
	@$(RUN_IN) --name vlte_ip_type_test -- echo "SKIP tests/vlte_ip_type_test.sh: the daemon needs PJSIP (pkg-config libpjproject not found)"
else ifeq ($(HAVE_LIBCRYPTO),0)
check-instances:
	@$(RUN_IN) --name vlte_multi_instance_test -- echo "SKIP tests/vlte_multi_instance_test.sh: the daemon needs OpenSSL (pkg-config 'libcrypto >= 3.0' not found)"
	@$(RUN_IN) --name vlte_sti_instances_test -- echo "SKIP tests/vlte_sti_instances_test.sh: the daemon needs OpenSSL (pkg-config 'libcrypto >= 3.0' not found)"
	@$(RUN_IN) --name vlte_ip_type_test -- echo "SKIP tests/vlte_ip_type_test.sh: the daemon needs OpenSSL (pkg-config 'libcrypto >= 3.0' not found)"
else
check-instances: $(TARGET) tests/virtuallte-test tests/virtuallte-usim-test tools/bench/fake_core
	@$(RUN_IN) --name vlte_multi_instance_test -- tests/vlte_multi_instance_test.sh ./$(TARGET)
	@$(RUN_IN) --name vlte_sti_instances_test -- tests/vlte_sti_instances_test.sh tests/virtuallte-test tests/virtuallte-usim-test tools/bench/fake_core
	@$(RUN_IN) --name vlte_ip_type_test -- tests/vlte_ip_type_test.sh tests/virtuallte-test tests/virtuallte-usim-test tools/bench/fake_core
endif

# tests/virtuallte-test: the daemon with the USIM path seam (VLTE_USIM_TEST_ROOT,
# src/main.c), for tests/vlte_sti_instances_test.sh and vlte_ip_type_test.sh:
# daemons registered on USIM states the user provisions in a scratch tree. Every
# source takes -DUSIM_STATE_TESTING (struct usim_paths changes with it), so
# it builds from the sources, never from the daemon's objects; it is never
# installed, and the daemon is checked not to carry the seam (below).
tests/virtuallte-test: $(SRC) $(HDRS) $(wildcard $(CURDIR)/debian/changelog)
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(VLTE_VERSION_DEF) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC) $(LDLIBS)

# The daemon carries no test seam (VLTE_TEST_HOOKS, the USIM paths): checked
# on its symbols and strings where it builds, once it is built, against the
# test build that must carry the USIM one; the script SKIPs on Darwin.
NO_SEAMS_TEST := tests/no_offset_in_production_symbols_test.sh
ifeq ($(UNAME_S),Darwin)
NO_SEAMS_CMD = $(NO_SEAMS_TEST) ./$(TARGET)
else ifeq ($(HAVE_PJSIP),0)
NO_SEAMS_CMD = echo "SKIP $(NO_SEAMS_TEST): the daemon needs PJSIP (pkg-config libpjproject not found)"
else
check-tools: $(TARGET) tests/virtuallte-test
NO_SEAMS_CMD = $(NO_SEAMS_TEST) ./$(TARGET) tests/virtuallte-test
endif

# The SIP timer override is a test seam too: checked on the daemon's object
# of the SIP engine, which builds on every platform with PJSIP.
SIP_SEAM_TEST := tests/no_sip_timer_seam_in_production_test.sh
ifeq ($(HAVE_PJSIP)$(HAVE_LIBCRYPTO),11)
check-tools: src/ims_service/ims_sip_engine.o tests/ims_sip_tools_test \
             src/ims_service/ims_registration.o tests/ims_sip_recovery_test \
             src/ims_service/ims_call.o src/ims_service/ims_service_voice.o \
             tests/ims_call_end_test src/ims_service/ims_service.o \
             src/ims_service/ims_levels.o
SIP_SEAM_CMD = $(SIP_SEAM_TEST) src/ims_service/ims_sip_engine.o tests/ims_sip_tools_test \
               src/ims_service/ims_registration.o tests/ims_sip_recovery_test \
               src/ims_service/ims_call.o src/ims_service/ims_service_voice.o \
               tests/ims_call_end_test src/ims_service/ims_service.o \
               src/ims_service/ims_levels.o tests/ims_sip_recovery_test
else
SIP_SEAM_CMD = echo "SKIP $(SIP_SEAM_TEST): the SIP engine needs PJSIP and OpenSSL"
endif

# The IPsec test seams: on the daemon's objects of the service's IPsec side,
# and on the production-build test of ipsec = required.
IPSEC_SEAM_TEST := tests/no_ipsec_seam_in_production_test.sh
ifeq ($(HAVE_PJSIP)$(HAVE_LIBCRYPTO),11)
check-tools: src/ims_service/ims_service_ipsec.o src/ims_service/ims_ipsec.o \
             src/ims_service/ims_service.o tests/ims_service_ipsec_test \
             tests/ims_ipsec_enable_test
IPSEC_SEAM_CMD = $(IPSEC_SEAM_TEST) tests/ims_service_ipsec_test \
                 src/ims_service/ims_service_ipsec.o src/ims_service/ims_ipsec.o \
                 src/ims_service/ims_service.o tests/ims_ipsec_enable_test
else
IPSEC_SEAM_CMD = echo "SKIP $(IPSEC_SEAM_TEST): the IMS service needs PJSIP and OpenSSL"
endif

# Golden tests of the Python tools (tools/vlte, vlte-voice, vlte-audio).
PYTHON3 ?= python3
# tests/tools/test_fake_core_cmds.py drives the bench's fake core, which
# needs libcrypto (without it, those tests SKIP).
ifeq ($(HAVE_LIBCRYPTO),1)
check-tools: tools/bench/fake_core tests/virtuallte-usim-test virtuallte-usim
endif
check-tools:
	@rd=$${VLTE_TEST_RUNDIR:-$$($(RUN_TESTS) --init $(TEST_LOG_ROOT))} || exit 1; \
	export VLTE_TEST_RUNDIR=$$rd; rc=0; \
	$(RUN_IN) --name no_offset_in_production_symbols_test -- $(NO_SEAMS_CMD) || rc=1; \
	$(RUN_IN) --name no_sip_timer_seam_in_production_test -- $(SIP_SEAM_CMD) || rc=1; \
	$(RUN_IN) --name no_ipsec_seam_in_production_test -- $(IPSEC_SEAM_CMD) || rc=1; \
	$(RUN_IN) --name makefile_pjproject_local_test -- tests/makefile_pjproject_local_test.sh Makefile || rc=1; \
	$(RUN_IN) --name no_reg_await_literal_test -- tests/no_reg_await_literal_test.sh src || rc=1; \
	if command -v $(PYTHON3) >/dev/null 2>&1; then \
	  $(RUN_IN) --name check-tools -- $(PYTHON3) -m unittest discover -s tests/tools || rc=1; \
	else \
	  echo "SKIP tests/tools: $(PYTHON3) not found"; \
	fi; \
	exit $$rc

tests/mono_wait_test: tests/mono_wait_test.c src/common/mono_wait.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/mono_wait_test.c $(LDLIBS)

tests/instance_test: tests/instance_test.c src/runtime/instance.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ctl_port_test: tests/ctl_port_test.c src/ctl/ctl_port.c src/ctl/ctl_port.h src/common/log.c src/common/vlte_crypto.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) -pthread $(LDLIBS)

# ctl_cmd_test defines the ctl_port functions itself (fake transport) and
# log_write (it captures the WARN lines): src/common/log.c is not linked.
tests/ctl_cmd_test: tests/ctl_cmd_test.c tests/open_spy.c src/ctl/ctl_cmd.c src/ctl/ctl_cmd.h src/at/at_engine.h src/at/sms_codec.c src/common/sms_address.c src/ims_service/ims_call_util.c $(wildcard $(CURDIR)/debian/changelog)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(VLTE_VERSION_DEF) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_ip_addr_test: tests/ue_ip_addr_test.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_slaac_test: tests/ue_slaac_test.c tests/nd_test_peer.h src/ue_engine/ue_slaac.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_ip_test: tests/ims_ip_test.c src/ims_service/ims_ip.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_digest_test: tests/ims_digest_test.c src/ims_service/ims_digest.c src/common/vlte_crypto.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/vlte_crypto_test: tests/vlte_crypto_test.c src/common/vlte_crypto.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_ipsec_kdf_test: tests/ims_ipsec_kdf_test.c src/ims_service/ims_ipsec_kdf.c src/ims_service/ims_ipsec_kdf.h src/common/vlte_crypto.c src/common/log.c src/ue_engine/ue_nas_security.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_esp_test: tests/ims_esp_test.c src/ims_service/ims_esp.c src/ims_service/ims_esp.h src/ims_service/ims_ipsec_kdf.c src/ims_service/ims_ipsec_kdf.h src/ims_service/ims_secagree.c src/ims_service/ims_secagree.h src/ims_service/ims_ip.c src/ims_service/ims_ip.h src/common/vlte_crypto.c src/common/log.c
	$(CC) $(CPPFLAGS) -DIMS_ESP_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_ipsec_test: tests/ims_ipsec_test.c tests/esp_test_peer.h src/ims_service/ims_ipsec.c src/ims_service/ims_ipsec.h src/ims_service/ims_esp.c src/ims_service/ims_esp.h src/ims_service/ims_ipsec_kdf.c src/ims_service/ims_ipsec_kdf.h src/ims_service/ims_secagree.c src/ims_service/ims_secagree.h src/ims_service/ims_ip.c src/ims_service/ims_ip.h src/common/vlte_crypto.c src/common/log.c
	$(CC) $(CPPFLAGS) -DIMS_IPSEC_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_secagree_test: tests/ims_secagree_test.c src/ims_service/ims_secagree.c src/ims_service/ims_secagree.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# fake_core's registrars, against a UE played with the daemon's modules.
FAKE_CORE_SIP_SRC := tools/bench/fake_core_sip.c tools/bench/fake_core_hss.c tools/bench/fake_core_suci.c src/ims_service/ims_esp.c src/ims_service/ims_ipsec_kdf.c src/ims_service/ims_secagree.c src/ims_service/ims_digest.c src/ims_service/ims_ip.c src/ue_engine/ue_nas_security.c src/common/vlte_crypto.c src/common/log.c
tests/fake_core_sip_test: tests/fake_core_sip_test.c $(FAKE_CORE_SIP_SRC) tools/bench/fake_core_sip.h tools/bench/fake_core_hss.h tests/esp_test_peer.h src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/fake_core_suci_test: tests/fake_core_suci_test.c tools/bench/fake_core_suci.c tools/bench/fake_core_suci.h src/ue_engine/ue_nas_security.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/fake_core_nas_auth_test: tests/fake_core_nas_auth_test.c tools/bench/fake_core_hss.c tools/bench/fake_core_hss.h tools/bench/fake_core_suci.c tools/bench/fake_core_suci.h src/ue_engine/ue_nas_security.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/log_test: tests/log_test.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/apn_context_test: tests/apn_context_test.c src/apn_context/apn_context.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_ran_transport_test: tests/ue_ran_transport_test.c tests/loopback_gnb.h src/ue_engine/ue_ran_transport.c src/ue_engine/ue_ran_resolver.c src/ue_engine/ue_rls.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ipv6_frag_test: tests/ipv6_frag_test.c tests/ue_up_rig.h src/ue_engine/ipv6_frag.c src/ue_engine/ue_rls.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ipv4_frag_test: tests/ipv4_frag_test.c tests/ue_up_rig.h src/ue_engine/ipv4_frag.c src/ims_service/ims_ip.c src/ue_engine/ue_rls.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# The user plane alone on the real RLS transport (tests/ue_up_rig.h).
UE_UP_SRC := src/ue_engine/ue_up.c src/ue_engine/ue_slaac.c src/ue_engine/ipv4_frag.c src/ue_engine/ipv6_frag.c src/ue_engine/ue_ran_transport.c src/ue_engine/ue_ran_resolver.c src/ue_engine/ue_rls.c src/runtime/ue_timers.c

tests/ue_up_frag_test: tests/ue_up_frag_test.c tests/ue_up_rig.h tests/loopback_gnb.h $(UE_UP_SRC) src/ims_service/ims_ip.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_up_ipv6_test: tests/ue_up_ipv6_test.c tests/ue_up_rig.h tests/nd_test_peer.h tests/loopback_gnb.h $(UE_UP_SRC) src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_rls_test: tests/ue_rls_test.c src/ue_engine/ue_rls.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_ntb_test: tests/mbim_ntb_test.c src/mbim_frontend/mbim_ntb.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_nas_security_test: tests/ue_nas_security_test.c tests/nas_rig_security.h src/ue_engine/ue_nas_security.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_usim_sqn_test: tests/ue_usim_sqn_test.c src/ue_engine/ue_usim_sqn.c src/ue_engine/ue_usim_sqn.h src/ue_engine/ue_nas_security.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# The USIM state sources need the crypto facade (libcrypto); the engine tests
# that take every ue_engine source leave them out.
USIM_STATE_SRC := src/ue_engine/ue_usim_state.c src/ue_engine/ue_usim_registry.c

# The USIM state test injects its registry, lock and state paths (and the
# group and uids the checks expect): -DUSIM_STATE_TESTING, this rule only.
tests/ue_usim_state_test: tests/ue_usim_state_test.c src/ue_engine/ue_usim_state.c src/ue_engine/ue_usim_registry.c src/ue_engine/ue_usim_state.h src/ue_engine/ue_usim_registry.h src/ue_engine/ue_usim_sqn.c src/ue_engine/ue_nas_security.c src/common/vlte_crypto.c src/common/log.c
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# usim_state_bridge_test: a real state bridge on injected USIM paths
# (-DUSIM_STATE_TESTING on every source: struct usim_paths changes with it);
# usim_state_bridge_prod_test: the same file without it, the production
# module on its canonical paths, and the packaging.
tests/usim_state_bridge_test: tests/usim_state_bridge_test.c tests/usim_test_tree.h tests/loopback_gnb.h src/state_bridge/state_bridge.c src/state_bridge/ims_rearm.c $(wildcard src/ue_engine/*.c) $(IMS_SRC) src/apn_context/apn_context.c src/runtime/instance.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/runtime/ue_timers.c src/modem_state/modem_state.c src/common/log.c src/common/pcap_writer.c
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# virtuallte-usim: the host-side USIM verbs (vlte usim runs it; no
# setuid). tests/virtuallte-usim-test: the same with the test seam
# (VLTE_USIM_TEST_ROOT, VLTE_USIM_TEST_META_UID), for tests/tools only.
USIM_ADMIN_SRC := src/ctl/usim_admin.c $(USIM_STATE_SRC) src/ue_engine/ue_usim_sqn.c src/ue_engine/ue_nas_security.c src/common/vlte_crypto.c src/runtime/instance.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c
virtuallte-usim: $(USIM_ADMIN_SRC) $(HDRS) $(if $(filter 0,$(HAVE_LIBCRYPTO)),require-libcrypto)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)
tests/virtuallte-usim-test: $(USIM_ADMIN_SRC) $(HDRS)
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/usim_state_bridge_prod_test: tests/usim_state_bridge_test.c $(USIM_STATE_SRC) src/ue_engine/ue_usim_sqn.c src/ue_engine/ue_nas_security.c src/common/vlte_crypto.c src/runtime/instance.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_plmn_test: tests/ue_plmn_test.c src/runtime/ue_plmn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# -DUE_CONFIG_TESTING: the loader's entry with a caller-owned read buffer.
tests/ue_instance_config_test: tests/ue_instance_config_test.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c
	$(CC) $(CPPFLAGS) -DUE_CONFIG_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_indications_test: tests/mbim_indications_test.c src/mbim_frontend/mbim_indications.c src/mbim_frontend/mbim_connect.c src/mbim_frontend/mbim_protocol.c src/mbim_frontend/mbim_wire.c src/common/log.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_nas_codec_test: tests/ue_nas_codec_test.c tests/nas_dl_builder.h src/ue_engine/ue_nas_encode.c src/ue_engine/ue_nas_decode.c src/ue_engine/ue_nas_security.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/nas_dl_builder_test: tests/nas_dl_builder_test.c tests/nas_dl_builder.h src/ue_engine/ue_nas_decode.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_sms_store_test: tests/mbim_sms_store_test.c src/modem_state/modem_state.c src/mbim_frontend/mbim_handlers.c src/mbim_frontend/mbim_subscriptions.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_connect.c src/common/sms_address.c src/mbim_frontend/mbim_wire.c src/mbim_frontend/mbim_protocol.c src/common/log.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_connect_test: tests/mbim_connect_test.c src/mbim_frontend/mbim_handlers.c src/mbim_frontend/mbim_subscriptions.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_connect.c src/common/sms_address.c src/mbim_frontend/mbim_wire.c src/mbim_frontend/mbim_protocol.c src/modem_state/modem_state.c src/common/log.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_voice_test: tests/mbim_voice_test.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_handlers.c src/mbim_frontend/mbim_subscriptions.c src/mbim_frontend/mbim_connect.c src/common/sms_address.c src/mbim_frontend/mbim_wire.c src/mbim_frontend/mbim_protocol.c src/modem_state/modem_state.c src/common/log.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_pin_test: tests/mbim_pin_test.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_handlers.c src/mbim_frontend/mbim_subscriptions.c src/mbim_frontend/mbim_connect.c src/common/sms_address.c src/mbim_frontend/mbim_wire.c src/mbim_frontend/mbim_protocol.c src/modem_state/modem_state.c src/common/log.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_sim_identity_test: tests/mbim_sim_identity_test.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_handlers.c src/mbim_frontend/mbim_subscriptions.c src/mbim_frontend/mbim_connect.c src/common/sms_address.c src/mbim_frontend/mbim_wire.c src/mbim_frontend/mbim_protocol.c src/modem_state/modem_state.c src/common/log.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_subscriptions_test: tests/mbim_subscriptions_test.c src/mbim_frontend/mbim_subscriptions.c src/mbim_frontend/mbim_protocol.c src/common/utils.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/voice_audio_test: tests/voice_audio_test.c src/voice/voice_audio.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) -pthread $(LDLIBS)

tests/usb_pcm_test: tests/usb_pcm_test.c src/voice/usb_pcm.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) -pthread $(LDLIBS)

tests/pcap_writer_test: tests/pcap_writer_test.c src/common/pcap_writer.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_sms_tracker_test: tests/ims_sms_tracker_test.c src/ims_service/ims_sms_tracker.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_rpdata_test: tests/ims_rpdata_test.c src/ims_service/ims_rpdata.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_radio_initial_test: tests/ue_radio_initial_test.c $(wildcard src/ue_engine/*.c) src/common/vlte_crypto.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/runtime/ue_timers.c src/modem_state/modem_state.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# The rig's UE authenticates against a USIM state provisioned in a tree of
# its own (tests/usim_test_tree.h): -DUSIM_STATE_TESTING on every source
# (struct usim_paths changes with it), and the crypto facade. fake_core's
# HSS checks the AUTS of a synchronisation failure.
tests/ue_engine_ran_test: tests/ue_engine_ran_test.c tests/loopback_gnb.h tests/rrc_ul_reader.h tests/rrc_pcch_builder.h tests/nas_rig_security.h tests/nas_dl_builder.h tests/usim_test_tree.h tools/bench/fake_core_hss.c tools/bench/fake_core_hss.h tools/bench/fake_core_suci.c tools/bench/fake_core_suci.h $(wildcard src/ue_engine/*.c) src/common/vlte_crypto.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/runtime/ue_timers.c src/modem_state/modem_state.c src/common/log.c
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# ue_mm_test pulls src/ue_engine/*.c: ue_mm.c calls
# ue_network_mm_submit_registration (ue_network_adapter.c), which pulls in the
# NAS codec and security, RRC and the RAN transport.
tests/ue_mm_test: tests/ue_mm_test.c $(wildcard src/ue_engine/*.c) src/common/vlte_crypto.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/runtime/ue_timers.c src/modem_state/modem_state.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# ue_sm_test runs the 5GSM state machine alone: it provides the two network
# adapter entry points (ue_network_sm_submit_establish/_release) itself, to
# see each request the machine sends.
tests/ue_sm_test: tests/ue_sm_test.c src/ue_engine/ue_sm.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_sm_backoff_test: tests/ue_sm_backoff_test.c src/ue_engine/ue_sm_backoff.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_qos_test: tests/ue_qos_test.c src/ue_engine/ue_qos.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_forbidden_test: tests/ue_forbidden_test.c src/ue_engine/ue_forbidden.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_rrc_test: tests/ue_rrc_test.c tests/rrc_ul_reader.h src/ue_engine/ue_rrc.c src/ue_engine/ue_guti.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_shutdown_test: tests/ims_shutdown_test.c $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_clock_step_test: tests/ims_clock_step_test.c $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_register_identity_test: tests/ims_register_identity_test.c $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_registration_test: tests/ims_registration_test.c tests/aka_test_vectors.h tests/ims_usim_fake.h src/ims_service/ims_registration.c src/ims_service/ims_alt_service.c src/ims_service/ims_sms.c src/common/sms_address.c src/ims_service/ims_rpdata.c src/ims_service/ims_digest.c src/common/vlte_crypto.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_levels_test: tests/ims_levels_test.c src/ims_service/ims_levels.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_regevent_test: tests/ims_regevent_test.c src/ims_service/ims_regevent.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_regevent_corpus_test: tests/ims_regevent_corpus_test.c src/ims_service/ims_regevent.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_regsub_test: tests/ims_regsub_test.c src/ims_service/ims_regsub.c src/ims_service/ims_regevent.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# Includes the parser's source behind NULL-checking memcmp/memcpy wrappers.
tests/ims_regevent_nonnull_test: tests/ims_regevent_nonnull_test.c src/ims_service/ims_regevent.c src/ims_service/ims_regevent.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/ims_regevent_nonnull_test.c $(LDLIBS)

# The reg event parser under AddressSanitizer and UndefinedBehaviorSanitizer
# (not part of `make check`): its unit tests, then the malformed corpus with
# REGEVENT_ROUNDS flips and noise inputs from REGEVENT_SEED. Any finding
# stops the run with a non-zero status (no recovery).
REGEVENT_SAN_FLAGS := -O1 -g -fno-omit-frame-pointer \
	-fsanitize=address,undefined -fno-sanitize-recover=all
REGEVENT_SAN_ENV := ASAN_OPTIONS=halt_on_error=1:abort_on_error=1 \
	UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
REGEVENT_ROUNDS ?= 200000
REGEVENT_SEED ?= 0x9E3779B97F4A7C15

tests/ims_regevent_san_test: tests/ims_regevent_test.c src/ims_service/ims_regevent.c src/ims_service/ims_regevent.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(REGEVENT_SAN_FLAGS) -o $@ $(filter %.c,$^)

tests/ims_regevent_corpus_san_test: tests/ims_regevent_corpus_test.c src/ims_service/ims_regevent.c src/ims_service/ims_regevent.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(REGEVENT_SAN_FLAGS) -o $@ $(filter %.c,$^)

.PHONY: regevent-sanitize
regevent-sanitize: tests/ims_regevent_san_test tests/ims_regevent_corpus_san_test
	$(REGEVENT_SAN_ENV) tests/ims_regevent_san_test
	$(REGEVENT_SAN_ENV) tests/ims_regevent_corpus_san_test $(REGEVENT_ROUNDS) $(REGEVENT_SEED)

tests/ims_rearm_test: tests/ims_rearm_test.c src/state_bridge/ims_rearm.c src/state_bridge/ims_rearm.h src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_call_util_test: tests/ims_call_util_test.c src/ims_service/ims_call_util.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_media_test: tests/ims_media_test.c $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS) -lm

tests/ims_sip_flow_test: tests/ims_sip_flow_test.c tests/sip_test_peer.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_aka_conformance_test: tests/ims_aka_conformance_test.c tests/sip_test_peer.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c src/common/pcap_writer.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_sip_tools_test: tests/ims_sip_tools_test.c tests/sip_test_peer.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# The service with ipsec = required and the IPsec test seams
# (IMS_IPSEC_TESTING), which only this test build carries.
IMS_SERVICE_IPSEC_DEPS = tests/ims_service_ipsec_test.c tests/ue_up_rig.h tests/nd_test_peer.h tests/loopback_gnb.h $(UE_UP_SRC) tests/esp_test_peer.h tests/sip_test_peer.h tests/ims_usim_fake.h tests/aka_test_vectors.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
tests/ims_service_ipsec_test: $(IMS_SERVICE_IPSEC_DEPS)
	$(CC) $(CPPFLAGS) -DIMS_IPSEC_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)
tests/ims_service_ipsec_v6_test: $(IMS_SERVICE_IPSEC_DEPS) tests/sip_peer_v6.h
	$(CC) $(CPPFLAGS) -DIMS_IPSEC_TESTING -DPEER_V6 $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)
tests/ims_service_ipsec_dual_test: $(IMS_SERVICE_IPSEC_DEPS) tests/sip_peer_v6.h
	$(CC) $(CPPFLAGS) -DIMS_IPSEC_TESTING -DPEER_V6 -DPEER_DUAL $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# ipsec = required in a production build of the service (no IPsec test
# seam, checked by tests/no_ipsec_seam_in_production_test.sh) on the real
# USIM state in a scratch tree (tests/usim_test_tree.h): -DUSIM_STATE_TESTING
# on every source (struct usim_paths changes with it).
tests/ims_ipsec_enable_test: tests/ims_ipsec_enable_test.c tests/esp_test_peer.h tests/sip_test_peer.h tests/aka_test_vectors.h tests/usim_test_tree.h $(IMS_SRC) $(USIM_STATE_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/esp_test_peer_test: tests/esp_test_peer_test.c tests/esp_test_peer.h tests/sip_test_peer.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_sip_recovery_test: tests/ims_sip_recovery_test.c tests/sip_test_peer.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_regevent_flow_test: tests/ims_regevent_flow_test.c tests/sip_test_peer.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_cireg_test: tests/ims_cireg_test.c tests/sip_test_peer.h $(IMS_SRC) src/at/at_engine.c src/at/at_redact.c src/at/sms_codec.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ims_call_flow_test: tests/ims_call_flow_test.c tests/sip_test_peer.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS) -lm

tests/ims_call_end_test: tests/ims_call_end_test.c tests/sip_test_peer.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_wire.c src/at/at_redact.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

IMS_V6_DEPS = tests/sip_test_peer.h tests/sip_peer_v6.h $(IMS_SRC) src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/common/log.c src/ue_engine/ue_nas_security.c src/ue_engine/ue_usim_sqn.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_wire.c src/at/at_redact.c src/common/utils.c
$(addprefix tests/,$(IMS_V6_TESTS)): tests/%_v6_test: tests/%_test.c $(IMS_V6_DEPS)
	$(CC) $(CPPFLAGS) -DPEER_V6 $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS) -lm

$(addprefix tests/,$(IMS_DUAL_TESTS)): tests/%_dual_test: tests/%_test.c $(IMS_V6_DEPS)
	$(CC) $(CPPFLAGS) -DPEER_V6 -DPEER_DUAL $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS) -lm

tests/ims_dual_stack_test: tests/ims_dual_stack_test.c $(IMS_V6_DEPS)
	$(CC) $(CPPFLAGS) -DPEER_V6 -DPEER_DUAL $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS) -lm

# Both register through a real state bridge: a provisioned USIM state on
# injected paths (tests/usim_test_tree.h), -DUSIM_STATE_TESTING on every
# source (struct usim_paths changes with it).
tests/ue_worker_test: tests/ue_worker_test.c tests/usim_test_tree.h src/state_bridge/state_bridge.c src/state_bridge/ims_rearm.c $(wildcard src/ue_engine/*.c) $(IMS_SRC) src/apn_context/apn_context.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/runtime/ue_timers.c src/modem_state/modem_state.c src/common/log.c src/common/pcap_writer.c
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/ue_autonomous_integration_test: tests/ue_autonomous_integration_test.c tests/usim_test_tree.h tests/sip_test_peer.h src/state_bridge/state_bridge.c src/state_bridge/ims_rearm.c $(wildcard src/ue_engine/*.c) $(IMS_SRC) src/apn_context/apn_context.c src/runtime/ue_instance_config.c src/runtime/ue_plmn.c src/runtime/ue_timers.c src/modem_state/modem_state.c src/common/log.c src/common/pcap_writer.c
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)


tests/usb_worker_test: tests/usb_worker_test.c src/common/usb_worker.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/mbim_sms_send_libmbim_test: tests/mbim_sms_send_libmbim_test.c src/modem_state/modem_state.c src/mbim_frontend/mbim_handlers.c src/mbim_frontend/mbim_subscriptions.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_connect.c src/common/sms_address.c src/mbim_frontend/mbim_wire.c src/mbim_frontend/mbim_protocol.c src/common/log.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(shell $(PKG_CONFIG_CMD) --cflags mbim-glib) -o $@ $(filter %.c,$^) $(LDLIBS) $(shell $(PKG_CONFIG_CMD) --libs mbim-glib)

tests/mbim_sim_libmbim_test: tests/mbim_sim_libmbim_test.c src/modem_state/modem_state.c src/mbim_frontend/mbim_handlers.c src/mbim_frontend/mbim_indications.c src/mbim_frontend/mbim_subscriptions.c src/mbim_frontend/mbim_voice.c src/mbim_frontend/mbim_connect.c src/common/sms_address.c src/mbim_frontend/mbim_wire.c src/mbim_frontend/mbim_protocol.c src/common/log.c src/common/utils.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(shell $(PKG_CONFIG_CMD) --cflags mbim-glib) -o $@ $(filter %.c,$^) $(LDLIBS) $(shell $(PKG_CONFIG_CMD) --libs mbim-glib)

tests/mbim_context_type_libmbim_test: tests/mbim_context_type_libmbim_test.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(shell $(PKG_CONFIG_CMD) --cflags mbim-glib) -o $@ $< $(shell $(PKG_CONFIG_CMD) --libs mbim-glib)

tests/mbim_core_queues_test: tests/mbim_core_queues_test.c tests/usim_test_tree.h src/core.c src/state_bridge/state_bridge.c $(filter-out src/core.c src/main.c src/state_bridge/state_bridge.c,$(SRC))
	$(CC) $(CPPFLAGS) -DUSIM_STATE_TESTING $(CFLAGS) -o $@ $(filter-out src/core.c src/state_bridge/state_bridge.c,$(filter %.c,$^)) $(LDLIBS)

USB_CORE_SRC := src/usb/usb_dev.c src/usb/usb_profile.c src/common/log.c

tests/usb_descriptors_test: tests/usb_descriptors_test.c tests/usb_descriptors_golden.h $(USB_CORE_SRC) src/ep0/ep0_request.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/usbip_engine_test: tests/usbip_engine_test.c src/usb/usbip_engine.c src/usb/usbip_proto.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/usbip_server_test: tests/usbip_server_test.c src/usb/usb_usbip.c src/usb/usbip_engine.c src/usb/usbip_proto.c $(USB_CORE_SRC)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/at_engine_test: tests/at_engine_test.c src/at/at_engine.c src/at/at_redact.c src/at/sms_codec.c src/common/sms_address.c src/common/log.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/at_redact_test: tests/at_redact_test.c src/at/at_redact.c src/at/at_redact.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

tests/usb_dev_test: tests/usb_dev_test.c tests/usb_fake_backend.h $(USB_CORE_SRC)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# The real UAC function and USB device core; the PCM bridge is the test's own.
tests/uac_port_test: tests/uac_port_test.c tests/usb_fake_backend.h src/uac/uac_port.c src/common/usb_worker.c $(USB_CORE_SRC)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

clean-test-logs:
	rm -rf $(TEST_LOG_ROOT)

clean:
	rm -f $(TARGET) virtuallte-usim tests/virtuallte-usim-test tests/virtuallte-test $(OBJ) $(OBJ:.o=.d) $(TEST_BINS) tests/xfrm/esp_xfrm_driver tests/ims_esp_bench \
		tests/ims_regevent_san_test tests/ims_regevent_corpus_san_test
	rm -rf tests/*.dSYM

# --- USB test tools (not part of the product or of `make check`) ---
# iso_gate_dev: isochronous test device on the built-in USB/IP server.
# iso_gate_client: its Linux libusb counterpart, run over vhci_hcd.
USB_QUAL_DEV_SRC := tools/usb-qual/iso_gate_dev.c src/usb/usb_usbip.c src/usb/usbip_engine.c src/usb/usbip_proto.c $(USB_CORE_SRC)

tools/usb-qual/iso_gate_dev: $(USB_QUAL_DEV_SRC)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc -o $@ $(filter %.c,$^) $(LDLIBS)

# uac_loop_dev: the UAC function and PCM bridge with the uplink looped back.
UAC_LOOP_SRC := tools/usb-qual/uac_loop_dev.c src/uac/uac_port.c src/voice/usb_pcm.c src/common/usb_worker.c src/usb/usb_usbip.c src/usb/usbip_engine.c src/usb/usbip_proto.c $(USB_CORE_SRC)

tools/usb-qual/uac_loop_dev: $(UAC_LOOP_SRC)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc -o $@ $(filter %.c,$^) -pthread $(LDLIBS)

tools/usb-qual/iso_gate_client: tools/usb-qual/iso_gate_client.c
	$(CC) $(CFLAGS) -o $@ $< -lusb-1.0

.PHONY: usb-qual
usb-qual: tools/usb-qual/iso_gate_dev tools/usb-qual/uac_loop_dev $(if $(filter Linux,$(shell uname -s)),tools/usb-qual/iso_gate_client)

# --- Benchmark tools (not part of the product or of `make check`) -----------
# fake_core: scripted loopback gNB/core/P-CSCF for tools/bench/vlte-bench.
# Its IMS registrar with IPsec (--ims-ipsec) frames ESP with the tests' ESP
# peer (tests/esp_test_peer.h) on the crypto facade: libcrypto only.
FAKE_CORE_SRC := tools/bench/fake_core.c tools/bench/fake_core_hss.c tools/bench/fake_core_sip.c tools/bench/fake_core_suci.c src/ue_engine/ue_rls.c src/ue_engine/ue_rrc.c src/ue_engine/ue_nas_security.c src/ims_service/ims_ip.c src/ims_service/ims_ipsec_kdf.c src/ims_service/ims_secagree.c src/ims_service/ims_digest.c src/common/vlte_crypto.c src/common/log.c

tools/bench/fake_core: $(FAKE_CORE_SRC) $(wildcard src/ue_engine/*.h src/ims_service/ims_ip.h src/ims_service/ims_esp.h src/ims_service/ims_ipsec_kdf.h src/ims_service/ims_secagree.h src/ims_service/ims_digest.h src/common/vlte_crypto.h tests/esp_test_peer.h tests/nd_test_peer.h tools/bench/fake_core_hss.h tools/bench/fake_core_sip.h tools/bench/fake_core_suci.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(FAKE_CORE_SRC) -pthread $(shell $(PKG_CONFIG_CMD) --libs libcrypto 2>/dev/null)

.PHONY: bench-tools
bench-tools: $(TARGET) tools/bench/fake_core

# ims_esp_bench: the per-packet cost of ims_esp (one EVP context per
# packet), every suite, against the tests' ESP peer. Built with the
# daemon's flags (no IMS_ESP_TESTING); `make esp-bench` runs 1e6 packets
# per direction at 1200 and 100 bytes, in about a minute.
ESP_BENCH_SRC := tests/ims_esp_bench.c src/ims_service/ims_esp.c src/ims_service/ims_ipsec_kdf.c src/ims_service/ims_secagree.c src/ims_service/ims_ip.c src/common/vlte_crypto.c src/common/log.c

tests/ims_esp_bench: $(ESP_BENCH_SRC) tests/esp_test_peer.h src/ims_service/ims_esp.h src/ims_service/ims_ipsec_kdf.h src/ims_service/ims_secagree.h src/ims_service/ims_ip.h src/common/vlte_crypto.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(ESP_BENCH_SRC) $(LDLIBS)

.PHONY: esp-bench
esp-bench: tests/ims_esp_bench
	tests/ims_esp_bench

# --- ims_esp against Linux XFRM (not part of `make check`) -----------------
# esp_xfrm_driver bridges ims_esp (and, on the P-CSCF side, the ESP test
# peer) and the kernel through two network namespaces. Run `make xfrm-check` as the user, not under sudo: the driver
# is built unprivileged and only the script runs as root (through `sudo`,
# SEED and COUNT passed on), so the tree gets no root-owned file. Without
# root or a usable sudo the script prints SKIP. Building under sudo is refused.
XFRM_DRIVER_SRC := tests/xfrm/esp_xfrm_driver.c tests/esp_test_peer.h src/ims_service/ims_esp.c src/ims_service/ims_ipsec_kdf.c src/ims_service/ims_secagree.c src/common/vlte_crypto.c src/common/log.c

.PHONY: xfrm-check
ifeq ($(UNAME_S),Linux)
tests/xfrm/esp_xfrm_driver: $(XFRM_DRIVER_SRC)
	@if [ -n "$$SUDO_USER" ]; then echo "make: run 'make xfrm-check' as the user, not under sudo (no root-owned build output)" >&2; exit 1; fi
	$(CC) $(CPPFLAGS) $(CFLAGS) -pthread -o $@ $(filter %.c,$(XFRM_DRIVER_SRC)) $(LDLIBS)

xfrm-check: tests/xfrm/esp_xfrm_driver
	@if [ "$$(id -u)" = 0 ] || ! command -v sudo >/dev/null; then \
	  tests/xfrm/esp_xfrm_interop.sh; \
	else \
	  sudo env SEED="$$SEED" COUNT="$$COUNT" tests/xfrm/esp_xfrm_interop.sh; \
	fi
else
xfrm-check:
	@echo "SKIP tests/xfrm/esp_xfrm_interop.sh: Linux XFRM only (this is $(UNAME_S))"
endif

# Every test and tool program is rebuilt when a header changes (see HDRS).
$(TEST_BINS) tools/usb-qual/iso_gate_dev tools/usb-qual/uac_loop_dev \
	tools/usb-qual/iso_gate_client tools/bench/fake_core tests/xfrm/esp_xfrm_driver: $(HDRS)
