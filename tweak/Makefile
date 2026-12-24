# Theos Makefile for RuntimeAuditProbe.dylib (iOS 16+, arm64 + arm64e, non-jailbroken IPA compatible)
# Usage:
#   make LG_SERVER_URL="https://your-worker.workers.dev" LG_SIGNING_SECRET="your-secret"
# Output: .theos/obj/RuntimeAuditProbe.dylib

TARGET := iphone:clang:latest:16.0
ARCHS := arm64 arm64e
INSTALL_TARGET_PROCESSES :=

LG_SERVER_URL ?= https://REPLACE_WITH_YOUR_WORKER.workers.dev
LG_SIGNING_SECRET ?= REPLACE_WITH_YOUR_SIGNING_SECRET

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = RuntimeAuditProbe
RuntimeAuditProbe_FILES = LicenseGate.m
RuntimeAuditProbe_FRAMEWORKS = Foundation UIKit Security
RuntimeAuditProbe_CFLAGS = -fobjc-arc -O2 \
	-DLG_SERVER_URL=\"$(LG_SERVER_URL)\" \
	-DLG_SIGNING_SECRET=\"$(LG_SIGNING_SECRET)\"
RuntimeAuditProbe_LDFLAGS = -install_name @rpath/RuntimeAuditProbe.dylib

include $(THEOS_MAKE_PATH)/library.mk

after-all::
	python3 ../scripts/patch_snapkm.py patch-uuid $(THEOS_OBJ_DIR)/RuntimeAuditProbe.dylib --uuid 0BBEB94D-5FC1-3FD2-87FE-C1BE2544677E
