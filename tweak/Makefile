# Theos Makefile for LicenseGate.dylib (iOS 16+, arm64 + arm64e, non-jailbroken IPA compatible)
# Usage:
#   make LG_SERVER_URL="https://your-worker.workers.dev" LG_SIGNING_SECRET="your-secret"
# Output: .theos/obj/LicenseGate.dylib

TARGET := iphone:clang:latest:16.0
ARCHS := arm64 arm64e
INSTALL_TARGET_PROCESSES :=

LG_SERVER_URL ?= https://REPLACE_WITH_YOUR_WORKER.workers.dev
LG_SIGNING_SECRET ?= REPLACE_WITH_YOUR_SIGNING_SECRET

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = LicenseGate
LicenseGate_FILES = LicenseGate.m
LicenseGate_FRAMEWORKS = Foundation UIKit Security
LicenseGate_CFLAGS = -fobjc-arc -O2 \
	-DLG_SERVER_URL=\"$(LG_SERVER_URL)\" \
	-DLG_SIGNING_SECRET=\"$(LG_SIGNING_SECRET)\"
LicenseGate_LDFLAGS = -install_name @rpath/LicenseGate.dylib

include $(THEOS_MAKE_PATH)/library.mk
