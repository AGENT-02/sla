/*
 * LicenseGate.c — Pure-C (Zero Objective-C Metadata / Zero Blocks / Zero ARC)
 * Position-independent license enforcement gate designed to be statically merged
 * directly into SnapKM.framework/SnapKM as a single iOS arm64/arm64e Mach-O binary.
 *
 * Because this file compiles with `-x c -fno-exceptions -fno-unwind-tables`:
 *   - Produces ZERO __objc_classlist / __objc_selrefs / __objc_classrefs /
 *     __objc_data / __objc_const / __cfstring / __init_offsets sections.
 *   - All Objective-C classes (LGActivationViewController, LGURLSessionDelegate,
 *     LGNotificationObserver) are registered dynamically at runtime via libobjc.
 *   - All ObjC calls use strictly-typed objc_msgSend / objc_msgSendSuper casts
 *     compliant with Apple ARM64 & ARM64e (PAC) ABI.
 *   - Entry point `LGEntryConstructor` is wired directly into SnapKM's
 *     __TEXT,__init_offsets[0] by MachOMerger.
 */

#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CGGeometry.h>
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

/* =========================================================================
 * Build Configuration (XOR-Obfuscated Secrets at Build Time)
 * ========================================================================= */

#if defined(LG_USE_OBFUSCATED_SECRETS)
#include "lg_secrets_gen.h"
#else
#ifndef LG_SERVER_URL
#define LG_SERVER_URL "https://REPLACE_WITH_YOUR_WORKER.workers.dev"
#endif
#ifndef LG_SIGNING_SECRET
#define LG_SIGNING_SECRET "REPLACE_WITH_YOUR_SIGNING_SECRET"
#endif
#ifndef LG_STORE_URL
#define LG_STORE_URL "https://toopa1.com"
#endif
#ifndef LG_BUILD_NUMBER
#define LG_BUILD_NUMBER 1
#endif
#ifndef LG_APP_VERSION
#define LG_APP_VERSION "1.0.0"
#endif
#endif

#ifndef LG_CHECK_INTERVAL_SECONDS
#define LG_CHECK_INTERVAL_SECONDS 20
#endif

#ifndef LG_MIN_RECHECK_GAP_SECONDS
#define LG_MIN_RECHECK_GAP_SECONDS 3
#endif

#ifndef LG_MAX_OFFLINE_SECONDS
#define LG_MAX_OFFLINE_SECONDS 86400
#endif

static const char *const kLGKeychainService = "com.snapkm.licensegate.v1";
static const char *const kLGAccountDeviceID = "device_id";
static const char *const kLGAccountToken    = "license_token";

static void LGSecureZero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

#if defined(LG_USE_OBFUSCATED_SECRETS)
__attribute__((noinline))
static void LGDecodeObf(const unsigned char *data, const unsigned char *mask,
                        unsigned int len, char *out, size_t outCap) {
    if (!out || outCap == 0) return;
    const volatile unsigned char *vd = (const volatile unsigned char *)data;
    const volatile unsigned char *vm = (const volatile unsigned char *)mask;
    size_t n = (len < outCap - 1) ? (size_t)len : (outCap - 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char d = vd[i];
        unsigned char m = vm[i];
        __asm__ volatile("" : "+r"(d), "+r"(m));
        out[i] = (char)(d ^ m);
    }
    out[n] = '\0';
}
static void LGGetServerURLCStr(char *out, size_t cap) {
    LGDecodeObf(kLGObfServerURL_DATA, kLGObfServerURL_MASK, kLGObfServerURL_LEN, out, cap);
}
static void LGGetSigningSecretCStr(char *out, size_t cap) {
    LGDecodeObf(kLGObfSigningSecret_DATA, kLGObfSigningSecret_MASK, kLGObfSigningSecret_LEN, out, cap);
}
static void LGGetStoreURLCStr(char *out, size_t cap) {
    LGDecodeObf(kLGObfStoreURL_DATA, kLGObfStoreURL_MASK, kLGObfStoreURL_LEN, out, cap);
}
#else
static void LGGetServerURLCStr(char *out, size_t cap) {
    snprintf(out, cap, "%s", LG_SERVER_URL);
}
static void LGGetSigningSecretCStr(char *out, size_t cap) {
    snprintf(out, cap, "%s", LG_SIGNING_SECRET);
}
static void LGGetStoreURLCStr(char *out, size_t cap) {
    snprintf(out, cap, "%s", LG_STORE_URL);
}
#endif

/* =========================================================================
 * External Runtime & UIKit Symbols (already linked by SnapKM)
 * ========================================================================= */

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);
extern id objc_retain(id obj);
extern void objc_release(id obj);

extern id const UIApplicationDidFinishLaunchingNotification;
extern id const UIApplicationWillEnterForegroundNotification;
extern id const UIApplicationDidBecomeActiveNotification;
extern id const UISceneDidActivateNotification;
extern id const UIWindowDidBecomeKeyNotification;
extern id const NSForegroundColorAttributeName;
extern const double UIFontWeightSemibold;
extern const double UIFontWeightMedium;
extern const double UIWindowLevelAlert;

/* UIKit / Foundation enum constants (stable iOS ABI values) */
enum {
    LG_NSUTF8StringEncoding                             = 4,
    LG_NSURLRequestReloadIgnoringLocalAndRemoteCache    = 1,
    LG_NSTextAlignmentCenter                            = 1,
    LG_UITextAutocapitalizationTypeAllCharacters        = 3,
    LG_UITextAutocorrectionTypeNo                       = 1,
    LG_UIReturnKeyGo                                    = 1,
    LG_UIButtonTypeSystem                               = 1,
    LG_UIControlStateNormal                             = 0,
    LG_UIControlEventTouchUpInside                      = (1 << 6),
    LG_UIActivityIndicatorViewStyleMedium               = 100,
    LG_UILayoutConstraintAxisVertical                   = 1,
    LG_UIViewAutoresizingFlexibleLR                     = (1 << 0) | (1 << 2),
    LG_UISceneActivationStateForegroundActive           = 0,
    LG_UISceneActivationStateForegroundInactive         = 1,
    LG_UIApplicationStateBackground                     = 2,
};

typedef struct {
    double top;
    double left;
    double bottom;
    double right;
} LGEdgeInsets;

/* =========================================================================
 * Strictly-Typed ARM64 / ARM64e objc_msgSend Helpers
 * ========================================================================= */

static inline Class lg_cls(const char *name) {
    return (Class)objc_getClass(name);
}

static inline SEL lg_sel(const char *name) {
    return sel_registerName(name);
}

static inline id msg_id_0(id o, const char *s) {
    return o ? ((id (*)(id, SEL))objc_msgSend)(o, lg_sel(s)) : nil;
}
static inline id msg_id_1(id o, const char *s, id a1) {
    return o ? ((id (*)(id, SEL, id))objc_msgSend)(o, lg_sel(s), a1) : nil;
}
static inline id msg_id_2(id o, const char *s, id a1, id a2) {
    return o ? ((id (*)(id, SEL, id, id))objc_msgSend)(o, lg_sel(s), a1, a2) : nil;
}
static inline id msg_id_3(id o, const char *s, id a1, id a2, id a3) {
    return o ? ((id (*)(id, SEL, id, id, id))objc_msgSend)(o, lg_sel(s), a1, a2, a3) : nil;
}
static inline id msg_id_cstr(id o, const char *s, const char *c) {
    return o ? ((id (*)(id, SEL, const char *))objc_msgSend)(o, lg_sel(s), c) : nil;
}
static inline id msg_id_bool(id o, const char *s, BOOL b) {
    return o ? ((id (*)(id, SEL, BOOL))objc_msgSend)(o, lg_sel(s), b) : nil;
}
static inline id msg_id_int(id o, const char *s, long v) {
    return o ? ((id (*)(id, SEL, long))objc_msgSend)(o, lg_sel(s), v) : nil;
}
static inline id msg_id_uint(id o, const char *s, unsigned long v) {
    return o ? ((id (*)(id, SEL, unsigned long))objc_msgSend)(o, lg_sel(s), v) : nil;
}
static inline id msg_id_dbl(id o, const char *s, double d) {
    return o ? ((id (*)(id, SEL, double))objc_msgSend)(o, lg_sel(s), d) : nil;
}
static inline id msg_id_dbl2(id o, const char *s, double d1, double d2) {
    return o ? ((id (*)(id, SEL, double, double))objc_msgSend)(o, lg_sel(s), d1, d2) : nil;
}
static inline id msg_id_dbl4(id o, const char *s, double d1, double d2, double d3, double d4) {
    return o ? ((id (*)(id, SEL, double, double, double, double))objc_msgSend)(o, lg_sel(s), d1, d2, d3, d4) : nil;
}
static inline id msg_id_id_dbl(id o, const char *s, id a1, double d) {
    return o ? ((id (*)(id, SEL, id, double))objc_msgSend)(o, lg_sel(s), a1, d) : nil;
}
static inline id msg_id_id_uint(id o, const char *s, id a1, unsigned long u) {
    return o ? ((id (*)(id, SEL, id, unsigned long))objc_msgSend)(o, lg_sel(s), a1, u) : nil;
}
static inline id msg_id_id_uint_dbl(id o, const char *s, id a1, unsigned long u, double d) {
    return o ? ((id (*)(id, SEL, id, unsigned long, double))objc_msgSend)(o, lg_sel(s), a1, u, d) : nil;
}
static inline id msg_id_id_uint_ptr(id o, const char *s, id a1, unsigned long u, void *p) {
    return o ? ((id (*)(id, SEL, id, unsigned long, void *))objc_msgSend)(o, lg_sel(s), a1, u, p) : nil;
}
static inline id msg_id_ptr(id o, const char *s, void *p) {
    return o ? ((id (*)(id, SEL, void *))objc_msgSend)(o, lg_sel(s), p) : nil;
}
static inline void msg_void_0(id o, const char *s) {
    if (o) ((void (*)(id, SEL))objc_msgSend)(o, lg_sel(s));
}
static inline void msg_void_1(id o, const char *s, id a1) {
    if (o) ((void (*)(id, SEL, id))objc_msgSend)(o, lg_sel(s), a1);
}
static inline void msg_void_2(id o, const char *s, id a1, id a2) {
    if (o) ((void (*)(id, SEL, id, id))objc_msgSend)(o, lg_sel(s), a1, a2);
}
static inline void msg_void_bool(id o, const char *s, BOOL b) {
    if (o) ((void (*)(id, SEL, BOOL))objc_msgSend)(o, lg_sel(s), b);
}
static inline void msg_void_bool2(id o, const char *s, BOOL b1, BOOL b2) {
    if (o) ((void (*)(id, SEL, BOOL, BOOL))objc_msgSend)(o, lg_sel(s), b1, b2);
}
static inline void msg_void_int(id o, const char *s, long v) {
    if (o) ((void (*)(id, SEL, long))objc_msgSend)(o, lg_sel(s), v);
}
static inline void msg_void_uint(id o, const char *s, unsigned long v) {
    if (o) ((void (*)(id, SEL, unsigned long))objc_msgSend)(o, lg_sel(s), v);
}
static inline void msg_void_dbl(id o, const char *s, double d) {
    if (o) ((void (*)(id, SEL, double))objc_msgSend)(o, lg_sel(s), d);
}
static inline void msg_void_ptr(id o, const char *s, void *p) {
    if (o) ((void (*)(id, SEL, void *))objc_msgSend)(o, lg_sel(s), p);
}
static inline void msg_void_rect(id o, const char *s, CGRect r) {
    if (o) ((void (*)(id, SEL, CGRect))objc_msgSend)(o, lg_sel(s), r);
}
static inline void msg_void_id_uint(id o, const char *s, id a1, unsigned long u) {
    if (o) ((void (*)(id, SEL, id, unsigned long))objc_msgSend)(o, lg_sel(s), a1, u);
}
static inline void msg_void_id_sel_uint(id o, const char *s, id target, SEL action, unsigned long events) {
    if (o) ((void (*)(id, SEL, id, SEL, unsigned long))objc_msgSend)(o, lg_sel(s), target, action, events);
}
static inline void msg_void_id_sel_id_id(id o, const char *s, id obs, SEL action, id name, id obj) {
    if (o) ((void (*)(id, SEL, id, SEL, id, id))objc_msgSend)(o, lg_sel(s), obs, action, name, obj);
}
static inline BOOL msg_bool_0(id o, const char *s) {
    return o ? ((BOOL (*)(id, SEL))objc_msgSend)(o, lg_sel(s)) : NO;
}
static inline BOOL msg_bool_1(id o, const char *s, id a1) {
    return o ? ((BOOL (*)(id, SEL, id))objc_msgSend)(o, lg_sel(s), a1) : NO;
}
static inline BOOL msg_bool_bool(id o, const char *s, BOOL b) {
    return o ? ((BOOL (*)(id, SEL, BOOL))objc_msgSend)(o, lg_sel(s), b) : NO;
}
static inline BOOL msg_bool_cls(id o, const char *s, Class c) {
    return (o && c) ? ((BOOL (*)(id, SEL, Class))objc_msgSend)(o, lg_sel(s), c) : NO;
}
static inline BOOL msg_bool_sel(id o, const char *s, SEL target) {
    return o ? ((BOOL (*)(id, SEL, SEL))objc_msgSend)(o, lg_sel(s), target) : NO;
}
static inline long msg_int_0(id o, const char *s) {
    return o ? ((long (*)(id, SEL))objc_msgSend)(o, lg_sel(s)) : 0;
}
static inline unsigned long msg_uint_0(id o, const char *s) {
    return o ? ((unsigned long (*)(id, SEL))objc_msgSend)(o, lg_sel(s)) : 0;
}
static inline long long msg_ll_0(id o, const char *s) {
    return o ? ((long long (*)(id, SEL))objc_msgSend)(o, lg_sel(s)) : 0;
}
static inline double msg_dbl_0(id o, const char *s) {
    return o ? ((double (*)(id, SEL))objc_msgSend)(o, lg_sel(s)) : 0.0;
}
static inline void *msg_ptr_0(id o, const char *s) {
    return o ? ((void *(*)(id, SEL))objc_msgSend)(o, lg_sel(s)) : NULL;
}
static inline const char *msg_cstr_0(id o, const char *s) {
    return o ? ((const char *(*)(id, SEL))objc_msgSend)(o, lg_sel(s)) : NULL;
}
static inline CGRect msg_rect_0(id o, const char *s) {
    if (!o) return CGRectMake(0, 0, 0, 0);
    return ((CGRect (*)(id, SEL))objc_msgSend)(o, lg_sel(s));
}
static inline CGSize msg_size_size(id o, const char *s, CGSize sz) {
    if (!o) return CGSizeMake(0, 0);
    return ((CGSize (*)(id, SEL, CGSize))objc_msgSend)(o, lg_sel(s), sz);
}
static inline LGEdgeInsets msg_insets_0(id o, const char *s) {
    LGEdgeInsets z = {0, 0, 0, 0};
    if (!o) return z;
    return ((LGEdgeInsets (*)(id, SEL))objc_msgSend)(o, lg_sel(s));
}

static inline id lg_str(const char *utf8) {
    if (!utf8) return nil;
    return msg_id_cstr((id)lg_cls("NSString"), "stringWithUTF8String:", utf8);
}

static inline id lg_alloc_init(const char *className) {
    id a = msg_id_0((id)lg_cls(className), "alloc");
    return msg_id_0(a, "init");
}

static inline id lg_array(const id *objs, unsigned long count) {
    for (unsigned long i = 0; i < count; i++) {
        if (!objs[i]) return nil;
    }
    return ((id (*)(id, SEL, const id *, unsigned long))objc_msgSend)(
        (id)lg_cls("NSArray"), lg_sel("arrayWithObjects:count:"), objs, count);
}

static inline id lg_dict(const id *vals, const id *keys, unsigned long count) {
    for (unsigned long i = 0; i < count; i++) {
        if (!vals[i] || !keys[i]) return nil;
    }
    return ((id (*)(id, SEL, const id *, const id *, unsigned long))objc_msgSend)(
        (id)lg_cls("NSDictionary"), lg_sel("dictionaryWithObjects:forKeys:count:"), vals, keys, count);
}

static inline BOOL lg_is_kind(id obj, const char *className) {
    return msg_bool_cls(obj, "isKindOfClass:", lg_cls(className));
}

static inline void lg_assign_strong(id *slot, id newVal) {
    id old = *slot;
    if (old == newVal) return;
    if (newVal) objc_retain(newVal);
    *slot = newVal;
    if (old) objc_release(old);
}

static inline id lg_trim(id nsstr) {
    if (!nsstr || !lg_is_kind(nsstr, "NSString")) return nil;
    id cs = msg_id_0((id)lg_cls("NSCharacterSet"), "whitespaceAndNewlineCharacterSet");
    return msg_id_1(nsstr, "stringByTrimmingCharactersInSet:", cs);
}

/* =========================================================================
 * Global State
 * ========================================================================= */

static BOOL gLGActivated = NO;
static BOOL gLGRevoked = NO;
static BOOL gLGUpdateRequired = NO;
static BOOL gLGBanned = NO;
static volatile int gLGTamperTriggered = 0;
static BOOL gLGCheckInFlight = NO;
static volatile int gLGHasActiveKey = 0;
static id gLGActiveKey = nil;
static long long gLGActiveExpiresAt = 0;
static long long gLGLastOnlineOK = 0;
static double gLGLastCheckAttemptMono = 0.0;
static id gLGUpdateMessage = nil;
static id gLGStoreURL = nil;
static char gLGCachedBinaryHashHex[65] = {0};

static id gLGLockWindow = nil;
static id gLGPendingLockMessage = nil;
static BOOL gLGLockPending = NO;
static dispatch_source_t gLGCheckTimer = NULL;
static dispatch_source_t gLGLockGuardTimer = NULL;

static id gLGSharedSession = nil;
static id gLGSessionDelegate = nil;
static id gLGNotificationObserver = nil;

typedef void (*LGCopyCodeIMP)(id, SEL, id);
typedef long long (*LGExpiresAtIMP)(id, SEL);
static LGCopyCodeIMP gOrigCopyActivatedCode = NULL;
static LGExpiresAtIMP gOrigBrandingExpiresAt = NULL;

/* Associated-object keys (unique addresses in __DATA) */
static char kAssocTitleLabel;
static char kAssocSubtitleLabel;
static char kAssocKeyField;
static char kAssocPasteButton;
static char kAssocActivateButton;
static char kAssocBuyButton;
static char kAssocStatusLabel;
static char kAssocSpinner;
static char kAssocInitialMessage;
static char kAssocTaskBuffer;
static char kAssocTaskCtx;

/* Forward declarations */
void LGEntryConstructor(void);
static void LGShowLockScreen(id message);
static void LGHideLockScreen(void);
static void LGStartRuntimeMonitor(void);
static void LGPerformRuntimeCheckNow(BOOL force);
static void LGInstallSnapKMHooks(void);
static void LGEnsureDynamicClasses(void);
static id LGSharedNoCacheSession(void);
static BOOL LGVerifyIntegrityOrDie(void);
static void LGTriggerTamperBanAndCrash(const char *reason, const char *actualHashHex);
static void LGEnforceForcedUpdate(id message, id storeUrl);
static void LGEnforcePermanentBan(id message);
static void LGCheckUpdateOnline(void);
static void LGVC_applyMode(id self);

/* =========================================================================
 * Architecture Helper
 * ========================================================================= */

static const char *LGCurrentArchCStr(void) {
#if defined(__arm64e__) || __has_feature(ptrauth_calls)
    return "arm64e";
#else
    return "arm64";
#endif
}

/* =========================================================================
 * Keychain Helpers
 * ========================================================================= */

static id LGKeychainRead(const char *accountCStr) {
    id keys[5] = {
        (id)kSecClass,
        (id)kSecAttrService,
        (id)kSecAttrAccount,
        (id)kSecReturnData,
        (id)kSecMatchLimit,
    };
    id vals[5] = {
        (id)kSecClassGenericPassword,
        lg_str(kLGKeychainService),
        lg_str(accountCStr),
        (id)kCFBooleanTrue,
        (id)kSecMatchLimitOne,
    };
    id query = lg_dict(vals, keys, 5);
    if (!query) return nil;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((CFDictionaryRef)query, &result);
    if (status != errSecSuccess || !result) {
        return nil;
    }
    id dataObj = (id)result;
    id allocStr = msg_id_0((id)lg_cls("NSString"), "alloc");
    id outStr = msg_id_id_uint(allocStr, "initWithData:encoding:", dataObj, LG_NSUTF8StringEncoding);
    CFRelease(result);
    if (!outStr) return nil;
    return msg_id_0(outStr, "autorelease");
}

static void LGKeychainWrite(const char *accountCStr, id value) {
    id baseKeys[3] = {
        (id)kSecClass,
        (id)kSecAttrService,
        (id)kSecAttrAccount,
    };
    id baseVals[3] = {
        (id)kSecClassGenericPassword,
        lg_str(kLGKeychainService),
        lg_str(accountCStr),
    };
    id baseQuery = lg_dict(baseVals, baseKeys, 3);
    if (baseQuery) {
        SecItemDelete((CFDictionaryRef)baseQuery);
    }
    if (!value || !lg_is_kind(value, "NSString")) return;

    id data = msg_id_uint(value, "dataUsingEncoding:", LG_NSUTF8StringEncoding);
    if (!data) return;

    id addKeys[5] = {
        (id)kSecClass,
        (id)kSecAttrService,
        (id)kSecAttrAccount,
        (id)kSecAttrAccessible,
        (id)kSecValueData,
    };
    id addVals[5] = {
        (id)kSecClassGenericPassword,
        lg_str(kLGKeychainService),
        lg_str(accountCStr),
        (id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        data,
    };
    id addQuery = lg_dict(addVals, addKeys, 5);
    if (addQuery) {
        SecItemAdd((CFDictionaryRef)addQuery, NULL);
    }
}

static id LGGetOrCreateDeviceID(void) {
    id existing = LGKeychainRead(kLGAccountDeviceID);
    if (existing && msg_uint_0(existing, "length") >= 8) {
        return existing;
    }
    id uuid = msg_id_0((id)lg_cls("NSUUID"), "UUID");
    id fresh = msg_id_0(uuid, "UUIDString");
    if (fresh) {
        LGKeychainWrite(kLGAccountDeviceID, fresh);
    }
    return fresh;
}

/* =========================================================================
 * HMAC-SHA256 & Signed Payload Validation
 * ========================================================================= */

static void LGHmacSha256HexCStr(const char *secret, const char *message, char outHex[65]) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, secret, strlen(secret), message, strlen(message), digest);
    static const char hexChars[] = "0123456789abcdef";
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        outHex[i * 2]     = hexChars[(digest[i] >> 4) & 0xF];
        outHex[i * 2 + 1] = hexChars[digest[i] & 0xF];
    }
    outHex[64] = '\0';
}

static BOOL LGConstantTimeEqualCStr(const char *a, const char *b) {
    if (!a || !b) return NO;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb) return NO;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static BOOL LGSafeBool(id val) {
    if (!val) return NO;
    id nsNull = msg_id_0((id)lg_cls("NSNull"), "null");
    if (val == nsNull) return NO;
    if (msg_bool_sel(val, "respondsToSelector:", lg_sel("boolValue"))) {
        return msg_bool_0(val, "boolValue");
    }
    return NO;
}

static long long LGSafeLongLong(id val) {
    if (!val) return 0;
    id nsNull = msg_id_0((id)lg_cls("NSNull"), "null");
    if (val == nsNull) return 0;
    if (msg_bool_sel(val, "respondsToSelector:", lg_sel("longLongValue"))) {
        return msg_ll_0(val, "longLongValue");
    }
    return 0;
}

static id LGDictObj(id dict, const char *key) {
    return msg_id_1(dict, "objectForKey:", lg_str(key));
}

static long long LGNowUnixSeconds(void) {
    id now = msg_id_0((id)lg_cls("NSDate"), "date");
    return (long long)msg_dbl_0(now, "timeIntervalSince1970");
}

static id LGValidateSignedPayload(id dict) {
    if (!lg_is_kind(dict, "NSDictionary")) return nil;
    if (!LGSafeBool(LGDictObj(dict, "valid"))) return nil;

    id keyObj      = LGDictObj(dict, "key");
    id deviceIDObj = LGDictObj(dict, "device_id");
    id archObj     = LGDictObj(dict, "arch");
    id sigObj      = LGDictObj(dict, "sig");
    id rvasObj     = LGDictObj(dict, "init_rvas");

    id key      = lg_is_kind(keyObj, "NSString") ? keyObj : nil;
    id deviceID = lg_is_kind(deviceIDObj, "NSString") ? deviceIDObj : nil;
    id arch     = lg_is_kind(archObj, "NSString") ? archObj : nil;
    id sig      = lg_is_kind(sigObj, "NSString") ? sigObj : nil;
    id rvas     = lg_is_kind(rvasObj, "NSArray") ? rvasObj : nil;

    long long expiresAt = LGSafeLongLong(LGDictObj(dict, "expires_at"));
    long long issuedAt  = LGSafeLongLong(LGDictObj(dict, "issued_at"));

    if (!key || msg_uint_0(key, "length") == 0 ||
        !deviceID || msg_uint_0(deviceID, "length") == 0 ||
        !arch || msg_uint_0(arch, "length") == 0 ||
        !sig || msg_uint_0(sig, "length") != 64 ||
        !rvas || msg_uint_0(rvas, "count") == 0) {
        return nil;
    }

    id localDeviceID = LGGetOrCreateDeviceID();
    if (!localDeviceID || !msg_bool_1(deviceID, "isEqualToString:", localDeviceID)) return nil;
    if (!msg_bool_1(arch, "isEqualToString:", lg_str(LGCurrentArchCStr()))) return nil;

    long long now = LGNowUnixSeconds();
    if (expiresAt > 0 && now >= expiresAt) return nil;

    id rvaCsv = msg_id_1(rvas, "componentsJoinedByString:", lg_str(","));
    const char *cKey  = msg_cstr_0(key, "UTF8String");
    const char *cDev  = msg_cstr_0(deviceID, "UTF8String");
    const char *cArch = msg_cstr_0(arch, "UTF8String");
    const char *cCsv  = msg_cstr_0(rvaCsv, "UTF8String");
    id sigLower       = msg_id_0(sig, "lowercaseString");
    const char *cSig  = msg_cstr_0(sigLower, "UTF8String");
    if (!cKey || !cDev || !cArch || !cCsv || !cSig) return nil;

    size_t canonLen = strlen(cKey) + strlen(cDev) + strlen(cArch) + strlen(cCsv) + 64;
    char *canonical = (char *)malloc(canonLen);
    if (!canonical) return nil;
    snprintf(canonical, canonLen, "%s|%s|%s|%lld|%lld|%s",
             cKey, cDev, cArch, expiresAt, issuedAt, cCsv);

    char secretBuf[256];
    LGGetSigningSecretCStr(secretBuf, sizeof(secretBuf));
    char expectedSig[65];
    LGHmacSha256HexCStr(secretBuf, canonical, expectedSig);
    LGSecureZero(secretBuf, sizeof(secretBuf));
    free(canonical);

    if (!LGConstantTimeEqualCStr(cSig, expectedSig)) {
        return nil;
    }
    return rvas;
}

static id LGLoadCachedTokenDict(void) {
    id raw = LGKeychainRead(kLGAccountToken);
    if (!raw || msg_uint_0(raw, "length") == 0) return nil;
    id data = msg_id_uint(raw, "dataUsingEncoding:", LG_NSUTF8StringEncoding);
    if (!data) return nil;
    id obj = msg_id_id_uint_ptr((id)lg_cls("NSJSONSerialization"),
                                "JSONObjectWithData:options:error:",
                                data, 0, NULL);
    return lg_is_kind(obj, "NSDictionary") ? obj : nil;
}

static void LGApplyValidatedTokenState(id dict) {
    if (!lg_is_kind(dict, "NSDictionary")) return;
    id keyObj = LGDictObj(dict, "key");
    if (lg_is_kind(keyObj, "NSString") && msg_uint_0(keyObj, "length") > 0) {
        id trimmed = lg_trim(keyObj);
        if (trimmed && msg_uint_0(trimmed, "length") > 0) {
            lg_assign_strong(&gLGActiveKey, trimmed);
            gLGHasActiveKey = 1;
        }
    }
    gLGActiveExpiresAt = LGSafeLongLong(LGDictObj(dict, "expires_at"));
    long long issuedAt = LGSafeLongLong(LGDictObj(dict, "issued_at"));
    if (issuedAt > gLGLastOnlineOK) {
        gLGLastOnlineOK = issuedAt;
    }
    gLGRevoked = NO;
}

static id LGGetActiveLicenseKey(void) {
    if (gLGRevoked) return nil;
    if (gLGActiveKey && msg_uint_0(gLGActiveKey, "length") > 0) {
        return gLGActiveKey;
    }
    id cached = LGLoadCachedTokenDict();
    if (LGValidateSignedPayload(cached)) {
        LGApplyValidatedTokenState(cached);
        return gLGActiveKey;
    }
    return nil;
}

/* =========================================================================
 * SnapKM UI Hooks (Copy Activated Code & Expiry)
 * ========================================================================= */

static void LGAddOpacityAnim(id view, double fromVal, double toVal, double duration) {
    id layer = msg_id_0(view, "layer");
    id anim = msg_id_1((id)lg_cls("CABasicAnimation"), "animationWithKeyPath:", lg_str("opacity"));
    if (!layer || !anim) return;
    msg_void_1(anim, "setFromValue:", msg_id_dbl((id)lg_cls("NSNumber"), "numberWithDouble:", fromVal));
    msg_void_1(anim, "setToValue:", msg_id_dbl((id)lg_cls("NSNumber"), "numberWithDouble:", toVal));
    msg_void_dbl(anim, "setDuration:", duration);
    msg_void_2(layer, "addAnimation:forKey:", anim, lg_str("lgFade"));
}

static void LGToastRemoveWork(void *ctx) {
    void *pool = objc_autoreleasePoolPush();
    id toast = (id)ctx;
    if (toast) {
        msg_void_0(toast, "removeFromSuperview");
        objc_release(toast);
    }
    objc_autoreleasePoolPop(pool);
}

static void LGToastFadeOutWork(void *ctx) {
    void *pool = objc_autoreleasePoolPush();
    id toast = (id)ctx;
    if (toast) {
        LGAddOpacityAnim(toast, 1.0, 0.0, 0.25);
        msg_void_dbl(toast, "setAlpha:", 0.0);
        dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                         dispatch_get_main_queue(), toast, LGToastRemoveWork);
    }
    objc_autoreleasePoolPop(pool);
}

static void LGShowCopiedToastOnController(id vc, id text) {
    if (!lg_is_kind(vc, "UIViewController")) return;
    id host = msg_id_0(vc, "view");
    if (!host) return;

    id toast = lg_alloc_init("UILabel");
    if (!toast) return;
    msg_void_1(toast, "setText:", text);
    msg_void_int(toast, "setTextAlignment:", LG_NSTextAlignmentCenter);
    msg_void_1(toast, "setTextColor:", msg_id_0((id)lg_cls("UIColor"), "whiteColor"));
    msg_void_1(toast, "setBackgroundColor:",
               msg_id_dbl4((id)lg_cls("UIColor"), "colorWithRed:green:blue:alpha:",
                           0.10, 0.10, 0.14, 0.90));
    msg_void_1(toast, "setFont:",
               msg_id_dbl2((id)lg_cls("UIFont"), "systemFontOfSize:weight:",
                           14.0, UIFontWeightSemibold));
    msg_void_dbl(msg_id_0(toast, "layer"), "setCornerRadius:", 16.0);
    msg_void_bool(toast, "setClipsToBounds:", YES);

    CGRect hostBounds = msg_rect_0(host, "bounds");
    double maxW = hostBounds.size.width - 64.0;
    if (maxW < 140.0) maxW = 140.0;
    CGSize textSize = msg_size_size(toast, "sizeThatFits:", CGSizeMake(maxW - 32.0, 44.0));
    double w = textSize.width + 36.0;
    if (w < 150.0) w = 150.0;
    if (w > maxW) w = maxW;
    double h = 38.0;
    LGEdgeInsets insets = msg_insets_0(host, "safeAreaInsets");
    msg_void_rect(toast, "setFrame:",
                  CGRectMake((hostBounds.size.width - w) * 0.5, insets.top + 16.0, w, h));
    msg_void_uint(toast, "setAutoresizingMask:", LG_UIViewAutoresizingFlexibleLR);
    msg_void_1(host, "addSubview:", toast);

    LGAddOpacityAnim(toast, 0.0, 1.0, 0.20);
    msg_void_dbl(toast, "setAlpha:", 1.0);

    /* Transfer owned +1 reference of toast into delayed fade-out callback */
    dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.4 * NSEC_PER_SEC)),
                     dispatch_get_main_queue(), toast, LGToastFadeOutWork);
}

static void LGSwizzledCopyActivatedCode(id self, SEL _cmd, id sender) {
    void *pool = objc_autoreleasePoolPush();
    if (lg_is_kind(sender, "UISwitch")) {
        msg_void_bool2(sender, "setOn:animated:", YES, NO);
    }

    id code = LGGetActiveLicenseKey();
    if (code && msg_uint_0(code, "length") > 0) {
        id pb = msg_id_0((id)lg_cls("UIPasteboard"), "generalPasteboard");
        msg_void_1(pb, "setString:", code);
        if (lg_is_kind(self, "UIViewController")) {
            /* "تم نسخ الكود" in UTF-8 */
            LGShowCopiedToastOnController(self, lg_str("\xd8\xaa\xd9\x85 \xd9\x86\xd8\xb3\xd8\xae \xd8\xa7\xd9\x84\xd9\x83\xd9\x88\xd8\xaf"));
        }
        objc_autoreleasePoolPop(pool);
        return;
    }

    if (gOrigCopyActivatedCode) {
        gOrigCopyActivatedCode(self, _cmd, sender);
    }
    objc_autoreleasePoolPop(pool);
}

static long long LGSwizzledBrandingExpiresAt(id self, SEL _cmd) {
    if (gLGRevoked) {
        return 0;
    }
    if (gLGActiveExpiresAt > 0) {
        return gLGActiveExpiresAt;
    }
    long long orig = gOrigBrandingExpiresAt ? gOrigBrandingExpiresAt(self, _cmd) : 0;
    if (orig > 0) {
        return orig;
    }
    if (gLGActivated && gLGHasActiveKey) {
        return 4102444800LL; /* 2100-01-01 UTC */
    }
    return 0;
}

/* =========================================================================
 * Native Snapchat Add-Friends Compatibility (Minimal Production Hooks)
 * Preserves 100% native Snapchat Add Friends / Quick Add / Search UI while
 * transparently retrying failed gRPC add requests with compatible addSource
 * values (ADDED_BY_ADDED_ME_BACK / ADDED_BY_USERNAME). Zero extra UI, zero
 * UIKit swizzles, zero runtime class scanning.
 * ========================================================================= */

typedef id   (*LGUpdateReqAddFactoryIMP)(id, SEL, id, long long, long long, long long, id, id, id, id, id, id);
typedef void (*LGGRPCAddFriendIMP)(id, SEL, id, id, id);
typedef void (*LGGRPCHandleRespIMP)(id, SEL, id, id, id, id);

static LGUpdateReqAddFactoryIMP gOrigUpdateReqAddFactory = NULL;
static LGGRPCAddFriendIMP       gOrigGRPCAddFriend       = NULL;
static LGGRPCHandleRespIMP      gOrigGRPCHandleAddResp   = NULL;

static pthread_mutex_t gLGAddMutex          = PTHREAD_MUTEX_INITIALIZER;
static id              gLGLastAddSnap       = nil;
static long long       gLGLastAddOrigSrc    = -1;
static long long       gLGLastAddUsedSrc    = -1;
static int             gLGLastAddRetryStage = 0;

static long long LGResolveAddSourceByName(const char *name) {
    if (!name) return 0;
    Class reqCls = lg_cls("SCSnapchattersUpdateDataRequest");
    if (!reqCls || !msg_bool_sel((id)reqCls, "respondsToSelector:", lg_sel("addSourceTypeForAddSource:"))) {
        return 0;
    }
    return ((long long (*)(id, SEL, id))objc_msgSend)(
        (id)reqCls, lg_sel("addSourceTypeForAddSource:"), lg_str(name));
}

static id LGSwizzledUpdateReqAddFactory(id self, SEL _cmd, id snap, long long addSource,
                                        long long placement, long long cellIndex,
                                        id snapId, id compositeStoryId, id placementInfo,
                                        id selectedShortcutId, id sectionName, id pageSessionId) {
    pthread_mutex_lock(&gLGAddMutex);
    id oldSnap = gLGLastAddSnap;
    gLGLastAddSnap       = snap ? objc_retain(snap) : nil;
    gLGLastAddOrigSrc    = addSource;
    gLGLastAddUsedSrc    = addSource;
    gLGLastAddRetryStage = 0;
    pthread_mutex_unlock(&gLGAddMutex);
    if (oldSnap) objc_release(oldSnap);

    return gOrigUpdateReqAddFactory
               ? gOrigUpdateReqAddFactory(self, _cmd, snap, addSource, placement, cellIndex,
                                          snapId, compositeStoryId, placementInfo,
                                          selectedShortcutId, sectionName, pageSessionId)
               : nil;
}

static void LGSwizzledGRPCAddFriend(id self, SEL _cmd, id req, id queue, id handler) {
    void *pool = objc_autoreleasePoolPush();
    id snap = (req && msg_bool_sel(req, "respondsToSelector:", lg_sel("snapchatter")))
                  ? msg_id_0(req, "snapchatter")
                  : nil;
    long long src = (req && msg_bool_sel(req, "respondsToSelector:", lg_sel("addSource")))
                        ? msg_ll_0(req, "addSource")
                        : -1;
    if (snap) {
        pthread_mutex_lock(&gLGAddMutex);
        id oldSnap = gLGLastAddSnap;
        gLGLastAddSnap       = objc_retain(snap);
        gLGLastAddOrigSrc    = src;
        gLGLastAddUsedSrc    = src;
        gLGLastAddRetryStage = 0;
        pthread_mutex_unlock(&gLGAddMutex);
        if (oldSnap) objc_release(oldSnap);
    }
    objc_autoreleasePoolPop(pool);

    if (gOrigGRPCAddFriend) {
        gOrigGRPCAddFriend(self, _cmd, req, queue, handler);
    }
}

static void LGSwizzledGRPCHandleAddResp(id self, SEL _cmd, id resp, id err, id queue, id completionBlock) {
    void *pool = objc_autoreleasePoolPush();

    id desc = resp ? msg_id_0(resp, "description") : nil;
    BOOL hasSuccess = (!err) && desc && msg_bool_1(desc, "containsString:", lg_str("successes {"));
    BOOL hasFailure = (err != nil) ||
                      (desc && msg_bool_1(desc, "containsString:", lg_str("failures {"))) ||
                      (resp != nil && !hasSuccess);

    if (hasFailure && gOrigGRPCAddFriend) {
        id snap = nil;
        long long origSrc = -1;
        long long usedSrc = -1;
        int stage = 0;

        pthread_mutex_lock(&gLGAddMutex);
        snap    = gLGLastAddSnap ? objc_retain(gLGLastAddSnap) : nil;
        origSrc = gLGLastAddOrigSrc;
        usedSrc = gLGLastAddUsedSrc;
        stage   = gLGLastAddRetryStage;
        pthread_mutex_unlock(&gLGAddMutex);

        long long retrySrc = 0;
        int nextStage = stage;
        if (snap && stage < 2) {
            long long addedMeBack = LGResolveAddSourceByName("ADDED_BY_ADDED_ME_BACK");
            long long byUsername  = LGResolveAddSourceByName("ADDED_BY_USERNAME");
            if (stage == 0 && addedMeBack > 0 && addedMeBack != origSrc && addedMeBack != usedSrc) {
                retrySrc = addedMeBack;
                nextStage = 1;
            } else if (byUsername > 0 && byUsername != origSrc && byUsername != usedSrc) {
                retrySrc = byUsername;
                nextStage = 2;
            }
        }

        if (snap && retrySrc > 0) {
            Class addReqCls = lg_cls("SCSnapchattersUpdateDataRequestAdd");
            id reqAlloc = addReqCls ? msg_id_0((id)addReqCls, "alloc") : nil;
            id retryReq = reqAlloc
                              ? ((id (*)(id, SEL, id, long long, long long, long long, id, id, id, id, id, id))objc_msgSend)(
                                    reqAlloc,
                                    lg_sel("initWithSnapchatter:addSource:placement:cellIndex:snapId:compositeStoryId:placementInfo:selectedShortcutId:sectionName:pageSessionId:"),
                                    snap, retrySrc, 0LL, 0LL, nil, nil, nil, nil, nil, nil)
                              : nil;
            if (retryReq) {
                pthread_mutex_lock(&gLGAddMutex);
                gLGLastAddRetryStage = nextStage;
                gLGLastAddUsedSrc    = retrySrc;
                pthread_mutex_unlock(&gLGAddMutex);

                gOrigGRPCAddFriend(self,
                                   lg_sel("addFriendWithUpdateRequest:completionQueue:completionHandler:"),
                                   retryReq, queue, completionBlock);
                objc_release(retryReq);
                objc_release(snap);
                objc_autoreleasePoolPop(pool);
                return;
            }
        }
        if (snap) objc_release(snap);
    }

    objc_autoreleasePoolPop(pool);
    if (gOrigGRPCHandleAddResp) {
        gOrigGRPCHandleAddResp(self, _cmd, resp, err, queue, completionBlock);
    }
}

static void LGInstallSnapKMHooks(void) {
    if (!gOrigCopyActivatedCode) {
        Class kmCls = lg_cls("KMController");
        if (kmCls) {
            Method m = class_getInstanceMethod(kmCls, lg_sel("copyActivatedCode:"));
            if (m) {
                gOrigCopyActivatedCode = (LGCopyCodeIMP)method_setImplementation(m, (IMP)LGSwizzledCopyActivatedCode);
            }
        }
    }
    if (!gOrigBrandingExpiresAt) {
        Class brandCls = lg_cls("SKBranding");
        if (brandCls) {
            Method m = class_getInstanceMethod(brandCls, lg_sel("expiresAt"));
            if (m) {
                gOrigBrandingExpiresAt = (LGExpiresAtIMP)method_setImplementation(m, (IMP)LGSwizzledBrandingExpiresAt);
            }
        }
    }
    Class reqCls = lg_cls("SCSnapchattersUpdateDataRequest");
    if (reqCls && !gOrigUpdateReqAddFactory) {
        Class meta = object_getClass((id)reqCls);
        Method m = meta ? class_getInstanceMethod(meta, lg_sel("addWithSnapchatter:addSource:placement:cellIndex:snapId:compositeStoryId:placementInfo:selectedShortcutId:sectionName:pageSessionId:")) : NULL;
        if (m) {
            gOrigUpdateReqAddFactory = (LGUpdateReqAddFactoryIMP)method_setImplementation(m, (IMP)LGSwizzledUpdateReqAddFactory);
        }
    }
    Class grpcCls = lg_cls("SCSnapchattersGRPCUpdateService");
    if (grpcCls) {
        if (!gOrigGRPCAddFriend) {
            Method m = class_getInstanceMethod(grpcCls, lg_sel("addFriendWithUpdateRequest:completionQueue:completionHandler:"));
            if (m) {
                gOrigGRPCAddFriend = (LGGRPCAddFriendIMP)method_setImplementation(m, (IMP)LGSwizzledGRPCAddFriend);
            }
        }
        if (!gOrigGRPCHandleAddResp) {
            Method m = class_getInstanceMethod(grpcCls, lg_sel("_handleAddFriendWithFriendsActionResponse:error:callbackQueue:completionBlock:"));
            if (m) {
                gOrigGRPCHandleAddResp = (LGGRPCHandleRespIMP)method_setImplementation(m, (IMP)LGSwizzledGRPCHandleAddResp);
            }
        }
    }
}

/* =========================================================================
 * SnapKM Activator (Invokes Server-Supplied Initializer RVAs)
 * ========================================================================= */

typedef void (*LGInitFunc)(int argc, const char **argv, const char **envp, const char **apple, void *vars);

static intptr_t LGFindSnapKMSlide(BOOL *foundOut) {
    /* Primary: because LicenseGate is merged directly inside SnapKM, dladdr on our
       own entry function returns SnapKM's exact Mach-O header base (vmaddr == 0). */
    Dl_info dli;
    if (dladdr((const void *)&LGEntryConstructor, &dli) != 0 && dli.dli_fbase != NULL) {
        if (foundOut) *foundOut = YES;
        return (intptr_t)dli.dli_fbase;
    }

    /* Fallback: scan loaded dyld images */
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (strstr(name, "SnapKM.framework/SnapKM") != NULL) {
            if (foundOut) *foundOut = YES;
            return _dyld_get_image_vmaddr_slide(i);
        }
    }
    if (foundOut) *foundOut = NO;
    return 0;
}

static void LGActivateSnapKMOnce(void *ctx) {
    id rvaStrings = (id)ctx;
    if (!lg_is_kind(rvaStrings, "NSArray")) return;

    BOOL found = NO;
    intptr_t slide = LGFindSnapKMSlide(&found);
    if (!found) {
        fprintf(stderr, "[LicenseGate] SnapKM image not found in dyld\n");
        return;
    }

    /* Preserve Snapchat's native Add Friends / Quick Add button & screen:
       SnapKM's _init_friends hijacks -[SIGHeaderButtonOption trigger] to show a
       custom accept-only popup (SKFriendRequestsVC). Skipping _init_friends and
       guarding the original IMPs keeps 100% native Snapchat Add Friends & Quick Add. */
#if __has_feature(ptrauth_calls)
    const unsigned long long kSnapKMInitFriendsRVA = 0x64fbcULL; /* arm64e _init_friends */
#else
    const unsigned long long kSnapKMInitFriendsRVA = 0x5f754ULL; /* arm64  _init_friends */
#endif
    Class clsHeaderOpt  = lg_cls("SIGHeaderButtonOption");
    Class clsHeaderView = lg_cls("SIGHeaderButtonOptionView");
    Method mOrigTrigger = clsHeaderOpt  ? class_getInstanceMethod(clsHeaderOpt,  lg_sel("trigger"))        : NULL;
    Method mOrigLayout  = clsHeaderView ? class_getInstanceMethod(clsHeaderView, lg_sel("layoutSubviews")) : NULL;
    IMP origTriggerIMP  = mOrigTrigger  ? method_getImplementation(mOrigTrigger) : NULL;
    IMP origLayoutIMP   = mOrigLayout   ? method_getImplementation(mOrigLayout)  : NULL;

    unsigned long count = msg_uint_0(rvaStrings, "count");
    unsigned long executed = 0;
    for (unsigned long i = 0; i < count; i++) {
        id rvaStr = msg_id_uint(rvaStrings, "objectAtIndex:", i);
        if (!lg_is_kind(rvaStr, "NSString")) continue;
        const char *utf8 = msg_cstr_0(rvaStr, "UTF8String");
        if (!utf8) continue;
        unsigned long long rva = strtoull(utf8, NULL, 16);
        if (rva == 0 || rva == kSnapKMInitFriendsRVA) continue;

        uintptr_t addr = (uintptr_t)slide + (uintptr_t)rva;
        void *rawPtr = (void *)addr;
#if __has_feature(ptrauth_calls)
        rawPtr = ptrauth_sign_unauthenticated(rawPtr, ptrauth_key_function_pointer, 0);
#endif
        LGInitFunc fn = (LGInitFunc)rawPtr;
        fn(0, NULL, NULL, NULL, NULL);
        executed++;
    }

    if (mOrigTrigger && origTriggerIMP && method_getImplementation(mOrigTrigger) != origTriggerIMP) {
        method_setImplementation(mOrigTrigger, origTriggerIMP);
    }
    if (mOrigLayout && origLayoutIMP && method_getImplementation(mOrigLayout) != origLayoutIMP) {
        method_setImplementation(mOrigLayout, origLayoutIMP);
    }

    gLGActivated = YES;
    LGInstallSnapKMHooks();
    fprintf(stderr, "[LicenseGate] SnapKM activated (%lu/%lu initializers; native Add Friends preserved)\n",
            executed, count);
}

static void LGActivateSnapKM(id rvaStrings) {
    static dispatch_once_t onceToken = 0;
    dispatch_once_f(&onceToken, rvaStrings, LGActivateSnapKMOnce);
}

/* =========================================================================
 * Byte-Level Anti-Tamper Integrity Seal, Anti-Debug & Permanent HWID Ban
 * ========================================================================= */

typedef struct __attribute__((packed)) {
    uint8_t  magic[8];          /* "LGSEAL10" */
    uint32_t text_start;        /* 0x1800 (skips ESign-rewritten Mach-O header) */
    uint32_t text_len;          /* host __TEXT filesize - 0x1800 */
    uint32_t lg_text_rva;       /* __LG_TEXT vmaddr */
    uint32_t lg_text_len;       /* __LG_TEXT filesize */
    uint8_t  xor_mask[32];      /* random per-build 32-byte XOR mask */
    uint8_t  masked_sha256[32]; /* SHA256(__TEXT[0x1800:] || __LG_TEXT) ^ xor_mask */
} LGIntegritySeal;

__attribute__((used))
static volatile LGIntegritySeal gLGIntegritySeal = {
    { 'L', 'G', 'S', 'E', 'A', 'L', '1', '0' },
    0, 0, 0, 0,
    { 0 },
    { 0 }
};

static BOOL LGCaseInsensitiveContains(const char *haystack, const char *needle) {
    if (!haystack || !needle || !needle[0]) return NO;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            char a = p[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
            i++;
        }
        if (i == nlen) return YES;
    }
    return NO;
}

static BOOL LGDetectDebuggerOrTools(const char **reasonOut) {
    /* 1. Active debugger check via sysctl P_TRACED */
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    struct kinfo_proc info;
    memset(&info, 0, sizeof(info));
    size_t size = sizeof(info);
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
        if ((info.kp_proc.p_flag & P_TRACED) != 0) {
            if (reasonOut) *reasonOut = "debugger_attached";
            return YES;
        }
    }

    /* 2. Known reverse-engineering / instrumentation dylibs */
    static const char *const kBadImgs[5] = {
        "FridaGadget",
        "frida-agent",
        "SSLKillSwitch",
        "Cycript",
        "RevealServer",
    };
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        for (int k = 0; k < 5; k++) {
            if (LGCaseInsensitiveContains(name, kBadImgs[k])) {
                if (reasonOut) *reasonOut = "reverse_tool_loaded";
                return YES;
            }
        }
    }
    return NO;
}

static BOOL LGComputeRuntimeHashHex(char hexOut[65]) {
    if (hexOut) hexOut[0] = '\0';

    BOOL found = NO;
    intptr_t base = LGFindSnapKMSlide(&found);
    if (!found || base == 0) return NO;

    uint32_t textStart = gLGIntegritySeal.text_start;
    uint32_t textLen   = gLGIntegritySeal.text_len;
    uint32_t lgRva     = gLGIntegritySeal.lg_text_rva;
    uint32_t lgLen     = gLGIntegritySeal.lg_text_len;

    if (textStart != 0x1800u || textLen < 0x4000u || lgRva == 0u || lgLen < 0x1000u) {
        return NO;
    }

    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, (const void *)((uintptr_t)base + (uintptr_t)textStart), (CC_LONG)textLen);
    CC_SHA256_Update(&ctx, (const void *)((uintptr_t)base + (uintptr_t)lgRva), (CC_LONG)lgLen);
    CC_SHA256_Final(digest, &ctx);

    static const char hexDigits[16] = "0123456789abcdef";
    char localHex[65];
    for (int i = 0; i < 32; i++) {
        localHex[i * 2]     = hexDigits[(digest[i] >> 4) & 0x0f];
        localHex[i * 2 + 1] = hexDigits[digest[i] & 0x0f];
    }
    localHex[64] = '\0';
    memcpy(gLGCachedBinaryHashHex, localHex, 65);
    if (hexOut) memcpy(hexOut, localHex, 65);

    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) {
        uint8_t expected = gLGIntegritySeal.masked_sha256[i] ^ gLGIntegritySeal.xor_mask[i];
        diff |= (uint8_t)(digest[i] ^ expected);
    }
    return (diff == 0);
}

static void LGHardCrashWork(void *unused) {
    (void)unused;
    __builtin_trap();
    *(volatile uint64_t *)0 = 0xDEADBEEF00000001ULL;
    _exit(137);
}

static id LGBuildEndpointURL(const char *path) {
    char urlBuf[320];
    LGGetServerURLCStr(urlBuf, sizeof(urlBuf));
    id baseUrl = lg_trim(lg_str(urlBuf));
    LGSecureZero(urlBuf, sizeof(urlBuf));
    while (baseUrl && msg_bool_1(baseUrl, "hasSuffix:", lg_str("/"))) {
        unsigned long len = msg_uint_0(baseUrl, "length");
        baseUrl = msg_id_uint(baseUrl, "substringToIndex:", len - 1);
    }
    id full = baseUrl ? msg_id_1(baseUrl, "stringByAppendingString:", lg_str(path)) : nil;
    return full ? msg_id_1((id)lg_cls("NSURL"), "URLWithString:", full) : nil;
}

typedef struct {
    char reason[64];
    char key[128];
} LGTamperReportArgs;

static void LGFireTamperReportWork(void *raw) {
    void *pool = objc_autoreleasePoolPush();
    LGTamperReportArgs *args = (LGTamperReportArgs *)raw;
    const char *reason = (args && args->reason[0]) ? args->reason : "binary_modified";
    const char *cKey   = (args && args->key[0]) ? args->key : "";

    id url = LGBuildEndpointURL("/api/tamper");
    if (url) {
        id devID = LGGetOrCreateDeviceID();
        const char *cDev  = devID ? msg_cstr_0(devID, "UTF8String") : "";
        const char *cArch = LGCurrentArchCStr();
        const char *cHash = gLGCachedBinaryHashHex[0] ? gLGCachedBinaryHashHex : "";
        long long ts = LGNowUnixSeconds();

        char canonical[512];
        snprintf(canonical, sizeof(canonical), "TAMPER|%s|%s|%s|%s|%s|%lld",
                 cDev ? cDev : "", cKey, cArch, reason, cHash, ts);
        char secretBuf[256];
        LGGetSigningSecretCStr(secretBuf, sizeof(secretBuf));
        char sigHex[65];
        LGHmacSha256HexCStr(secretBuf, canonical, sigHex);
        LGSecureZero(secretBuf, sizeof(secretBuf));

        id keys[7] = {
            lg_str("device_id"), lg_str("key"), lg_str("arch"),
            lg_str("reason"), lg_str("binary_hash"), lg_str("ts"), lg_str("sig"),
        };
        id vals[7] = {
            devID ? devID : lg_str(""),
            lg_str(cKey),
            lg_str(cArch),
            lg_str(reason),
            lg_str(cHash),
            ((id (*)(id, SEL, long long))objc_msgSend)((id)lg_cls("NSNumber"), lg_sel("numberWithLongLong:"), ts),
            lg_str(sigHex),
        };
        id body = lg_dict(vals, keys, 7);
        id jsonBody = body ? msg_id_id_uint_ptr((id)lg_cls("NSJSONSerialization"),
                                                "dataWithJSONObject:options:error:",
                                                body, 0, NULL)
                           : nil;
        if (jsonBody) {
            id req = msg_id_id_uint_dbl((id)lg_cls("NSMutableURLRequest"),
                                        "requestWithURL:cachePolicy:timeoutInterval:",
                                        url, LG_NSURLRequestReloadIgnoringLocalAndRemoteCache, 5.0);
            msg_void_1(req, "setHTTPMethod:", lg_str("POST"));
            msg_void_2(req, "setValue:forHTTPHeaderField:", lg_str("application/json"), lg_str("Content-Type"));
            msg_void_1(req, "setHTTPBody:", jsonBody);
            id task = msg_id_1(LGSharedNoCacheSession(), "dataTaskWithRequest:", req);
            if (task) msg_void_0(task, "resume");
        }
    }

    if (args) free(args);
    objc_autoreleasePoolPop(pool);
}

static void LGTriggerTamperBanAndCrash(const char *reason, const char *actualHashHex) {
    if (actualHashHex && actualHashHex[0]) {
        snprintf(gLGCachedBinaryHashHex, sizeof(gLGCachedBinaryHashHex), "%.64s", actualHashHex);
    }
    if (!__sync_bool_compare_and_swap(&gLGTamperTriggered, 0, 1)) {
        return;
    }

    LGTamperReportArgs *args = (LGTamperReportArgs *)calloc(1, sizeof(LGTamperReportArgs));
    if (args) {
        if (reason && reason[0]) {
            snprintf(args->reason, sizeof(args->reason), "%.63s", reason);
        }
        id activeKey = LGGetActiveLicenseKey();
        if (activeKey) {
            const char *utf8 = msg_cstr_0(activeKey, "UTF8String");
            if (utf8 && utf8[0]) {
                snprintf(args->key, sizeof(args->key), "%.127s", utf8);
            }
        }
    }

    gLGRevoked = YES;
    gLGBanned = YES;
    gLGHasActiveKey = 0;
    LGKeychainWrite(kLGAccountToken, nil);

    dispatch_async_f(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0),
                     args, LGFireTamperReportWork);

    /* Allow ~750ms for the signed tamper-ban HTTPS request to hit Cloudflare, then hard trap */
    dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(750 * NSEC_PER_MSEC)),
                     dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0),
                     NULL, LGHardCrashWork);
}

static BOOL LGVerifyIntegrityOrDie(void) {
    const char *toolReason = NULL;
    if (LGDetectDebuggerOrTools(&toolReason)) {
        char hex[65];
        LGComputeRuntimeHashHex(hex);
        LGTriggerTamperBanAndCrash(toolReason ? toolReason : "debugger_attached", hex);
        return NO;
    }
    char hex[65];
    if (!LGComputeRuntimeHashHex(hex)) {
        LGTriggerTamperBanAndCrash("binary_modified", hex);
        return NO;
    }
    return YES;
}

/* =========================================================================
 * Network Verification & Forced Update (No-Cache Ephemeral NSURLSession)
 * ========================================================================= */

typedef void (*LGVerifyCallback)(id validDict, id errorMsg, BOOL forceRevoke, void *userCtx);

typedef struct {
    LGVerifyCallback cb;
    void *userCtx;
    BOOL isUpdateCheck;
} LGVerifyTaskCtx;

typedef struct {
    LGVerifyCallback cb;
    void *userCtx;
    id validDict;
    id errorMsg;
    BOOL forceRevoke;
    BOOL applyState;
} LGVerifyMainDispatch;

static void LGVerifyMainWork(void *raw) {
    void *pool = objc_autoreleasePoolPush();
    LGVerifyMainDispatch *d = (LGVerifyMainDispatch *)raw;
    if (d->applyState && d->validDict) {
        LGApplyValidatedTokenState(d->validDict);
        gLGLastOnlineOK = LGNowUnixSeconds();
    }
    if (d->cb) {
        d->cb(d->validDict, d->errorMsg, d->forceRevoke, d->userCtx);
    }
    if (d->validDict) objc_release(d->validDict);
    if (d->errorMsg) objc_release(d->errorMsg);
    free(d);
    objc_autoreleasePoolPop(pool);
}

static void LGDispatchVerifyResult(LGVerifyCallback cb, void *userCtx,
                                   id validDict, id errorMsg,
                                   BOOL forceRevoke, BOOL applyState) {
    LGVerifyMainDispatch *d = (LGVerifyMainDispatch *)calloc(1, sizeof(LGVerifyMainDispatch));
    if (!d) return;
    d->cb = cb;
    d->userCtx = userCtx;
    d->validDict = validDict ? objc_retain(validDict) : nil;
    d->errorMsg = errorMsg ? objc_retain(errorMsg) : nil;
    d->forceRevoke = forceRevoke;
    d->applyState = applyState;
    dispatch_async_f(dispatch_get_main_queue(), d, LGVerifyMainWork);
}

static void LGURLSessionDidReceiveData(id self, SEL _cmd, id session, id dataTask, id data) {
    (void)self; (void)_cmd; (void)session;
    void *pool = objc_autoreleasePoolPush();
    if (dataTask && data) {
        id buf = objc_getAssociatedObject(dataTask, &kAssocTaskBuffer);
        if (buf) {
            objc_retain(buf);
            msg_void_1(buf, "appendData:", data);
            objc_release(buf);
        }
    }
    objc_autoreleasePoolPop(pool);
}

static void LGURLSessionTaskDidComplete(id self, SEL _cmd, id session, id task, id error) {
    (void)self; (void)_cmd; (void)session;
    void *pool = objc_autoreleasePoolPush();

    /* Retain associated objects BEFORE detaching them from task (non-ARC pure C). */
    id ctxVal = task ? objc_getAssociatedObject(task, &kAssocTaskCtx) : nil;
    id data   = task ? objc_getAssociatedObject(task, &kAssocTaskBuffer) : nil;
    if (ctxVal) objc_retain(ctxVal);
    if (data) objc_retain(data);

    if (task) {
        objc_setAssociatedObject(task, &kAssocTaskCtx, nil, OBJC_ASSOCIATION_ASSIGN);
        objc_setAssociatedObject(task, &kAssocTaskBuffer, nil, OBJC_ASSOCIATION_ASSIGN);
    }

    LGVerifyTaskCtx *tctx = ctxVal ? (LGVerifyTaskCtx *)msg_ptr_0(ctxVal, "pointerValue") : NULL;
    if (ctxVal) {
        objc_release(ctxVal);
        ctxVal = nil;
    }
    if (!tctx) {
        goto cleanup;
    }

    LGVerifyCallback cb = tctx->cb;
    void *userCtx = tctx->userCtx;
    BOOL isUpdateCheck = tctx->isUpdateCheck;
    free(tctx);

    if (error || !data || msg_uint_0(data, "length") == 0) {
        LGDispatchVerifyResult(cb, userCtx, nil,
                               lg_str("Network error. Check your internet connection."), NO, NO);
        goto cleanup;
    }

    id response = msg_id_0(task, "response");
    long statusCode = lg_is_kind(response, "NSHTTPURLResponse")
        ? msg_int_0(response, "statusCode")
        : 0;

    id dict = msg_id_id_uint_ptr((id)lg_cls("NSJSONSerialization"),
                                 "JSONObjectWithData:options:error:",
                                 data, 0, NULL);
    if (!lg_is_kind(dict, "NSDictionary")) {
        BOOL revoked = (!isUpdateCheck) && (statusCode == 401 || statusCode == 403);
        LGDispatchVerifyResult(cb, userCtx, nil, lg_str("Unexpected server response."), revoked, NO);
        goto cleanup;
    }

    id storeObj = LGDictObj(dict, "store_url");
    id storeStr = (lg_is_kind(storeObj, "NSString") && msg_uint_0(storeObj, "length") > 8) ? storeObj : nil;

    /* 1. Permanent Ban enforcement (Anti-Tamper) */
    if (LGSafeBool(LGDictObj(dict, "banned"))) {
        id errObj = LGDictObj(dict, "error");
        id errStr = lg_is_kind(errObj, "NSString") ? errObj : nil;
        LGEnforcePermanentBan(errStr);
        LGDispatchVerifyResult(cb, userCtx, nil, errStr, YES, NO);
        goto cleanup;
    }

    /* 2. Forced Update enforcement (HTTP 426 or update_required: true) */
    if (statusCode == 426 || LGSafeBool(LGDictObj(dict, "update_required"))) {
        id msgObj = LGDictObj(dict, "update_message");
        id msgStr = lg_is_kind(msgObj, "NSString") ? msgObj : nil;
        LGEnforceForcedUpdate(msgStr, storeStr);
        LGDispatchVerifyResult(cb, userCtx, nil, msgStr, NO, NO);
        goto cleanup;
    }

    /* 3. Pure update-check response (no update needed) */
    if (isUpdateCheck) {
        LGDispatchVerifyResult(cb, userCtx, dict, nil, NO, NO);
        goto cleanup;
    }

    id rvas = LGValidateSignedPayload(dict);
    if (rvas) {
        id rawAlloc = msg_id_0((id)lg_cls("NSString"), "alloc");
        id raw = msg_id_id_uint(rawAlloc, "initWithData:encoding:", data, LG_NSUTF8StringEncoding);
        if (raw) {
            if (msg_uint_0(raw, "length") > 0) {
                LGKeychainWrite(kLGAccountToken, raw);
            }
            objc_release(raw);
        }
        LGDispatchVerifyResult(cb, userCtx, dict, nil, NO, YES);
    } else {
        id errObj = LGDictObj(dict, "error");
        id err = lg_is_kind(errObj, "NSString") ? errObj : lg_str("Invalid or expired license key.");
        BOOL dictRevoked = LGSafeBool(LGDictObj(dict, "revoked"));
        BOOL dictExpired = LGSafeBool(LGDictObj(dict, "expired"));
        BOOL dictValid   = LGSafeBool(LGDictObj(dict, "valid"));
        long long expAt  = LGSafeLongLong(LGDictObj(dict, "expires_at"));
        long long now    = LGNowUnixSeconds();
        BOOL localExp    = (expAt > 0 && now >= expAt);
        BOOL revoked = dictRevoked || dictExpired || localExp ||
                       statusCode == 403 || statusCode == 401 ||
                       (!dictValid && statusCode >= 400 && statusCode < 500);
        LGDispatchVerifyResult(cb, userCtx, nil, err, revoked, NO);
    }

cleanup:
    if (data) objc_release(data);
    objc_autoreleasePoolPop(pool);
}

static void LGCreateSharedSessionOnce(void *unused) {
    (void)unused;
    LGEnsureDynamicClasses();
    id cfg = msg_id_0((id)lg_cls("NSURLSessionConfiguration"), "ephemeralSessionConfiguration");
    msg_void_uint(cfg, "setRequestCachePolicy:", LG_NSURLRequestReloadIgnoringLocalAndRemoteCache);
    msg_void_1(cfg, "setURLCache:", nil);
    msg_void_dbl(cfg, "setTimeoutIntervalForRequest:", 12.0);
    msg_void_dbl(cfg, "setTimeoutIntervalForResource:", 15.0);

    id del = lg_alloc_init("LGURLSessionDelegate");
    lg_assign_strong(&gLGSessionDelegate, del);
    if (del) objc_release(del);

    id session = msg_id_3((id)lg_cls("NSURLSession"),
                          "sessionWithConfiguration:delegate:delegateQueue:",
                          cfg, gLGSessionDelegate, nil);
    lg_assign_strong(&gLGSharedSession, session);
}

static id LGSharedNoCacheSession(void) {
    static dispatch_once_t onceToken = 0;
    dispatch_once_f(&onceToken, NULL, LGCreateSharedSessionOnce);
    return gLGSharedSession;
}

static void LGPostJSONToEndpoint(const char *endpoint, id bodyDict, BOOL isUpdateCheck,
                                 LGVerifyCallback cb, void *userCtx) {
    id url = LGBuildEndpointURL(endpoint);
    if (!url) {
        if (cb) cb(nil, lg_str("Invalid server URL configured."), NO, userCtx);
        return;
    }
    id jsonBody = bodyDict ? msg_id_id_uint_ptr((id)lg_cls("NSJSONSerialization"),
                                                "dataWithJSONObject:options:error:",
                                                bodyDict, 0, NULL)
                           : nil;
    if (!jsonBody) {
        if (cb) cb(nil, lg_str("Failed to encode request payload."), NO, userCtx);
        return;
    }

    id req = msg_id_id_uint_dbl((id)lg_cls("NSMutableURLRequest"),
                                "requestWithURL:cachePolicy:timeoutInterval:",
                                url, LG_NSURLRequestReloadIgnoringLocalAndRemoteCache, 12.0);
    msg_void_1(req, "setHTTPMethod:", lg_str("POST"));
    msg_void_2(req, "setValue:forHTTPHeaderField:", lg_str("application/json"), lg_str("Content-Type"));
    msg_void_2(req, "setValue:forHTTPHeaderField:", lg_str("no-cache, no-store"), lg_str("Cache-Control"));
    msg_void_1(req, "setHTTPBody:", jsonBody);

    id task = msg_id_1(LGSharedNoCacheSession(), "dataTaskWithRequest:", req);
    if (!task) {
        if (cb) cb(nil, lg_str("Failed to create request."), NO, userCtx);
        return;
    }

    LGVerifyTaskCtx *tctx = (LGVerifyTaskCtx *)calloc(1, sizeof(LGVerifyTaskCtx));
    if (!tctx) {
        if (cb) cb(nil, lg_str("Out of memory."), NO, userCtx);
        return;
    }
    tctx->cb = cb;
    tctx->userCtx = userCtx;
    tctx->isUpdateCheck = isUpdateCheck;

    id buf = msg_id_0((id)lg_cls("NSMutableData"), "data");
    id ctxVal = msg_id_ptr((id)lg_cls("NSValue"), "valueWithPointer:", tctx);
    objc_setAssociatedObject(task, &kAssocTaskBuffer, buf, OBJC_ASSOCIATION_RETAIN);
    objc_setAssociatedObject(task, &kAssocTaskCtx, ctxVal, OBJC_ASSOCIATION_RETAIN);
    msg_void_0(task, "resume");
}

static void LGVerifyKeyOnline(id licenseKey, BOOL checkOnly,
                              LGVerifyCallback cb, void *userCtx) {
    if (!LGVerifyIntegrityOrDie()) {
        if (cb) cb(nil, nil, YES, userCtx);
        return;
    }

    id trimmedKey = lg_trim(licenseKey);
    id devID = LGGetOrCreateDeviceID();
    id buildNum = ((id (*)(id, SEL, long long))objc_msgSend)(
        (id)lg_cls("NSNumber"), lg_sel("numberWithLongLong:"), (long long)LG_BUILD_NUMBER);
    id bodyKeys[7] = {
        lg_str("key"),
        lg_str("device_id"),
        lg_str("arch"),
        lg_str("check_only"),
        lg_str("build_number"),
        lg_str("app_version"),
        lg_str("binary_hash"),
    };
    id bodyVals[7] = {
        trimmedKey ? trimmedKey : lg_str(""),
        devID ? devID : lg_str(""),
        lg_str(LGCurrentArchCStr()),
        msg_id_bool((id)lg_cls("NSNumber"), "numberWithBool:", checkOnly),
        buildNum,
        lg_str(LG_APP_VERSION),
        lg_str(gLGCachedBinaryHashHex),
    };
    id body = lg_dict(bodyVals, bodyKeys, 7);
    LGPostJSONToEndpoint("/api/verify", body, NO, cb, userCtx);
}

static void LGCheckUpdateOnlineWithCallback(LGVerifyCallback cb, void *userCtx) {
    if (!LGVerifyIntegrityOrDie()) {
        if (cb) cb(nil, nil, YES, userCtx);
        return;
    }

    id devID = LGGetOrCreateDeviceID();
    id key = LGGetActiveLicenseKey();
    id buildNum = ((id (*)(id, SEL, long long))objc_msgSend)(
        (id)lg_cls("NSNumber"), lg_sel("numberWithLongLong:"), (long long)LG_BUILD_NUMBER);
    id bodyKeys[5] = {
        lg_str("device_id"),
        lg_str("arch"),
        lg_str("build_number"),
        lg_str("binary_hash"),
        lg_str("key"),
    };
    id bodyVals[5] = {
        devID ? devID : lg_str(""),
        lg_str(LGCurrentArchCStr()),
        buildNum,
        lg_str(gLGCachedBinaryHashHex),
        key ? key : lg_str(""),
    };
    id body = lg_dict(bodyVals, bodyKeys, 5);
    LGPostJSONToEndpoint("/api/check-update", body, YES, cb, userCtx);
}

static void LGCheckUpdateOnline(void) {
    LGCheckUpdateOnlineWithCallback(NULL, NULL);
}

/* =========================================================================
 * Blocking Activation UI (Dynamic LGActivationViewController)
 * ========================================================================= */

static void LGHideAfterDelayWork(void *unused) {
    (void)unused;
    void *pool = objc_autoreleasePoolPush();
    if (!gLGRevoked && !gLGUpdateRequired && !gLGBanned) {
        LGHideLockScreen();
    }
    objc_autoreleasePoolPop(pool);
}

static void LGOpenStoreURL(void) {
    void *pool = objc_autoreleasePoolPush();
    id urlStr = gLGStoreURL;
    if (!urlStr || msg_uint_0(urlStr, "length") < 8) {
        char buf[256];
        LGGetStoreURLCStr(buf, sizeof(buf));
        urlStr = lg_str(buf);
        LGSecureZero(buf, sizeof(buf));
    }
    id url = urlStr ? msg_id_1((id)lg_cls("NSURL"), "URLWithString:", urlStr) : nil;
    id app = msg_id_0((id)lg_cls("UIApplication"), "sharedApplication");
    if (app && url) {
        id emptyDict = msg_id_0((id)lg_cls("NSDictionary"), "dictionary");
        ((void (*)(id, SEL, id, id, id))objc_msgSend)(
            app, lg_sel("openURL:options:completionHandler:"), url, emptyDict, nil);
    }
    objc_autoreleasePoolPop(pool);
}

static void LGVC_onBuyCode(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    LGOpenStoreURL();
}

static void LGVC_applyMode(id self) {
    if (!self || !msg_bool_0(self, "isViewLoaded")) return;

    id titleLbl    = objc_getAssociatedObject(self, &kAssocTitleLabel);
    id subtitleLbl = objc_getAssociatedObject(self, &kAssocSubtitleLabel);
    id keyField    = objc_getAssociatedObject(self, &kAssocKeyField);
    id pasteBtn    = objc_getAssociatedObject(self, &kAssocPasteButton);
    id activateBtn = objc_getAssociatedObject(self, &kAssocActivateButton);
    id buyBtn      = objc_getAssociatedObject(self, &kAssocBuyButton);
    id statusLabel = objc_getAssociatedObject(self, &kAssocStatusLabel);

    if (gLGBanned) {
        /* "الجهاز محظور" */
        msg_void_1(titleLbl, "setText:", lg_str("\xd8\xa7\xd9\x84\xd8\xac\xd9\x87\xd8\xa7\xd8\xb2\x20\xd9\x85\xd8\xad\xd8\xb8\xd9\x88\xd8\xb1"));
        /* "تم حظر هذا الجهاز نهائياً بسبب التلاعب بالملف." */
        msg_void_1(subtitleLbl, "setText:", lg_str("\xd8\xaa\xd9\x85\x20\xd8\xad\xd8\xb8\xd8\xb1\x20\xd9\x87\xd8\xb0\xd8\xa7\x20\xd8\xa7\xd9\x84\xd8\xac\xd9\x87\xd8\xa7\xd8\xb2\x20\xd9\x86\xd9\x87\xd8\xa7\xd8\xa6\xd9\x8a\xd8\xa7\xd9\x8b\x20\xd8\xa8\xd8\xb3\xd8\xa8\xd8\xa8\x20\xd8\xa7\xd9\x84\xd8\xaa\xd9\x84\xd8\xa7\xd8\xb9\xd8\xa8\x20\xd8\xa8\xd8\xa7\xd9\x84\xd9\x85\xd9\x84\xd9\x81\x2e"));
        msg_void_bool(keyField, "setHidden:", YES);
        msg_void_bool(pasteBtn, "setHidden:", YES);
        msg_void_bool(activateBtn, "setHidden:", YES);
        msg_void_bool(buyBtn, "setHidden:", NO);
    } else if (gLGUpdateRequired) {
        /* "تحديث إجباري" */
        msg_void_1(titleLbl, "setText:", lg_str("\xd8\xaa\xd8\xad\xd8\xaf\xd9\x8a\xd8\xab\x20\xd8\xa5\xd8\xac\xd8\xa8\xd8\xa7\xd8\xb1\xd9\x8a"));
        /* Default: "يتوفر تحديث إجباري جديد، يرجى التحديث للمتابعة." */
        id upMsg = (gLGUpdateMessage && msg_uint_0(gLGUpdateMessage, "length") > 0)
                       ? gLGUpdateMessage
                       : lg_str("\xd9\x8a\xd8\xaa\xd9\x88\xd9\x81\xd8\xb1\x20\xd8\xaa\xd8\xad\xd8\xaf\xd9\x8a\xd8\xab\x20\xd8\xa5\xd8\xac\xd8\xa8\xd8\xa7\xd8\xb1\xd9\x8a\x20\xd8\xac\xd8\xaf\xd9\x8a\xd8\xaf\xd8\x8c\x20\xd9\x8a\xd8\xb1\xd8\xac\xd9\x89\x20\xd8\xa7\xd9\x84\xd8\xaa\xd8\xad\xd8\xaf\xd9\x8a\xd8\xab\x20\xd9\x84\xd9\x84\xd9\x85\xd8\xaa\xd8\xa7\xd8\xa8\xd8\xb9\xd8\xa9\x2e");
        msg_void_1(subtitleLbl, "setText:", upMsg);
        msg_void_bool(keyField, "setHidden:", YES);
        msg_void_bool(pasteBtn, "setHidden:", YES);
        msg_void_bool(activateBtn, "setHidden:", NO);
        /* "إعادة المحاولة" */
        msg_void_id_uint(activateBtn, "setTitle:forState:",
                         lg_str("\xd8\xa5\xd8\xb9\xd8\xa7\xd8\xaf\xd8\xa9\x20\xd8\xa7\xd9\x84\xd9\x85\xd8\xad\xd8\xa7\xd9\x88\xd9\x84\xd8\xa9"),
                         LG_UIControlStateNormal);
        msg_void_bool(buyBtn, "setHidden:", NO);
        msg_void_1(statusLabel, "setText:", lg_str(""));
    } else {
        /* "تفعيل الاشتراك" */
        msg_void_1(titleLbl, "setText:", lg_str("\xd8\xaa\xd9\x81\xd8\xb9\xd9\x8a\xd9\x84\x20\xd8\xa7\xd9\x84\xd8\xa7\xd8\xb4\xd8\xaa\xd8\xb1\xd8\xa7\xd9\x83"));
        /* "أدخل كود التفعيل لتشغيل التطبيق" */
        msg_void_1(subtitleLbl, "setText:", lg_str("\xd8\xa3\xd8\xaf\xd8\xae\xd9\x84\x20\xd9\x83\xd9\x88\xd8\xaf\x20\xd8\xa7\xd9\x84\xd8\xaa\xd9\x81\xd8\xb9\xd9\x8a\xd9\x84\x20\xd9\x84\xd8\xaa\xd8\xb4\xd8\xba\xd9\x8a\xd9\x84\x20\xd8\xa7\xd9\x84\xd8\xaa\xd8\xb7\xd8\xa8\xd9\x8a\xd9\x82"));
        msg_void_bool(keyField, "setHidden:", NO);
        msg_void_bool(pasteBtn, "setHidden:", NO);
        msg_void_bool(activateBtn, "setHidden:", NO);
        /* "تفعيل الكود" */
        msg_void_id_uint(activateBtn, "setTitle:forState:",
                         lg_str("\xd8\xaa\xd9\x81\xd8\xb9\xd9\x8a\xd9\x84\x20\xd8\xa7\xd9\x84\xd9\x83\xd9\x88\xd8\xaf"),
                         LG_UIControlStateNormal);
        msg_void_bool(buyBtn, "setHidden:", NO);
    }
}

static void LGRetryUpdateDone(id validDict, id errorMsg, BOOL forceRevoke, void *userCtx) {
    (void)errorMsg; (void)forceRevoke;
    id vc = (id)userCtx;
    if (!vc) return;

    id spinner     = objc_getAssociatedObject(vc, &kAssocSpinner);
    id activateBtn = objc_getAssociatedObject(vc, &kAssocActivateButton);
    msg_void_0(spinner, "stopAnimating");
    msg_void_bool(activateBtn, "setEnabled:", YES);
    msg_void_dbl(activateBtn, "setAlpha:", 1.0);

    if (validDict && !gLGBanned) {
        /* Admin lowered min_build — resume normal activation or unlock */
        gLGUpdateRequired = NO;
        LGVC_applyMode(vc);
        if (gLGActivated && !gLGRevoked) {
            LGHideLockScreen();
        }
    } else {
        /* Still outdated: stay locked on forced-update screen without unlocking */
        LGVC_applyMode(vc);
    }

    objc_release(vc);
}

static void LGActivateButtonVerifyDone(id validDict, id errorMsg, BOOL forceRevoke, void *userCtx) {
    (void)forceRevoke;
    id vc = (id)userCtx;
    if (!vc) return;

    id spinner     = objc_getAssociatedObject(vc, &kAssocSpinner);
    id activateBtn = objc_getAssociatedObject(vc, &kAssocActivateButton);
    id statusLabel = objc_getAssociatedObject(vc, &kAssocStatusLabel);

    msg_void_0(spinner, "stopAnimating");
    msg_void_bool(activateBtn, "setEnabled:", YES);
    msg_void_dbl(activateBtn, "setAlpha:", 1.0);

    if (gLGUpdateRequired || gLGBanned) {
        LGVC_applyMode(vc);
        objc_release(vc);
        return;
    }

    if (validDict) {
        id rvas = LGDictObj(validDict, "init_rvas");
        LGActivateSnapKM(rvas);
        LGInstallSnapKMHooks();
        LGStartRuntimeMonitor();
        msg_void_1(statusLabel, "setTextColor:",
                   msg_id_dbl4((id)lg_cls("UIColor"), "colorWithRed:green:blue:alpha:",
                               0.45, 0.95, 0.65, 1.0));
        msg_void_1(statusLabel, "setText:",
                   lg_str("Activated! Restart the app once if any startup menu hooks need a fresh launch."));
        dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                         dispatch_get_main_queue(), NULL, LGHideAfterDelayWork);
    } else {
        msg_void_1(statusLabel, "setTextColor:",
                   msg_id_dbl4((id)lg_cls("UIColor"), "colorWithRed:green:blue:alpha:",
                               1.0, 0.45, 0.45, 1.0));
        msg_void_1(statusLabel, "setText:", errorMsg ? errorMsg : lg_str("Activation failed."));
    }

    objc_release(vc);
}

static void LGVC_onPaste(id self, SEL _cmd) {
    (void)_cmd;
    void *pool = objc_autoreleasePoolPush();
    id pb = msg_id_0((id)lg_cls("UIPasteboard"), "generalPasteboard");
    id clip = msg_id_0(pb, "string");
    if (clip && msg_uint_0(clip, "length") > 0) {
        id keyField = objc_getAssociatedObject(self, &kAssocKeyField);
        msg_void_1(keyField, "setText:", lg_trim(clip));
    }
    objc_autoreleasePoolPop(pool);
}

static void LGVC_onActivate(id self, SEL _cmd) {
    (void)_cmd;
    void *pool = objc_autoreleasePoolPush();
    id view        = msg_id_0(self, "view");
    id keyField    = objc_getAssociatedObject(self, &kAssocKeyField);
    id activateBtn = objc_getAssociatedObject(self, &kAssocActivateButton);
    id spinner     = objc_getAssociatedObject(self, &kAssocSpinner);
    id statusLabel = objc_getAssociatedObject(self, &kAssocStatusLabel);

    msg_bool_bool(view, "endEditing:", YES);

    /* In Forced Update mode, button acts as "إعادة المحاولة" (Retry) — re-checks server and stays locked */
    if (gLGUpdateRequired) {
        msg_void_bool(activateBtn, "setEnabled:", NO);
        msg_void_dbl(activateBtn, "setAlpha:", 0.6);
        msg_void_0(spinner, "startAnimating");
        msg_void_1(statusLabel, "setText:", lg_str(""));
        objc_retain(self);
        LGCheckUpdateOnlineWithCallback(LGRetryUpdateDone, self);
        objc_autoreleasePoolPop(pool);
        return;
    }

    if (gLGBanned) {
        objc_autoreleasePoolPop(pool);
        return;
    }

    id rawText = msg_id_0(keyField, "text");
    id key = lg_trim(rawText);
    if (!key || msg_uint_0(key, "length") < 6) {
        msg_void_1(statusLabel, "setTextColor:",
                   msg_id_dbl4((id)lg_cls("UIColor"), "colorWithRed:green:blue:alpha:",
                               1.0, 0.45, 0.45, 1.0));
        msg_void_1(statusLabel, "setText:", lg_str("Please enter a valid license key."));
        objc_autoreleasePoolPop(pool);
        return;
    }

    msg_void_bool(activateBtn, "setEnabled:", NO);
    msg_void_dbl(activateBtn, "setAlpha:", 0.6);
    msg_void_0(spinner, "startAnimating");
    msg_void_1(statusLabel, "setText:", lg_str(""));

    objc_retain(self);
    LGVerifyKeyOnline(key, NO, LGActivateButtonVerifyDone, self);
    objc_autoreleasePoolPop(pool);
}

static BOOL LGVC_textFieldShouldReturn(id self, SEL _cmd, id textField) {
    (void)_cmd; (void)textField;
    LGVC_onActivate(self, lg_sel("onActivate"));
    return YES;
}

static void LGVC_updateStatusMessage(id self, SEL _cmd, id msg) {
    (void)_cmd;
    void *pool = objc_autoreleasePoolPush();
    objc_setAssociatedObject(self, &kAssocInitialMessage, msg, OBJC_ASSOCIATION_COPY_NONATOMIC);
    if (msg_bool_0(self, "isViewLoaded")) {
        LGVC_applyMode(self);
        if (!gLGUpdateRequired && !gLGBanned && msg && msg_uint_0(msg, "length") > 0) {
            id statusLabel = objc_getAssociatedObject(self, &kAssocStatusLabel);
            msg_void_1(statusLabel, "setTextColor:",
                       msg_id_dbl4((id)lg_cls("UIColor"), "colorWithRed:green:blue:alpha:",
                                   1.0, 0.45, 0.45, 1.0));
            msg_void_1(statusLabel, "setText:", msg);
        }
    }
    objc_autoreleasePoolPop(pool);
}

static void LGVC_viewDidLoad(id self, SEL _cmd) {
    (void)_cmd;
    void *pool = objc_autoreleasePoolPush();

    struct objc_super sup = { self, lg_cls("UIViewController") };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, lg_sel("viewDidLoad"));

    Class clsUIColor = lg_cls("UIColor");
    Class clsUIFont  = lg_cls("UIFont");
    id view = msg_id_0(self, "view");
    msg_void_1(view, "setBackgroundColor:",
               msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.06, 0.04, 0.11, 0.98));

    id card = lg_alloc_init("UIView");
    msg_void_bool(card, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    msg_void_1(card, "setBackgroundColor:",
               msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.12, 0.08, 0.20, 1.0));
    id cardLayer = msg_id_0(card, "layer");
    msg_void_dbl(cardLayer, "setCornerRadius:", 20.0);
    msg_void_dbl(cardLayer, "setBorderWidth:", 1.0);
    id cardBorderCol = msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.48, 0.28, 0.85, 0.55);
    msg_void_ptr(cardLayer, "setBorderColor:", msg_ptr_0(cardBorderCol, "CGColor"));
    msg_void_1(view, "addSubview:", card);

    id title = lg_alloc_init("UILabel");
    msg_void_bool(title, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    msg_void_1(title, "setText:", lg_str("\xd8\xaa\xd9\x81\xd8\xb9\xd9\x8a\xd9\x84\x20\xd8\xa7\xd9\x84\xd8\xa7\xd8\xb4\xd8\xaa\xd8\xb1\xd8\xa7\xd9\x83"));
    msg_void_1(title, "setFont:", msg_id_dbl((id)clsUIFont, "boldSystemFontOfSize:", 22.0));
    msg_void_1(title, "setTextColor:", msg_id_0((id)clsUIColor, "whiteColor"));
    msg_void_int(title, "setTextAlignment:", LG_NSTextAlignmentCenter);

    id subtitle = lg_alloc_init("UILabel");
    msg_void_bool(subtitle, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    msg_void_1(subtitle, "setText:", lg_str("\xd8\xa3\xd8\xaf\xd8\xae\xd9\x84\x20\xd9\x83\xd9\x88\xd8\xaf\x20\xd8\xa7\xd9\x84\xd8\xaa\xd9\x81\xd8\xb9\xd9\x8a\xd9\x84\x20\xd9\x84\xd8\xaa\xd8\xb4\xd8\xba\xd9\x8a\xd9\x84\x20\xd8\xa7\xd9\x84\xd8\xaa\xd8\xb7\xd8\xa8\xd9\x8a\xd9\x82"));
    msg_void_1(subtitle, "setFont:", msg_id_dbl((id)clsUIFont, "systemFontOfSize:", 14.0));
    msg_void_1(subtitle, "setTextColor:", msg_id_dbl2((id)clsUIColor, "colorWithWhite:alpha:", 0.80, 1.0));
    msg_void_int(subtitle, "setTextAlignment:", LG_NSTextAlignmentCenter);
    msg_void_int(subtitle, "setNumberOfLines:", 0);

    id keyField = lg_alloc_init("UITextField");
    msg_void_bool(keyField, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    msg_void_1(keyField, "setPlaceholder:", lg_str("TOOPA-XXXX-XXXX-XXXX"));
    msg_void_1(keyField, "setTextColor:", msg_id_0((id)clsUIColor, "whiteColor"));
    msg_void_1(keyField, "setBackgroundColor:",
               msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.07, 0.05, 0.13, 1.0));
    id kfLayer = msg_id_0(keyField, "layer");
    msg_void_dbl(kfLayer, "setCornerRadius:", 12.0);
    msg_void_dbl(kfLayer, "setBorderWidth:", 1.0);
    id kfBorderCol = msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.35, 0.22, 0.60, 1.0);
    msg_void_ptr(kfLayer, "setBorderColor:", msg_ptr_0(kfBorderCol, "CGColor"));
    msg_void_int(keyField, "setTextAlignment:", LG_NSTextAlignmentCenter);
    msg_void_int(keyField, "setAutocapitalizationType:", LG_UITextAutocapitalizationTypeAllCharacters);
    msg_void_int(keyField, "setAutocorrectionType:", LG_UITextAutocorrectionTypeNo);
    msg_void_int(keyField, "setReturnKeyType:", LG_UIReturnKeyGo);
    msg_void_1(keyField, "setDelegate:", self);
    id phKey = NSForegroundColorAttributeName;
    id phVal = msg_id_dbl2((id)clsUIColor, "colorWithWhite:alpha:", 0.45, 1.0);
    id phAttrs = lg_dict(&phVal, &phKey, 1);
    id phAlloc = msg_id_0((id)lg_cls("NSAttributedString"), "alloc");
    id phStr = msg_id_2(phAlloc, "initWithString:attributes:", lg_str("TOOPA-XXXX-XXXX-XXXX"), phAttrs);
    msg_void_1(keyField, "setAttributedPlaceholder:", phStr);
    if (phStr) objc_release(phStr);

    id pasteBtn = msg_id_int((id)lg_cls("UIButton"), "buttonWithType:", LG_UIButtonTypeSystem);
    msg_void_bool(pasteBtn, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    /* "لصق من الحافظة" */
    msg_void_id_uint(pasteBtn, "setTitle:forState:",
                     lg_str("\xd9\x84\xd8\xb5\xd9\x82\x20\xd9\x85\xd9\x86\x20\xd8\xa7\xd9\x84\xd8\xad\xd8\xa7\xd9\x81\xd8\xb8\xd8\xa9"),
                     LG_UIControlStateNormal);
    msg_void_id_uint(pasteBtn, "setTitleColor:forState:",
                     msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.75, 0.58, 1.0, 1.0),
                     LG_UIControlStateNormal);
    msg_void_1(msg_id_0(pasteBtn, "titleLabel"), "setFont:",
               msg_id_dbl2((id)clsUIFont, "systemFontOfSize:weight:", 13.0, UIFontWeightMedium));
    msg_void_id_sel_uint(pasteBtn, "addTarget:action:forControlEvents:",
                         self, lg_sel("onPaste"), LG_UIControlEventTouchUpInside);

    id activateBtn = msg_id_int((id)lg_cls("UIButton"), "buttonWithType:", LG_UIButtonTypeSystem);
    msg_void_bool(activateBtn, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    /* "تفعيل الكود" */
    msg_void_id_uint(activateBtn, "setTitle:forState:",
                     lg_str("\xd8\xaa\xd9\x81\xd8\xb9\xd9\x8a\xd9\x84\x20\xd8\xa7\xd9\x84\xd9\x83\xd9\x88\xd8\xaf"),
                     LG_UIControlStateNormal);
    msg_void_id_uint(activateBtn, "setTitleColor:forState:",
                     msg_id_0((id)clsUIColor, "whiteColor"), LG_UIControlStateNormal);
    msg_void_1(activateBtn, "setBackgroundColor:",
               msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.49, 0.23, 0.93, 1.0));
    msg_void_dbl(msg_id_0(activateBtn, "layer"), "setCornerRadius:", 12.0);
    msg_void_1(msg_id_0(activateBtn, "titleLabel"), "setFont:",
               msg_id_dbl((id)clsUIFont, "boldSystemFontOfSize:", 16.0));
    msg_void_id_sel_uint(activateBtn, "addTarget:action:forControlEvents:",
                         self, lg_sel("onActivate"), LG_UIControlEventTouchUpInside);

    id buyBtn = msg_id_int((id)lg_cls("UIButton"), "buttonWithType:", LG_UIButtonTypeSystem);
    msg_void_bool(buyBtn, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    /* "شراء الكود" (clean Arabic, opens https://toopa1.com) */
    msg_void_id_uint(buyBtn, "setTitle:forState:",
                     lg_str("\xd8\xb4\xd8\xb1\xd8\xa7\xd8\xa1\x20\xd8\xa7\xd9\x84\xd9\x83\xd9\x88\xd8\xaf"),
                     LG_UIControlStateNormal);
    msg_void_id_uint(buyBtn, "setTitleColor:forState:",
                     msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.85, 0.72, 1.0, 1.0),
                     LG_UIControlStateNormal);
    msg_void_1(buyBtn, "setBackgroundColor:",
               msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.20, 0.14, 0.34, 1.0));
    id buyLayer = msg_id_0(buyBtn, "layer");
    msg_void_dbl(buyLayer, "setCornerRadius:", 12.0);
    msg_void_dbl(buyLayer, "setBorderWidth:", 1.0);
    id buyBorder = msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 0.48, 0.28, 0.85, 0.55);
    msg_void_ptr(buyLayer, "setBorderColor:", msg_ptr_0(buyBorder, "CGColor"));
    msg_void_1(msg_id_0(buyBtn, "titleLabel"), "setFont:",
               msg_id_dbl2((id)clsUIFont, "systemFontOfSize:weight:", 15.0, UIFontWeightSemibold));
    msg_void_id_sel_uint(buyBtn, "addTarget:action:forControlEvents:",
                         self, lg_sel("onBuyCode"), LG_UIControlEventTouchUpInside);

    id spinAlloc = msg_id_0((id)lg_cls("UIActivityIndicatorView"), "alloc");
    id spinner = msg_id_int(spinAlloc, "initWithActivityIndicatorStyle:", LG_UIActivityIndicatorViewStyleMedium);
    msg_void_bool(spinner, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    msg_void_1(spinner, "setColor:", msg_id_0((id)clsUIColor, "whiteColor"));
    msg_void_bool(spinner, "setHidesWhenStopped:", YES);

    id statusLabel = lg_alloc_init("UILabel");
    msg_void_bool(statusLabel, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    msg_void_1(statusLabel, "setFont:", msg_id_dbl((id)clsUIFont, "systemFontOfSize:", 13.0));
    msg_void_1(statusLabel, "setTextColor:",
               msg_id_dbl4((id)clsUIColor, "colorWithRed:green:blue:alpha:", 1.0, 0.45, 0.45, 1.0));
    msg_void_int(statusLabel, "setTextAlignment:", LG_NSTextAlignmentCenter);
    msg_void_int(statusLabel, "setNumberOfLines:", 0);
    id initMsg = objc_getAssociatedObject(self, &kAssocInitialMessage);
    msg_void_1(statusLabel, "setText:", initMsg ? initMsg : lg_str(""));

    objc_setAssociatedObject(self, &kAssocTitleLabel, title, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAssocSubtitleLabel, subtitle, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAssocKeyField, keyField, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAssocPasteButton, pasteBtn, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAssocActivateButton, activateBtn, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAssocBuyButton, buyBtn, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAssocSpinner, spinner, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAssocStatusLabel, statusLabel, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    id arranged[8] = { title, subtitle, keyField, pasteBtn, activateBtn, buyBtn, spinner, statusLabel };
    id arrangedArr = lg_array(arranged, 8);
    id stackAlloc = msg_id_0((id)lg_cls("UIStackView"), "alloc");
    id stack = msg_id_1(stackAlloc, "initWithArrangedSubviews:", arrangedArr);
    msg_void_bool(stack, "setTranslatesAutoresizingMaskIntoConstraints:", NO);
    msg_void_int(stack, "setAxis:", LG_UILayoutConstraintAxisVertical);
    msg_void_dbl(stack, "setSpacing:", 12.0);
    msg_void_1(card, "addSubview:", stack);

    id constraints[10] = {
        msg_id_id_dbl(msg_id_0(card, "centerYAnchor"), "constraintEqualToAnchor:constant:",
                      msg_id_0(view, "centerYAnchor"), -20.0),
        msg_id_id_dbl(msg_id_0(card, "leadingAnchor"), "constraintEqualToAnchor:constant:",
                      msg_id_0(view, "leadingAnchor"), 24.0),
        msg_id_id_dbl(msg_id_0(card, "trailingAnchor"), "constraintEqualToAnchor:constant:",
                      msg_id_0(view, "trailingAnchor"), -24.0),
        msg_id_id_dbl(msg_id_0(stack, "topAnchor"), "constraintEqualToAnchor:constant:",
                      msg_id_0(card, "topAnchor"), 24.0),
        msg_id_id_dbl(msg_id_0(stack, "bottomAnchor"), "constraintEqualToAnchor:constant:",
                      msg_id_0(card, "bottomAnchor"), -24.0),
        msg_id_id_dbl(msg_id_0(stack, "leadingAnchor"), "constraintEqualToAnchor:constant:",
                      msg_id_0(card, "leadingAnchor"), 20.0),
        msg_id_id_dbl(msg_id_0(stack, "trailingAnchor"), "constraintEqualToAnchor:constant:",
                      msg_id_0(card, "trailingAnchor"), -20.0),
        msg_id_dbl(msg_id_0(keyField, "heightAnchor"), "constraintEqualToConstant:", 46.0),
        msg_id_dbl(msg_id_0(activateBtn, "heightAnchor"), "constraintEqualToConstant:", 48.0),
        msg_id_dbl(msg_id_0(buyBtn, "heightAnchor"), "constraintEqualToConstant:", 44.0),
    };
    msg_void_1((id)lg_cls("NSLayoutConstraint"), "activateConstraints:", lg_array(constraints, 10));

    LGVC_applyMode(self);

    /* Release our alloc/init references (retained by view hierarchy & associated objects) */
    objc_release(card);
    objc_release(title);
    objc_release(subtitle);
    objc_release(keyField);
    objc_release(spinner);
    objc_release(statusLabel);
    objc_release(stack);

    objc_autoreleasePoolPop(pool);
}

/* =========================================================================
 * Scene-Safe Lock Window & Guard Timer
 * ========================================================================= */

static id LGFindBestWindowScene(void) {
    id app = msg_id_0((id)lg_cls("UIApplication"), "sharedApplication");
    id scenesSet = msg_id_0(app, "connectedScenes");
    id scenes = msg_id_0(scenesSet, "allObjects");
    unsigned long count = msg_uint_0(scenes, "count");
    id fallback = nil;
    for (unsigned long i = 0; i < count; i++) {
        id scene = msg_id_uint(scenes, "objectAtIndex:", i);
        if (!lg_is_kind(scene, "UIWindowScene")) continue;
        long state = msg_int_0(scene, "activationState");
        if (state == LG_UISceneActivationStateForegroundActive) {
            return scene;
        }
        if (state == LG_UISceneActivationStateForegroundInactive) {
            fallback = scene;
        } else if (!fallback) {
            fallback = scene;
        }
    }
    return fallback;
}

static void LGLockGuardTick(void *unused) {
    (void)unused;
    void *pool = objc_autoreleasePoolPush();
    if (!gLGLockPending && !gLGLockWindow) {
        objc_autoreleasePoolPop(pool);
        return;
    }
    id scene = LGFindBestWindowScene();
    if (!gLGLockWindow) {
        if (scene) {
            LGShowLockScreen(gLGPendingLockMessage);
        }
        objc_autoreleasePoolPop(pool);
        return;
    }
    if (scene && msg_id_0(gLGLockWindow, "windowScene") != scene) {
        msg_void_1(gLGLockWindow, "setWindowScene:", scene);
        id cs = msg_id_0(scene, "coordinateSpace");
        msg_void_rect(gLGLockWindow, "setFrame:", msg_rect_0(cs, "bounds"));
    }
    if (msg_bool_0(gLGLockWindow, "isHidden")) {
        msg_void_bool(gLGLockWindow, "setHidden:", NO);
        msg_void_dbl(gLGLockWindow, "setWindowLevel:", UIWindowLevelAlert + 100.0);
        msg_void_0(gLGLockWindow, "makeKeyAndVisible");
    }
    objc_autoreleasePoolPop(pool);
}

static void LGStartLockGuardTimer(void) {
    if (gLGLockGuardTimer) return;
    gLGLockGuardTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(gLGLockGuardTimer,
                              dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                              (uint64_t)(1.0 * NSEC_PER_SEC),
                              (uint64_t)(0.2 * NSEC_PER_SEC));
    dispatch_source_set_event_handler_f(gLGLockGuardTimer, LGLockGuardTick);
    dispatch_resume(gLGLockGuardTimer);
}

static void LGStopLockGuardTimer(void) {
    if (gLGLockGuardTimer) {
        dispatch_source_cancel(gLGLockGuardTimer);
        dispatch_release(gLGLockGuardTimer);
        gLGLockGuardTimer = NULL;
    }
}

static void LGHideLockScreenWork(void *unused) {
    (void)unused;
    void *pool = objc_autoreleasePoolPush();
    gLGLockPending = NO;
    lg_assign_strong(&gLGPendingLockMessage, nil);
    LGStopLockGuardTimer();
    if (gLGLockWindow) {
        msg_void_bool(gLGLockWindow, "setHidden:", YES);
        msg_void_1(gLGLockWindow, "setWindowScene:", nil);
        lg_assign_strong(&gLGLockWindow, nil);
    }
    objc_autoreleasePoolPop(pool);
}

static void LGHideLockScreen(void) {
    dispatch_async_f(dispatch_get_main_queue(), NULL, LGHideLockScreenWork);
}

static void LGShowLockScreenWork(void *ctx) {
    void *pool = objc_autoreleasePoolPush();
    id message = (id)ctx;

    LGEnsureDynamicClasses();
    gLGLockPending = YES;
    if (message && msg_uint_0(message, "length") > 0) {
        id copied = msg_id_0(message, "copy");
        lg_assign_strong(&gLGPendingLockMessage, copied);
        if (copied) objc_release(copied);
    }
    LGStartLockGuardTimer();

    id activeScene = LGFindBestWindowScene();
    if (!activeScene) {
        if (message) objc_release(message);
        objc_autoreleasePoolPop(pool);
        return;
    }

    if (gLGLockWindow) {
        if (msg_id_0(gLGLockWindow, "windowScene") != activeScene) {
            msg_void_1(gLGLockWindow, "setWindowScene:", activeScene);
            id cs = msg_id_0(activeScene, "coordinateSpace");
            msg_void_rect(gLGLockWindow, "setFrame:", msg_rect_0(cs, "bounds"));
        }
        id rvc = msg_id_0(gLGLockWindow, "rootViewController");
        if (lg_is_kind(rvc, "LGActivationViewController")) {
            msg_void_1(rvc, "updateStatusMessage:", gLGPendingLockMessage);
        }
        msg_void_bool(gLGLockWindow, "setHidden:", NO);
        msg_void_dbl(gLGLockWindow, "setWindowLevel:", UIWindowLevelAlert + 100.0);
        msg_void_0(gLGLockWindow, "makeKeyAndVisible");
        if (message) objc_release(message);
        objc_autoreleasePoolPop(pool);
        return;
    }

    id winAlloc = msg_id_0((id)lg_cls("UIWindow"), "alloc");
    id win = msg_id_1(winAlloc, "initWithWindowScene:", activeScene);
    id cs = msg_id_0(activeScene, "coordinateSpace");
    msg_void_rect(win, "setFrame:", msg_rect_0(cs, "bounds"));
    msg_void_bool(win, "setUserInteractionEnabled:", YES);

    id vc = lg_alloc_init("LGActivationViewController");
    if (gLGPendingLockMessage) {
        objc_setAssociatedObject(vc, &kAssocInitialMessage, gLGPendingLockMessage, OBJC_ASSOCIATION_COPY_NONATOMIC);
    }
    msg_void_1(win, "setRootViewController:", vc);
    msg_void_dbl(win, "setWindowLevel:", UIWindowLevelAlert + 100.0);
    msg_void_0(win, "makeKeyAndVisible");
    lg_assign_strong(&gLGLockWindow, win);

    if (vc) objc_release(vc);
    if (win) objc_release(win);
    if (message) objc_release(message);
    objc_autoreleasePoolPop(pool);
}

static void LGShowLockScreen(id message) {
    id retained = message ? objc_retain(message) : nil;
    dispatch_async_f(dispatch_get_main_queue(), retained, LGShowLockScreenWork);
}

/* =========================================================================
 * Runtime Revocation, Forced Update, Permanent Ban & Periodic Monitor
 * ========================================================================= */

typedef struct {
    id message;
    id storeUrl;
} LGForcedUpdateCtx;

static void LGEnforceForcedUpdateWork(void *raw) {
    void *pool = objc_autoreleasePoolPush();
    LGForcedUpdateCtx *u = (LGForcedUpdateCtx *)raw;

    gLGUpdateRequired = YES;
    if (u) {
        if (u->message && msg_uint_0(u->message, "length") > 0) {
            id copied = msg_id_0(u->message, "copy");
            lg_assign_strong(&gLGUpdateMessage, copied);
            if (copied) objc_release(copied);
        }
        if (u->storeUrl && msg_uint_0(u->storeUrl, "length") > 8) {
            id copiedUrl = msg_id_0(u->storeUrl, "copy");
            lg_assign_strong(&gLGStoreURL, copiedUrl);
            if (copiedUrl) objc_release(copiedUrl);
        }
        if (u->message) objc_release(u->message);
        if (u->storeUrl) objc_release(u->storeUrl);
        free(u);
    }

    LGShowLockScreen(gLGUpdateMessage);
    objc_autoreleasePoolPop(pool);
}

static void LGEnforceForcedUpdate(id message, id storeUrl) {
    LGForcedUpdateCtx *u = (LGForcedUpdateCtx *)calloc(1, sizeof(LGForcedUpdateCtx));
    if (!u) return;
    u->message  = message ? objc_retain(message) : nil;
    u->storeUrl = storeUrl ? objc_retain(storeUrl) : nil;
    dispatch_async_f(dispatch_get_main_queue(), u, LGEnforceForcedUpdateWork);
}

static void LGEnforcePermanentBanWork(void *ctx) {
    void *pool = objc_autoreleasePoolPush();
    id message = (id)ctx;

    gLGBanned = YES;
    gLGRevoked = YES;
    gLGHasActiveKey = 0;
    lg_assign_strong(&gLGActiveKey, nil);
    gLGActiveExpiresAt = 0;
    LGKeychainWrite(kLGAccountToken, nil);

    id ud = msg_id_0((id)lg_cls("NSUserDefaults"), "standardUserDefaults");
    msg_void_1(ud, "removeObjectForKey:", lg_str("SKLicenseCode"));
    msg_void_1(ud, "removeObjectForKey:", lg_str("SKLicenseExpiry"));
    msg_bool_0(ud, "synchronize");

    LGShowLockScreen(message);
    if (message) objc_release(message);

    /* Hard crash banned devices shortly after presenting the ban state */
    dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1500 * NSEC_PER_MSEC)),
                     dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0),
                     NULL, LGHardCrashWork);

    objc_autoreleasePoolPop(pool);
}

static void LGEnforcePermanentBan(id message) {
    id retained = message ? objc_retain(message) : nil;
    dispatch_async_f(dispatch_get_main_queue(), retained, LGEnforcePermanentBanWork);
}

static void LGEnforceRevocationWork(void *ctx) {
    void *pool = objc_autoreleasePoolPush();
    id message = (id)ctx;

    gLGRevoked = YES;
    gLGHasActiveKey = 0;
    lg_assign_strong(&gLGActiveKey, nil);
    gLGActiveExpiresAt = 0;
    LGKeychainWrite(kLGAccountToken, nil);

    id ud = msg_id_0((id)lg_cls("NSUserDefaults"), "standardUserDefaults");
    msg_void_1(ud, "removeObjectForKey:", lg_str("SKLicenseCode"));
    msg_void_1(ud, "removeObjectForKey:", lg_str("SKLicenseExpiry"));
    msg_bool_0(ud, "synchronize");

    LGShowLockScreen(message ? message : lg_str("Your license key is no longer active."));
    if (message) objc_release(message);
    objc_autoreleasePoolPop(pool);
}

static void LGEnforceRevocation(id message) {
    id retained = message ? objc_retain(message) : nil;
    dispatch_async_f(dispatch_get_main_queue(), retained, LGEnforceRevocationWork);
}

static void LGRuntimeVerifyDone(id validDict, id errorMsg, BOOL forceRevoke, void *unused) {
    (void)unused;
    gLGCheckInFlight = NO;
    if (gLGBanned || gLGUpdateRequired) {
        return;
    }
    if (validDict) {
        return;
    }
    if (forceRevoke) {
        LGEnforceRevocation(errorMsg ? errorMsg : lg_str("Your license key has been revoked."));
        return;
    }
    long long checkNow = LGNowUnixSeconds();
    if (gLGLastOnlineOK > 0 && (checkNow - gLGLastOnlineOK) > (long long)LG_MAX_OFFLINE_SECONDS) {
        LGEnforceRevocation(lg_str("Unable to verify license online. Please reconnect to the internet."));
    }
}

static void LGPerformRuntimeCheckWork(void *ctx) {
    void *pool = objc_autoreleasePoolPush();
    BOOL force = ((uintptr_t)ctx != 0);

    if (!LGVerifyIntegrityOrDie()) {
        objc_autoreleasePoolPop(pool);
        return;
    }

    if (gLGCheckInFlight || gLGRevoked || gLGUpdateRequired || gLGBanned || gLGLockWindow != nil) {
        objc_autoreleasePoolPop(pool);
        return;
    }

    id key = LGGetActiveLicenseKey();
    if (!key || msg_uint_0(key, "length") == 0) {
        LGShowLockScreen(nil);
        objc_autoreleasePoolPop(pool);
        return;
    }

    long long now = LGNowUnixSeconds();
    if (gLGActiveExpiresAt > 0 && now >= gLGActiveExpiresAt) {
        LGEnforceRevocation(lg_str("License key has expired."));
        objc_autoreleasePoolPop(pool);
        return;
    }

    id procInfo = msg_id_0((id)lg_cls("NSProcessInfo"), "processInfo");
    double monoNow = msg_dbl_0(procInfo, "systemUptime");
    if (!force && (monoNow - gLGLastCheckAttemptMono) < (double)LG_MIN_RECHECK_GAP_SECONDS) {
        objc_autoreleasePoolPop(pool);
        return;
    }
    gLGLastCheckAttemptMono = monoNow;
    gLGCheckInFlight = YES;

    LGVerifyKeyOnline(key, YES, LGRuntimeVerifyDone, NULL);
    objc_autoreleasePoolPop(pool);
}

static void LGPerformRuntimeCheckNow(BOOL force) {
    dispatch_async_f(dispatch_get_main_queue(), (void *)(uintptr_t)(force ? 1 : 0), LGPerformRuntimeCheckWork);
}

static void LGCheckTimerTick(void *unused) {
    (void)unused;
    void *pool = objc_autoreleasePoolPush();
    if (!LGVerifyIntegrityOrDie()) {
        objc_autoreleasePoolPop(pool);
        return;
    }
    id app = msg_id_0((id)lg_cls("UIApplication"), "sharedApplication");
    if (msg_int_0(app, "applicationState") != LG_UIApplicationStateBackground) {
        if (!gLGUpdateRequired && !gLGBanned) {
            LGPerformRuntimeCheckNow(NO);
        }
    }
    objc_autoreleasePoolPop(pool);
}

static void LGStartRuntimeMonitorWork(void *unused) {
    (void)unused;
    if (gLGCheckTimer) return;
    gLGCheckTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    uint64_t intervalNs = (uint64_t)LG_CHECK_INTERVAL_SECONDS * NSEC_PER_SEC;
    dispatch_source_set_timer(gLGCheckTimer,
                              dispatch_time(DISPATCH_TIME_NOW, (int64_t)intervalNs),
                              intervalNs,
                              (uint64_t)(2 * NSEC_PER_SEC));
    dispatch_source_set_event_handler_f(gLGCheckTimer, LGCheckTimerTick);
    dispatch_resume(gLGCheckTimer);
}

static void LGStartRuntimeMonitor(void) {
    dispatch_async_f(dispatch_get_main_queue(), NULL, LGStartRuntimeMonitorWork);
}

/* =========================================================================
 * Dynamic Notification Observer (Zero Blocks)
 * ========================================================================= */

static void LGRaiseLockWindowWork(void *unused) {
    (void)unused;
    void *pool = objc_autoreleasePoolPush();
    if (gLGLockWindow && !msg_bool_0(gLGLockWindow, "isKeyWindow")) {
        msg_void_bool(gLGLockWindow, "setHidden:", NO);
        msg_void_dbl(gLGLockWindow, "setWindowLevel:", UIWindowLevelAlert + 100.0);
        msg_void_0(gLGLockWindow, "makeKeyAndVisible");
    }
    objc_autoreleasePoolPop(pool);
}

static void LGObs_didFinishLaunching(id self, SEL _cmd, id note) {
    (void)self; (void)_cmd; (void)note;
    void *pool = objc_autoreleasePoolPush();
    if (!LGVerifyIntegrityOrDie()) {
        objc_autoreleasePoolPop(pool);
        return;
    }
    LGInstallSnapKMHooks();
    if (gLGBanned || gLGUpdateRequired || !gLGActivated) {
        LGShowLockScreen(nil);
        if (!gLGBanned) {
            LGCheckUpdateOnline();
        }
    } else {
        LGStartRuntimeMonitor();
        LGPerformRuntimeCheckNow(YES);
    }
    objc_autoreleasePoolPop(pool);
}

static void LGObs_willEnterForeground(id self, SEL _cmd, id note) {
    (void)self; (void)_cmd; (void)note;
    void *pool = objc_autoreleasePoolPush();
    if (!LGVerifyIntegrityOrDie()) {
        objc_autoreleasePoolPop(pool);
        return;
    }
    if (gLGBanned || gLGUpdateRequired || gLGRevoked || !gLGActivated || gLGLockPending) {
        LGShowLockScreen(nil);
        if (!gLGBanned) {
            LGCheckUpdateOnline();
        }
    } else {
        LGPerformRuntimeCheckNow(YES);
    }
    objc_autoreleasePoolPop(pool);
}

static void LGObs_didBecomeActive(id self, SEL _cmd, id note) {
    (void)self; (void)_cmd; (void)note;
    void *pool = objc_autoreleasePoolPush();
    if (!LGVerifyIntegrityOrDie()) {
        objc_autoreleasePoolPop(pool);
        return;
    }
    LGInstallSnapKMHooks();
    if (gLGBanned || gLGUpdateRequired || gLGRevoked || !gLGActivated || gLGLockPending) {
        LGShowLockScreen(nil);
    } else {
        LGStartRuntimeMonitor();
        LGPerformRuntimeCheckNow(NO);
    }
    objc_autoreleasePoolPop(pool);
}

static void LGObs_sceneDidActivate(id self, SEL _cmd, id note) {
    (void)self; (void)_cmd; (void)note;
    void *pool = objc_autoreleasePoolPush();
    if (gLGBanned || gLGUpdateRequired || gLGRevoked || !gLGActivated || gLGLockPending) {
        LGShowLockScreen(nil);
    }
    objc_autoreleasePoolPop(pool);
}

static void LGObs_windowDidBecomeKey(id self, SEL _cmd, id note) {
    (void)self; (void)_cmd;
    void *pool = objc_autoreleasePoolPush();
    id obj = msg_id_0(note, "object");
    id other = lg_is_kind(obj, "UIWindow") ? obj : nil;
    if (gLGLockWindow && other && other != gLGLockWindow &&
        msg_dbl_0(other, "windowLevel") < UIWindowLevelAlert) {
        dispatch_async_f(dispatch_get_main_queue(), NULL, LGRaiseLockWindowWork);
    }
    objc_autoreleasePoolPop(pool);
}

/* =========================================================================
 * Dynamic ObjC Class Registration (Zero __objc_* Mach-O Sections)
 * ========================================================================= */

static void LGRegisterDynamicClassesOnce(void *unused) {
    (void)unused;

    if (!lg_cls("LGURLSessionDelegate")) {
        Class cls = objc_allocateClassPair(lg_cls("NSObject"), "LGURLSessionDelegate", 0);
        if (cls) {
            class_addMethod(cls, lg_sel("URLSession:dataTask:didReceiveData:"),
                            (IMP)LGURLSessionDidReceiveData, "v@:@@@");
            class_addMethod(cls, lg_sel("URLSession:task:didCompleteWithError:"),
                            (IMP)LGURLSessionTaskDidComplete, "v@:@@@");
            objc_registerClassPair(cls);
        }
    }

    if (!lg_cls("LGActivationViewController")) {
        Class cls = objc_allocateClassPair(lg_cls("UIViewController"), "LGActivationViewController", 0);
        if (cls) {
            class_addMethod(cls, lg_sel("viewDidLoad"),
                            (IMP)LGVC_viewDidLoad, "v@:");
            class_addMethod(cls, lg_sel("updateStatusMessage:"),
                            (IMP)LGVC_updateStatusMessage, "v@:@");
            class_addMethod(cls, lg_sel("textFieldShouldReturn:"),
                            (IMP)LGVC_textFieldShouldReturn, "B@:@");
            class_addMethod(cls, lg_sel("onPaste"),
                            (IMP)LGVC_onPaste, "v@:");
            class_addMethod(cls, lg_sel("onActivate"),
                            (IMP)LGVC_onActivate, "v@:");
            class_addMethod(cls, lg_sel("onBuyCode"),
                            (IMP)LGVC_onBuyCode, "v@:");
            objc_registerClassPair(cls);
        }
    }

    if (!lg_cls("LGNotificationObserver")) {
        Class cls = objc_allocateClassPair(lg_cls("NSObject"), "LGNotificationObserver", 0);
        if (cls) {
            class_addMethod(cls, lg_sel("onDidFinishLaunching:"),
                            (IMP)LGObs_didFinishLaunching, "v@:@");
            class_addMethod(cls, lg_sel("onWillEnterForeground:"),
                            (IMP)LGObs_willEnterForeground, "v@:@");
            class_addMethod(cls, lg_sel("onDidBecomeActive:"),
                            (IMP)LGObs_didBecomeActive, "v@:@");
            class_addMethod(cls, lg_sel("onSceneDidActivate:"),
                            (IMP)LGObs_sceneDidActivate, "v@:@");
            class_addMethod(cls, lg_sel("onWindowDidBecomeKey:"),
                            (IMP)LGObs_windowDidBecomeKey, "v@:@");
            objc_registerClassPair(cls);
        }
    }
}

static void LGEnsureDynamicClasses(void) {
    static dispatch_once_t onceToken = 0;
    dispatch_once_f(&onceToken, NULL, LGRegisterDynamicClassesOnce);
}

/* =========================================================================
 * Lifecycle Entry Point (Wired into SnapKM __TEXT,__init_offsets[0])
 * ========================================================================= */

__attribute__((used, visibility("default")))
void LGEntryConstructor(void) {
    void *pool = objc_autoreleasePoolPush();

    LGEnsureDynamicClasses();

    /* Byte-level SHA-256 anti-tamper & anti-debug check BEFORE activating anything */
    if (!LGVerifyIntegrityOrDie()) {
        objc_autoreleasePoolPop(pool);
        return;
    }

    LGInstallSnapKMHooks();

    id cached = LGLoadCachedTokenDict();
    id validRvas = LGValidateSignedPayload(cached);
    if (validRvas) {
        LGApplyValidatedTokenState(cached);
        LGActivateSnapKM(validRvas);
    }

    if (!gLGNotificationObserver) {
        id obs = lg_alloc_init("LGNotificationObserver");
        lg_assign_strong(&gLGNotificationObserver, obs);
        if (obs) objc_release(obs);
    }

    id nc = msg_id_0((id)lg_cls("NSNotificationCenter"), "defaultCenter");
    msg_void_id_sel_id_id(nc, "addObserver:selector:name:object:",
                          gLGNotificationObserver, lg_sel("onDidFinishLaunching:"),
                          UIApplicationDidFinishLaunchingNotification, nil);
    msg_void_id_sel_id_id(nc, "addObserver:selector:name:object:",
                          gLGNotificationObserver, lg_sel("onWillEnterForeground:"),
                          UIApplicationWillEnterForegroundNotification, nil);
    msg_void_id_sel_id_id(nc, "addObserver:selector:name:object:",
                          gLGNotificationObserver, lg_sel("onDidBecomeActive:"),
                          UIApplicationDidBecomeActiveNotification, nil);
    msg_void_id_sel_id_id(nc, "addObserver:selector:name:object:",
                          gLGNotificationObserver, lg_sel("onSceneDidActivate:"),
                          UISceneDidActivateNotification, nil);
    msg_void_id_sel_id_id(nc, "addObserver:selector:name:object:",
                          gLGNotificationObserver, lg_sel("onWindowDidBecomeKey:"),
                          UIWindowDidBecomeKeyNotification, nil);

    objc_autoreleasePoolPop(pool);
}
