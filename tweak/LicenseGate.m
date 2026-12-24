#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonHMAC.h>
#import <mach-o/dyld.h>
#import <objc/runtime.h>
#import <stdlib.h>
#import <string.h>

#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

// Configure via compiler flags (-DLG_SERVER_URL=\"...\" -DLG_SIGNING_SECRET=\"...\")
// or edit these defaults directly before compiling.
#ifndef LG_SERVER_URL
#define LG_SERVER_URL "https://REPLACE_WITH_YOUR_WORKER.workers.dev"
#endif

#ifndef LG_SIGNING_SECRET
#define LG_SIGNING_SECRET "REPLACE_WITH_YOUR_SIGNING_SECRET"
#endif

// Runtime check interval in seconds while app is active (default: 20s)
#ifndef LG_CHECK_INTERVAL_SECONDS
#define LG_CHECK_INTERVAL_SECONDS 20
#endif

// Minimum seconds between foreground/resume re-checks (default: 3s)
#ifndef LG_MIN_RECHECK_GAP_SECONDS
#define LG_MIN_RECHECK_GAP_SECONDS 3
#endif

// Maximum offline grace period since last verified server response (default: 24h)
#ifndef LG_MAX_OFFLINE_SECONDS
#define LG_MAX_OFFLINE_SECONDS 86400
#endif

static NSString *const kLGKeychainService = @"com.snapkm.licensegate.v1";
static NSString *const kLGAccountDeviceID = @"device_id";
static NSString *const kLGAccountToken    = @"license_token";

static BOOL gLGActivated = NO;
static BOOL gLGRevoked = NO;
static BOOL gLGCheckInFlight = NO;
static NSString *gLGActiveKey = nil;
static long long gLGActiveExpiresAt = 0;
static long long gLGLastOnlineOK = 0;
static NSTimeInterval gLGLastCheckAttemptMono = 0;

static UIWindow *gLGLockWindow = nil;
static NSString *gLGPendingLockMessage = nil;
static BOOL gLGLockPending = NO;
static dispatch_source_t gLGCheckTimer = nil;
static dispatch_source_t gLGLockGuardTimer = nil;

typedef void (*LGCopyCodeIMP)(id, SEL, id);
typedef long long (*LGExpiresAtIMP)(id, SEL);
static LGCopyCodeIMP gOrigCopyActivatedCode = NULL;
static LGExpiresAtIMP gOrigBrandingExpiresAt = NULL;

// Forward declarations
static void LGShowLockScreen(NSString * _Nullable message);
static void LGHideLockScreen(void);
static void LGStartRuntimeMonitor(void);
static void LGPerformRuntimeCheckNow(BOOL force);
static void LGInstallSnapKMHooks(void);

#pragma mark - Architecture Helper

static NSString *LGCurrentArch(void) {
#if defined(__arm64e__) || __has_feature(ptrauth_calls)
    return @"arm64e";
#else
    return @"arm64";
#endif
}

#pragma mark - Keychain Helpers

static NSString *LGKeychainRead(NSString *account) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kLGKeychainService,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status != errSecSuccess || !result) {
        return nil;
    }
    NSData *data = (__bridge_transfer NSData *)result;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static void LGKeychainWrite(NSString *account, NSString * _Nullable value) {
    NSDictionary *baseQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kLGKeychainService,
        (__bridge id)kSecAttrAccount: account,
    };
    SecItemDelete((__bridge CFDictionaryRef)baseQuery);
    if (!value) return;

    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return;
    NSDictionary *addQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kLGKeychainService,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        (__bridge id)kSecValueData: data,
    };
    SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
}

static NSString *LGGetOrCreateDeviceID(void) {
    NSString *existing = LGKeychainRead(kLGAccountDeviceID);
    if (existing.length >= 8) {
        return existing;
    }
    NSString *fresh = [[NSUUID UUID] UUIDString];
    LGKeychainWrite(kLGAccountDeviceID, fresh);
    return fresh;
}

#pragma mark - HMAC-SHA256 Verification

static NSString *LGHmacSha256Hex(NSString *secret, NSString *message) {
    NSData *keyData = [secret dataUsingEncoding:NSUTF8StringEncoding];
    NSData *msgData = [message dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, keyData.bytes, keyData.length, msgData.bytes, msgData.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static BOOL LGConstantTimeEqual(NSString *a, NSString *b) {
    if (!a || !b || a.length != b.length) return NO;
    const char *ca = a.UTF8String;
    const char *cb = b.UTF8String;
    if (!ca || !cb) return NO;
    size_t len = strlen(ca);
    if (len != strlen(cb)) return NO;
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(ca[i] ^ cb[i]);
    }
    return diff == 0;
}

static BOOL LGSafeBool(id val) {
    if (!val || val == [NSNull null]) return NO;
    if ([val respondsToSelector:@selector(boolValue)]) {
        return [val boolValue];
    }
    return NO;
}

static long long LGSafeLongLong(id val) {
    if (!val || val == [NSNull null]) return 0;
    if ([val respondsToSelector:@selector(longLongValue)]) {
        return [val longLongValue];
    }
    return 0;
}

static NSArray<NSString *> *LGValidateSignedPayload(NSDictionary *dict) {
    if (![dict isKindOfClass:[NSDictionary class]]) return nil;
    if (!LGSafeBool(dict[@"valid"])) return nil;

    NSString *key      = [dict[@"key"] isKindOfClass:[NSString class]] ? dict[@"key"] : nil;
    NSString *deviceID = [dict[@"device_id"] isKindOfClass:[NSString class]] ? dict[@"device_id"] : nil;
    NSString *arch     = [dict[@"arch"] isKindOfClass:[NSString class]] ? dict[@"arch"] : nil;
    NSString *sig      = [dict[@"sig"] isKindOfClass:[NSString class]] ? dict[@"sig"] : nil;
    NSArray  *rvas     = [dict[@"init_rvas"] isKindOfClass:[NSArray class]] ? dict[@"init_rvas"] : nil;
    long long expiresAt = LGSafeLongLong(dict[@"expires_at"]);
    long long issuedAt  = LGSafeLongLong(dict[@"issued_at"]);

    if (!key.length || !deviceID.length || !arch.length || sig.length != 64 || rvas.count == 0) {
        return nil;
    }

    // Must match this device and architecture
    if (![deviceID isEqualToString:LGGetOrCreateDeviceID()]) return nil;
    if (![arch isEqualToString:LGCurrentArch()]) return nil;

    // Check expiration (0 = lifetime)
    long long now = (long long)[[NSDate date] timeIntervalSince1970];
    if (expiresAt > 0 && now >= expiresAt) return nil;

    // Verify canonical HMAC-SHA256 signature
    NSString *rvaCsv = [rvas componentsJoinedByString:@","];
    NSString *canonical = [NSString stringWithFormat:@"%@|%@|%@|%lld|%lld|%@",
                           key, deviceID, arch, expiresAt, issuedAt, rvaCsv];
    NSString *expectedSig = LGHmacSha256Hex(@LG_SIGNING_SECRET, canonical);
    if (!LGConstantTimeEqual(sig.lowercaseString, expectedSig)) {
        return nil;
    }

    return rvas;
}

static NSDictionary *LGLoadCachedTokenDict(void) {
    NSString *raw = LGKeychainRead(kLGAccountToken);
    if (!raw.length) return nil;
    NSData *data = [raw dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

static void LGApplyValidatedTokenState(NSDictionary *dict) {
    if (![dict isKindOfClass:[NSDictionary class]]) return;
    NSString *key = [dict[@"key"] isKindOfClass:[NSString class]] ? dict[@"key"] : nil;
    if (key.length > 0) {
        gLGActiveKey = [key stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    gLGActiveExpiresAt = LGSafeLongLong(dict[@"expires_at"]);
    long long issuedAt = LGSafeLongLong(dict[@"issued_at"]);
    if (issuedAt > gLGLastOnlineOK) {
        gLGLastOnlineOK = issuedAt;
    }
    gLGRevoked = NO;
}

static NSString * _Nullable LGGetActiveLicenseKey(void) {
    if (gLGRevoked) return nil;
    if (gLGActiveKey.length > 0) {
        return gLGActiveKey;
    }
    NSDictionary *cached = LGLoadCachedTokenDict();
    if (LGValidateSignedPayload(cached)) {
        LGApplyValidatedTokenState(cached);
        return gLGActiveKey;
    }
    return nil;
}

#pragma mark - SnapKM UI Hooks (Copy Activated Code & Expiry)

static void LGShowCopiedToastOnController(UIViewController *vc, NSString *text) {
    if (![vc isKindOfClass:[UIViewController class]] || !vc.view) return;
    UIView *host = vc.view;

    UILabel *toast = [[UILabel alloc] init];
    toast.text = text;
    toast.textAlignment = NSTextAlignmentCenter;
    toast.textColor = [UIColor whiteColor];
    toast.backgroundColor = [UIColor colorWithRed:0.10 green:0.10 blue:0.14 alpha:0.90];
    toast.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightSemibold];
    toast.layer.cornerRadius = 16.0;
    toast.clipsToBounds = YES;
    toast.alpha = 0.0;

    CGFloat maxW = MAX(140.0, host.bounds.size.width - 64.0);
    CGSize textSize = [toast sizeThatFits:CGSizeMake(maxW - 32.0, 44.0)];
    CGFloat w = MIN(maxW, MAX(150.0, textSize.width + 36.0));
    CGFloat h = 38.0;
    CGFloat topInset = host.safeAreaInsets.top;
    toast.frame = CGRectMake((host.bounds.size.width - w) * 0.5, topInset + 16.0, w, h);
    toast.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin;
    [host addSubview:toast];

    [UIView animateWithDuration:0.20 animations:^{
        toast.alpha = 1.0;
    } completion:^(BOOL finished) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:0.25 animations:^{
                toast.alpha = 0.0;
            } completion:^(BOOL done) {
                [toast removeFromSuperview];
            }];
        });
    }];
}

static void LGSwizzledCopyActivatedCode(id self, SEL _cmd, id sender) {
    if ([sender isKindOfClass:[UISwitch class]]) {
        [(UISwitch *)sender setOn:YES animated:NO];
    }

    NSString *code = LGGetActiveLicenseKey();
    if (code.length > 0) {
        [UIPasteboard generalPasteboard].string = code;
        if ([self isKindOfClass:[UIViewController class]]) {
            LGShowCopiedToastOnController((UIViewController *)self, @"تم نسخ الكود");
        }
        return;
    }

    // Fallback to original implementation if LicenseGate has no active key
    if (gOrigCopyActivatedCode) {
        gOrigCopyActivatedCode(self, _cmd, sender);
    }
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
    // Lifetime key (expires_at == 0) while active: avoid displaying "منتهٍ" (expired)
    if (gLGActivated && gLGActiveKey.length > 0) {
        return 4102444800LL; // 2100-01-01 UTC
    }
    return 0;
}

static void LGInstallSnapKMHooks(void) {
    if (!gOrigCopyActivatedCode) {
        Class kmCls = NSClassFromString(@"KMController");
        if (kmCls) {
            Method m = class_getInstanceMethod(kmCls, NSSelectorFromString(@"copyActivatedCode:"));
            if (m) {
                gOrigCopyActivatedCode = (LGCopyCodeIMP)method_setImplementation(m, (IMP)LGSwizzledCopyActivatedCode);
            }
        }
    }
    if (!gOrigBrandingExpiresAt) {
        Class brandCls = NSClassFromString(@"SKBranding");
        if (brandCls) {
            Method m = class_getInstanceMethod(brandCls, NSSelectorFromString(@"expiresAt"));
            if (m) {
                gOrigBrandingExpiresAt = (LGExpiresAtIMP)method_setImplementation(m, (IMP)LGSwizzledBrandingExpiresAt);
            }
        }
    }
}

#pragma mark - SnapKM Activator (Invokes Server-Supplied Initializer RVAs)

typedef void (*LGInitFunc)(int argc, const char **argv, const char **envp, const char **apple, void *vars);

static intptr_t LGFindSnapKMSlide(BOOL *foundOut) {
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

static void LGActivateSnapKM(NSArray<NSString *> *rvaStrings) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        BOOL found = NO;
        intptr_t slide = LGFindSnapKMSlide(&found);
        if (!found) {
            NSLog(@"[LicenseGate] SnapKM image not found in dyld");
            return;
        }
        for (NSString *rvaStr in rvaStrings) {
            if (![rvaStr isKindOfClass:[NSString class]]) continue;
            unsigned long long rva = strtoull(rvaStr.UTF8String, NULL, 16);
            if (rva == 0) continue;
            uintptr_t addr = (uintptr_t)slide + (uintptr_t)rva;
            void *rawPtr = (void *)addr;
#if __has_feature(ptrauth_calls)
            rawPtr = ptrauth_sign_unauthenticated(rawPtr, ptrauth_key_function_pointer, 0);
#endif
            LGInitFunc fn = (LGInitFunc)rawPtr;
            fn(0, NULL, NULL, NULL, NULL);
        }
        gLGActivated = YES;
        LGInstallSnapKMHooks();
        NSLog(@"[LicenseGate] SnapKM activated (%lu initializers)", (unsigned long)rvaStrings.count);
    });
}

#pragma mark - Network Verification (No-Cache Ephemeral Session)

static NSURLSession *LGSharedNoCacheSession(void) {
    static NSURLSession *session = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalAndRemoteCacheData;
        cfg.URLCache = nil;
        cfg.timeoutIntervalForRequest = 12.0;
        cfg.timeoutIntervalForResource = 15.0;
        session = [NSURLSession sessionWithConfiguration:cfg];
    });
    return session;
}

static void LGVerifyKeyOnline(NSString *licenseKey,
                              BOOL checkOnly,
                              void (^completion)(NSDictionary * _Nullable validDict, NSString * _Nullable errorMsg, BOOL forceRevoke)) {
    NSString *baseUrl = [@LG_SERVER_URL stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    while ([baseUrl hasSuffix:@"/"]) {
        baseUrl = [baseUrl substringToIndex:baseUrl.length - 1];
    }
    NSString *urlString = [NSString stringWithFormat:@"%@/api/verify", baseUrl];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) {
        completion(nil, @"Invalid server URL configured.", NO);
        return;
    }

    NSString *trimmedKey = [licenseKey stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSDictionary *body = @{
        @"key": trimmedKey ?: @"",
        @"device_id": LGGetOrCreateDeviceID(),
        @"arch": LGCurrentArch(),
        @"check_only": @(checkOnly),
    };
    NSData *jsonBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                      cachePolicy:NSURLRequestReloadIgnoringLocalAndRemoteCacheData
                                                  timeoutInterval:12.0];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"no-cache, no-store" forHTTPHeaderField:@"Cache-Control"];
    req.HTTPBody = jsonBody;

    NSURLSessionDataTask *task = [LGSharedNoCacheSession()
        dataTaskWithRequest:req
          completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error || !data) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(nil, @"Network error. Check your internet connection.", NO);
            });
            return;
        }

        NSInteger statusCode = [response isKindOfClass:[NSHTTPURLResponse class]]
            ? [(NSHTTPURLResponse *)response statusCode]
            : 0;

        NSDictionary *dict = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![dict isKindOfClass:[NSDictionary class]]) {
            BOOL revoked = (statusCode == 401 || statusCode == 403);
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(nil, @"Unexpected server response.", revoked);
            });
            return;
        }

        NSArray<NSString *> *rvas = LGValidateSignedPayload(dict);
        if (rvas) {
            NSString *raw = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (raw.length > 0) {
                LGKeychainWrite(kLGAccountToken, raw);
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                LGApplyValidatedTokenState(dict);
                gLGLastOnlineOK = (long long)[[NSDate date] timeIntervalSince1970];
                completion(dict, nil, NO);
            });
        } else {
            NSString *err = [dict[@"error"] isKindOfClass:[NSString class]]
                ? dict[@"error"]
                : @"Invalid or expired license key.";
            BOOL dictRevoked = LGSafeBool(dict[@"revoked"]);
            BOOL dictExpired = LGSafeBool(dict[@"expired"]);
            BOOL dictValid   = LGSafeBool(dict[@"valid"]);
            long long expAt  = LGSafeLongLong(dict[@"expires_at"]);
            long long now    = (long long)[[NSDate date] timeIntervalSince1970];
            BOOL localExp    = (expAt > 0 && now >= expAt);
            BOOL revoked = dictRevoked || dictExpired || localExp ||
                           statusCode == 403 || statusCode == 401 ||
                           (!dictValid && statusCode >= 400 && statusCode < 500);
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(nil, err, revoked);
            });
        }
    }];
    [task resume];
}

#pragma mark - Blocking Activation UI (iOS 16+ Scene-Safe)

@interface LGActivationViewController : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UIButton *activateButton;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, copy) NSString *initialMessage;
- (void)updateStatusMessage:(NSString * _Nullable)msg;
@end

@implementation LGActivationViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.06 green:0.04 blue:0.11 alpha:0.98];

    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.12 green:0.08 blue:0.20 alpha:1.0];
    card.layer.cornerRadius = 20.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [UIColor colorWithRed:0.48 green:0.28 blue:0.85 alpha:0.55].CGColor;
    [self.view addSubview:card];

    UILabel *title = [[UILabel alloc] init];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"License Activation";
    title.font = [UIFont boldSystemFontOfSize:22.0];
    title.textColor = [UIColor whiteColor];
    title.textAlignment = NSTextAlignmentCenter;

    UILabel *subtitle = [[UILabel alloc] init];
    subtitle.translatesAutoresizingMaskIntoConstraints = NO;
    subtitle.text = @"Enter your license key to unlock this app.";
    subtitle.font = [UIFont systemFontOfSize:14.0];
    subtitle.textColor = [UIColor colorWithWhite:0.78 alpha:1.0];
    subtitle.textAlignment = NSTextAlignmentCenter;
    subtitle.numberOfLines = 0;

    self.keyField = [[UITextField alloc] init];
    self.keyField.translatesAutoresizingMaskIntoConstraints = NO;
    self.keyField.placeholder = @"TOOPA-XXXX-XXXX-XXXX";
    self.keyField.textColor = [UIColor whiteColor];
    self.keyField.backgroundColor = [UIColor colorWithRed:0.07 green:0.05 blue:0.13 alpha:1.0];
    self.keyField.layer.cornerRadius = 12.0;
    self.keyField.layer.borderWidth = 1.0;
    self.keyField.layer.borderColor = [UIColor colorWithRed:0.35 green:0.22 blue:0.60 alpha:1.0].CGColor;
    self.keyField.textAlignment = NSTextAlignmentCenter;
    self.keyField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    self.keyField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.keyField.returnKeyType = UIReturnKeyGo;
    self.keyField.delegate = self;
    self.keyField.attributedPlaceholder = [[NSAttributedString alloc]
        initWithString:@"TOOPA-XXXX-XXXX-XXXX"
            attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.45 alpha:1.0]}];

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [pasteBtn setTitle:@"Paste from Clipboard" forState:UIControlStateNormal];
    [pasteBtn setTitleColor:[UIColor colorWithRed:0.75 green:0.58 blue:1.0 alpha:1.0] forState:UIControlStateNormal];
    pasteBtn.titleLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightMedium];
    [pasteBtn addTarget:self action:@selector(onPaste) forControlEvents:UIControlEventTouchUpInside];

    self.activateButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.activateButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.activateButton setTitle:@"Activate Key" forState:UIControlStateNormal];
    [self.activateButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.activateButton.backgroundColor = [UIColor colorWithRed:0.49 green:0.23 blue:0.93 alpha:1.0];
    self.activateButton.layer.cornerRadius = 12.0;
    self.activateButton.titleLabel.font = [UIFont boldSystemFontOfSize:16.0];
    [self.activateButton addTarget:self action:@selector(onActivate) forControlEvents:UIControlEventTouchUpInside];

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    self.spinner.color = [UIColor whiteColor];
    self.spinner.hidesWhenStopped = YES;

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.font = [UIFont systemFontOfSize:13.0];
    self.statusLabel.textColor = [UIColor colorWithRed:1.0 green:0.45 blue:0.45 alpha:1.0];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.text = self.initialMessage ?: @"";

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[
        title, subtitle, self.keyField, pasteBtn, self.activateButton, self.spinner, self.statusLabel
    ]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12.0;
    [card addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [card.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:-30.0],
        [card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24.0],
        [card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24.0],
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:24.0],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-24.0],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20.0],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20.0],
        [self.keyField.heightAnchor constraintEqualToConstant:46.0],
        [self.activateButton.heightAnchor constraintEqualToConstant:48.0],
    ]];
}

- (void)updateStatusMessage:(NSString * _Nullable)msg {
    self.initialMessage = msg;
    if (self.isViewLoaded && msg.length > 0) {
        self.statusLabel.textColor = [UIColor colorWithRed:1.0 green:0.45 blue:0.45 alpha:1.0];
        self.statusLabel.text = msg;
    }
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [self onActivate];
    return YES;
}

- (void)onPaste {
    NSString *clip = [UIPasteboard generalPasteboard].string;
    if (clip.length > 0) {
        self.keyField.text = [clip stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
}

- (void)onActivate {
    [self.view endEditing:YES];
    NSString *key = [self.keyField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (key.length < 6) {
        self.statusLabel.textColor = [UIColor colorWithRed:1.0 green:0.45 blue:0.45 alpha:1.0];
        self.statusLabel.text = @"Please enter a valid license key.";
        return;
    }

    self.activateButton.enabled = NO;
    self.activateButton.alpha = 0.6;
    [self.spinner startAnimating];
    self.statusLabel.text = @"";

    LGVerifyKeyOnline(key, NO, ^(NSDictionary *validDict, NSString *errorMsg, BOOL forceRevoke) {
        [self.spinner stopAnimating];
        self.activateButton.enabled = YES;
        self.activateButton.alpha = 1.0;

        if (validDict) {
            NSArray<NSString *> *rvas = validDict[@"init_rvas"];
            LGActivateSnapKM(rvas);
            LGInstallSnapKMHooks();
            LGStartRuntimeMonitor();
            self.statusLabel.textColor = [UIColor colorWithRed:0.45 green:0.95 blue:0.65 alpha:1.0];
            self.statusLabel.text = @"Activated! Restart the app once if any startup menu hooks need a fresh launch.";
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (!gLGRevoked) {
                    LGHideLockScreen();
                }
            });
        } else {
            self.statusLabel.textColor = [UIColor colorWithRed:1.0 green:0.45 blue:0.45 alpha:1.0];
            self.statusLabel.text = errorMsg ?: @"Activation failed.";
        }
    });
}

@end

static UIWindowScene * _Nullable LGFindBestWindowScene(void) {
    UIWindowScene *fallback = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        if (ws.activationState == UISceneActivationStateForegroundActive) {
            return ws;
        }
        if (ws.activationState == UISceneActivationStateForegroundInactive) {
            fallback = ws;
        } else if (!fallback) {
            fallback = ws;
        }
    }
    return fallback;
}

static void LGStartLockGuardTimer(void) {
    if (gLGLockGuardTimer) return;
    gLGLockGuardTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(gLGLockGuardTimer,
                              dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                              (uint64_t)(1.0 * NSEC_PER_SEC),
                              (uint64_t)(0.2 * NSEC_PER_SEC));
    dispatch_source_set_event_handler(gLGLockGuardTimer, ^{
        if (!gLGLockPending && !gLGLockWindow) return;
        UIWindowScene *scene = LGFindBestWindowScene();
        if (!gLGLockWindow) {
            if (scene) {
                LGShowLockScreen(gLGPendingLockMessage);
            }
            return;
        }
        if (scene && gLGLockWindow.windowScene != scene) {
            gLGLockWindow.windowScene = scene;
            gLGLockWindow.frame = scene.coordinateSpace.bounds;
        }
        if (gLGLockWindow.hidden) {
            gLGLockWindow.hidden = NO;
            gLGLockWindow.windowLevel = UIWindowLevelAlert + 100.0;
            [gLGLockWindow makeKeyAndVisible];
        }
    });
    dispatch_resume(gLGLockGuardTimer);
}

static void LGStopLockGuardTimer(void) {
    if (gLGLockGuardTimer) {
        dispatch_source_cancel(gLGLockGuardTimer);
        gLGLockGuardTimer = nil;
    }
}

static void LGHideLockScreen(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        gLGLockPending = NO;
        gLGPendingLockMessage = nil;
        LGStopLockGuardTimer();
        if (gLGLockWindow) {
            gLGLockWindow.hidden = YES;
            gLGLockWindow.windowScene = nil;
            gLGLockWindow = nil;
        }
    });
}

static void LGShowLockScreen(NSString * _Nullable message) {
    dispatch_async(dispatch_get_main_queue(), ^{
        gLGLockPending = YES;
        if (message.length > 0) {
            gLGPendingLockMessage = [message copy];
        }
        LGStartLockGuardTimer();

        UIWindowScene *activeScene = LGFindBestWindowScene();
        if (!activeScene) {
            // Scene not connected yet; guard timer & scene activation observer will present it immediately once ready
            return;
        }

        if (gLGLockWindow) {
            if (gLGLockWindow.windowScene != activeScene) {
                gLGLockWindow.windowScene = activeScene;
                gLGLockWindow.frame = activeScene.coordinateSpace.bounds;
            }
            if ([gLGLockWindow.rootViewController isKindOfClass:[LGActivationViewController class]]) {
                [(LGActivationViewController *)gLGLockWindow.rootViewController updateStatusMessage:gLGPendingLockMessage];
            }
            gLGLockWindow.hidden = NO;
            gLGLockWindow.windowLevel = UIWindowLevelAlert + 100.0;
            [gLGLockWindow makeKeyAndVisible];
            return;
        }

        UIWindow *win = [[UIWindow alloc] initWithWindowScene:activeScene];
        win.frame = activeScene.coordinateSpace.bounds;
        win.userInteractionEnabled = YES;

        LGActivationViewController *vc = [[LGActivationViewController alloc] init];
        vc.initialMessage = gLGPendingLockMessage;
        win.rootViewController = vc;
        win.windowLevel = UIWindowLevelAlert + 100.0;
        [win makeKeyAndVisible];
        gLGLockWindow = win;
    });
}

#pragma mark - Runtime Revocation Enforcement & Periodic Monitor

static void LGEnforceRevocation(NSString * _Nullable message) {
    dispatch_async(dispatch_get_main_queue(), ^{
        gLGRevoked = YES;
        gLGActiveKey = nil;
        gLGActiveExpiresAt = 0;
        LGKeychainWrite(kLGAccountToken, nil);
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud removeObjectForKey:@"SKLicenseCode"];
        [ud removeObjectForKey:@"SKLicenseExpiry"];
        [ud synchronize];
        LGShowLockScreen(message ?: @"Your license key is no longer active.");
    });
}

static void LGPerformRuntimeCheckNow(BOOL force) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gLGCheckInFlight) return;
        if (gLGRevoked || gLGLockWindow != nil) return;

        NSString *key = LGGetActiveLicenseKey();
        if (!key.length) {
            LGShowLockScreen(nil);
            return;
        }

        // 1. Immediate local expiry check (works offline)
        long long now = (long long)[[NSDate date] timeIntervalSince1970];
        if (gLGActiveExpiresAt > 0 && now >= gLGActiveExpiresAt) {
            LGEnforceRevocation(@"License key has expired.");
            return;
        }

        // 2. Throttle non-forced rapid triggers
        NSTimeInterval monoNow = [[NSProcessInfo processInfo] systemUptime];
        if (!force && (monoNow - gLGLastCheckAttemptMono) < (NSTimeInterval)LG_MIN_RECHECK_GAP_SECONDS) {
            return;
        }
        gLGLastCheckAttemptMono = monoNow;
        gLGCheckInFlight = YES;

        LGVerifyKeyOnline(key, YES, ^(NSDictionary *validDict, NSString *errorMsg, BOOL forceRevoke) {
            gLGCheckInFlight = NO;
            if (validDict) {
                return;
            }
            if (forceRevoke) {
                LGEnforceRevocation(errorMsg ?: @"Your license key has been revoked.");
                return;
            }
            // Network/transient failure: enforce max offline grace window so revoked devices
            // cannot stay offline indefinitely to bypass revocation.
            long long checkNow = (long long)[[NSDate date] timeIntervalSince1970];
            if (gLGLastOnlineOK > 0 && (checkNow - gLGLastOnlineOK) > (long long)LG_MAX_OFFLINE_SECONDS) {
                LGEnforceRevocation(@"Unable to verify license online. Please reconnect to the internet.");
            }
        });
    });
}

static void LGStartRuntimeMonitor(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gLGCheckTimer) return;
        gLGCheckTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
        uint64_t intervalNs = (uint64_t)LG_CHECK_INTERVAL_SECONDS * NSEC_PER_SEC;
        dispatch_source_set_timer(gLGCheckTimer,
                                  dispatch_time(DISPATCH_TIME_NOW, (int64_t)intervalNs),
                                  intervalNs,
                                  (uint64_t)(2 * NSEC_PER_SEC));
        dispatch_source_set_event_handler(gLGCheckTimer, ^{
            if ([UIApplication sharedApplication].applicationState != UIApplicationStateBackground) {
                LGPerformRuntimeCheckNow(NO);
            }
        });
        dispatch_resume(gLGCheckTimer);
    });
}

#pragma mark - Lifecycle Entry Point

__attribute__((constructor))
static void LGEntryConstructor(void) {
    @autoreleasepool {
        LGInstallSnapKMHooks();

        NSDictionary *cached = LGLoadCachedTokenDict();
        NSArray<NSString *> *validRvas = LGValidateSignedPayload(cached);

        if (validRvas) {
            LGApplyValidatedTokenState(cached);
            // Valid signed token already cached -> activate SnapKM immediately at startup
            LGActivateSnapKM(validRvas);
        }

        NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];

        // 1. Launch: either show lock screen or immediately verify online + start periodic heartbeat
        [nc addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            LGInstallSnapKMHooks();
            if (!gLGActivated) {
                LGShowLockScreen(nil);
            } else {
                LGStartRuntimeMonitor();
                LGPerformRuntimeCheckNow(YES);
            }
        }];

        // 2. Foreground / active transitions: immediately re-check revocation & keep lock window on top
        [nc addObserverForName:UIApplicationWillEnterForegroundNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            if (gLGRevoked || !gLGActivated || gLGLockPending) {
                LGShowLockScreen(gLGPendingLockMessage);
            } else {
                LGPerformRuntimeCheckNow(YES);
            }
        }];

        [nc addObserverForName:UIApplicationDidBecomeActiveNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            LGInstallSnapKMHooks();
            if (gLGRevoked || !gLGActivated || gLGLockPending) {
                LGShowLockScreen(gLGPendingLockMessage);
            } else {
                LGStartRuntimeMonitor();
                LGPerformRuntimeCheckNow(NO);
            }
        }];

        // 3. Scene activation: attach pending lock window immediately when first UIWindowScene connects
        [nc addObserverForName:UISceneDidActivateNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            if (gLGRevoked || !gLGActivated || gLGLockPending) {
                LGShowLockScreen(gLGPendingLockMessage);
            }
        }];

        // 4. Prevent host app windows (below alert level) from covering the lock screen while locked,
        // without interfering with iOS keyboard or system paste-permission alerts.
        [nc addObserverForName:UIWindowDidBecomeKeyNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            UIWindow *other = [note.object isKindOfClass:[UIWindow class]] ? (UIWindow *)note.object : nil;
            if (gLGLockWindow && other && other != gLGLockWindow && other.windowLevel < UIWindowLevelAlert) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (gLGLockWindow && !gLGLockWindow.isKeyWindow) {
                        gLGLockWindow.hidden = NO;
                        gLGLockWindow.windowLevel = UIWindowLevelAlert + 100.0;
                        [gLGLockWindow makeKeyAndVisible];
                    }
                });
            }
        }];
    }
}
