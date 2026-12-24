#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonHMAC.h>
#import <mach-o/dyld.h>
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

static NSString *const kLGKeychainService = @"com.snapkm.licensegate.v1";
static NSString *const kLGAccountDeviceID = @"device_id";
static NSString *const kLGAccountToken    = @"license_token";

static BOOL gLGActivated = NO;
static UIWindow *gLGLockWindow = nil;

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

static void LGKeychainWrite(NSString *account, NSString *value) {
    NSDictionary *baseQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kLGKeychainService,
        (__bridge id)kSecAttrAccount: account,
    };
    SecItemDelete((__bridge CFDictionaryRef)baseQuery);
    if (!value) return;

    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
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
    size_t len = strlen(ca);
    if (len != strlen(cb)) return NO;
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(ca[i] ^ cb[i]);
    }
    return diff == 0;
}

static NSArray<NSString *> *LGValidateSignedPayload(NSDictionary *dict) {
    if (![dict isKindOfClass:[NSDictionary class]]) return nil;
    if (![dict[@"valid"] boolValue]) return nil;

    NSString *key      = [dict[@"key"] isKindOfClass:[NSString class]] ? dict[@"key"] : nil;
    NSString *deviceID = [dict[@"device_id"] isKindOfClass:[NSString class]] ? dict[@"device_id"] : nil;
    NSString *arch     = [dict[@"arch"] isKindOfClass:[NSString class]] ? dict[@"arch"] : nil;
    NSString *sig      = [dict[@"sig"] isKindOfClass:[NSString class]] ? dict[@"sig"] : nil;
    NSArray  *rvas     = [dict[@"init_rvas"] isKindOfClass:[NSArray class]] ? dict[@"init_rvas"] : nil;
    long long expiresAt = [dict[@"expires_at"] longLongValue];
    long long issuedAt  = [dict[@"issued_at"] longLongValue];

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
            rawPtr = ptrauth_sign_unauthenticated(rawPtr, ptrauth_key_asia, 0);
#endif
            LGInitFunc fn = (LGInitFunc)rawPtr;
            fn(0, NULL, NULL, NULL, NULL);
        }
        gLGActivated = YES;
        NSLog(@"[LicenseGate] SnapKM activated (%lu initializers)", (unsigned long)rvaStrings.count);
    });
}

#pragma mark - Network Verification

static void LGVerifyKeyOnline(NSString *licenseKey, void (^completion)(NSDictionary * _Nullable validDict, NSString * _Nullable errorMsg, BOOL forceRevoke)) {
    NSString *urlString = [NSString stringWithFormat:@"%s/api/verify", LG_SERVER_URL];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) {
        completion(nil, @"Invalid server URL configured.", NO);
        return;
    }

    NSDictionary *body = @{
        @"key": [licenseKey stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]],
        @"device_id": LGGetOrCreateDeviceID(),
        @"arch": LGCurrentArch(),
    };
    NSData *jsonBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 15.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = jsonBody;

    NSURLSessionDataTask *task = [[NSURLSession sharedSession]
        dataTaskWithRequest:req
          completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error || !data) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(nil, @"Network error. Check your internet connection.", NO);
            });
            return;
        }
        NSDictionary *dict = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![dict isKindOfClass:[NSDictionary class]]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(nil, @"Unexpected server response.", NO);
            });
            return;
        }

        NSArray<NSString *> *rvas = LGValidateSignedPayload(dict);
        if (rvas) {
            NSString *raw = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            LGKeychainWrite(kLGAccountToken, raw);
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(dict, nil, NO);
            });
        } else {
            NSString *err = [dict[@"error"] isKindOfClass:[NSString class]] ? dict[@"error"] : @"Invalid or expired license key.";
            BOOL revoked = [dict[@"revoked"] boolValue] || [dict[@"expired"] boolValue] ||
                           ([(NSHTTPURLResponse *)response statusCode] == 403);
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(nil, err, revoked);
            });
        }
    }];
    [task resume];
}

#pragma mark - Blocking Activation UI

@interface LGActivationViewController : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UIButton *activateButton;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, copy) NSString *initialMessage;
@end

@implementation LGActivationViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.06 green:0.04 blue:0.11 alpha:0.97];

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

    LGVerifyKeyOnline(key, ^(NSDictionary *validDict, NSString *errorMsg, BOOL forceRevoke) {
        [self.spinner stopAnimating];
        self.activateButton.enabled = YES;
        self.activateButton.alpha = 1.0;

        if (validDict) {
            NSArray<NSString *> *rvas = validDict[@"init_rvas"];
            LGActivateSnapKM(rvas);
            self.statusLabel.textColor = [UIColor colorWithRed:0.45 green:0.95 blue:0.65 alpha:1.0];
            self.statusLabel.text = @"Activated! Restart the app once if any startup menu hooks need a fresh launch.";
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                gLGLockWindow.hidden = YES;
                gLGLockWindow = nil;
            });
        } else {
            self.statusLabel.textColor = [UIColor colorWithRed:1.0 green:0.45 blue:0.45 alpha:1.0];
            self.statusLabel.text = errorMsg ?: @"Activation failed.";
        }
    });
}

@end

static void LGShowLockScreen(NSString * _Nullable message) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gLGLockWindow) return;
        UIWindowScene *activeScene = nil;
        for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if ([scene isKindOfClass:[UIWindowScene class]] &&
                (scene.activationState == UISceneActivationStateForegroundActive ||
                 scene.activationState == UISceneActivationStateForegroundInactive)) {
                activeScene = (UIWindowScene *)scene;
                break;
            }
        }

        UIWindow *win = activeScene
            ? [[UIWindow alloc] initWithWindowScene:activeScene]
            : [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];

        LGActivationViewController *vc = [[LGActivationViewController alloc] init];
        vc.initialMessage = message;
        win.rootViewController = vc;
        win.windowLevel = UIWindowLevelAlert + 100.0;
        [win makeKeyAndVisible];
        gLGLockWindow = win;
    });
}

#pragma mark - Lifecycle Entry Point

__attribute__((constructor))
static void LGEntryConstructor(void) {
    @autoreleasepool {
        NSDictionary *cached = LGLoadCachedTokenDict();
        NSArray<NSString *> *validRvas = LGValidateSignedPayload(cached);

        if (validRvas) {
            // Valid signed token already cached -> activate SnapKM immediately at startup
            LGActivateSnapKM(validRvas);
        }

        // After UIKit finishes launching, either show the lock screen or do a silent revocation check
        [[NSNotificationCenter defaultCenter]
            addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.7 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (!gLGActivated) {
                    LGShowLockScreen(nil);
                } else if (cached && [cached[@"key"] isKindOfClass:[NSString class]]) {
                    // Silent background revocation/expiry check
                    LGVerifyKeyOnline(cached[@"key"], ^(NSDictionary *validDict, NSString *errorMsg, BOOL forceRevoke) {
                        if (forceRevoke) {
                            LGKeychainWrite(kLGAccountToken, nil);
                            LGShowLockScreen(errorMsg ?: @"Your license key is no longer active.");
                        }
                    });
                }
            });
        }];
    }
}
