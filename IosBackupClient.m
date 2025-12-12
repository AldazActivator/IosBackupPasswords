//
//  IosBackupClient.m
//  FindMyPET
//
//  Created by iAldaz on 15/05/24.
//

#import "IosBackupClient.h"
#import <CommonCrypto/CommonCrypto.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

@implementation IosBackupClient


- (uint64_t)extractUIDValue:(id)object {
    if ([object isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)object unsignedLongLongValue];
    } else if ([object isKindOfClass:[NSData class]]) {
        NSData *data = (NSData *)object;
        if (data.length == 1) {
            uint8_t value;
            [data getBytes:&value length:1];
            return value;
        } else if (data.length == 2) {
            uint16_t value;
            [data getBytes:&value length:2];
            return CFSwapInt16BigToHost(value);
        } else if (data.length == 4) {
            uint32_t value;
            [data getBytes:&value length:4];
            return CFSwapInt32BigToHost(value);
        } else if (data.length == 8) {
            uint64_t value;
            [data getBytes:&value length:8];
            return CFSwapInt64BigToHost(value);
        }
    } else if ([NSStringFromClass([object class]) isEqualToString:@"__NSCFType"]) {
        @try {
            struct __CFKeyedArchiverUID {
                uint64_t _value;
            };
            uint64_t value = ((struct __CFKeyedArchiverUID *)(__bridge void *)object)->_value;
            return value;
        } @catch (NSException *exception) {
            NSLog(@"Error extracting value from CFKeyedArchiverUID: %@", exception);
            return 0;
        }
    }
    NSLog(@"Error: Unsupported object type: %@", [object class]);
    return 0;
}



- (NSData *)decryptAES:(NSData *)data withKey:(NSData *)key iv:(NSData *)iv {
    if (data.length % kCCBlockSizeAES128 != 0) {
        NSLog(@"WARN: AESdecryptCBC: data length not /16, truncating");
        NSUInteger truncatedLength = (data.length / kCCBlockSizeAES128) * kCCBlockSizeAES128;
        data = [data subdataWithRange:NSMakeRange(0, truncatedLength)];
    }

    size_t outLength;
    NSMutableData *output = [NSMutableData dataWithLength:data.length + kCCBlockSizeAES128];

    CCCryptorStatus result = CCCrypt(kCCDecrypt,
                                     kCCAlgorithmAES,
                                     kCCOptionPKCS7Padding,
                                     key.bytes,
                                     key.length,
                                     iv.bytes,
                                     data.bytes,
                                     data.length,
                                     output.mutableBytes,
                                     output.length,
                                     &outLength);

    if (result == kCCSuccess) {
        output.length = outLength;
        return output;
    } else {
        NSLog(@"Failed to decrypt data. Error code: %d", result);
        return nil;
    }
}


@end
