// UID.m
#import "UID.h"
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>



@implementation UID

- (instancetype)initWithBytes:(id)bytes {
    self = [super init];
    if (self) {
        if ([bytes isKindOfClass:[NSNumber class]]) {
            value = [bytes unsignedLongLongValue];
        } else if ([bytes isKindOfClass:[NSData class]]) {
            NSData *data = (NSData *)bytes;
            if (data.length == 1) {
                uint8_t tempValue;
                [data getBytes:&tempValue length:1];
                value = tempValue;
            } else if (data.length == 2) {
                uint16_t tempValue;
                [data getBytes:&tempValue length:2];
                value = CFSwapInt16BigToHost(tempValue);
            } else if (data.length == 4) {
                uint32_t tempValue;
                [data getBytes:&tempValue length:4];
                value = CFSwapInt32BigToHost(tempValue);
            } else if (data.length == 8) {
                uint64_t tempValue;
                [data getBytes:&tempValue length:8];
                value = CFSwapInt64BigToHost(tempValue);
            } else {
                NSLog(@"Data length is not valid: %lu", (unsigned long)data.length);
                @throw [NSException exceptionWithName:@"ArgumentException" reason:@"Type argument is not valid." userInfo:nil];
            }
        } else if ([NSStringFromClass([bytes class]) isEqualToString:@"__NSCFType"]) {
            value = [self cfKeyedArchiverUIDValue:bytes];
        } else {
            NSLog(@"Type of bytes is not valid: %@", NSStringFromClass([bytes class]));
            NSLog(@"Bytes description: %@", bytes);
            @throw [NSException exceptionWithName:@"ArgumentException" reason:@"Type argument is not valid." userInfo:nil];
        }
    }
    return self;
}

- (uint64_t)cfKeyedArchiverUIDValue:(id)bytes {
    Class CFKeyedArchiverUIDClass = NSClassFromString(@"CFKeyedArchiverUID");
    if (CFKeyedArchiverUIDClass && [bytes isKindOfClass:CFKeyedArchiverUIDClass]) {
        Ivar valueIvar = class_getInstanceVariable(CFKeyedArchiverUIDClass, "_value");
        if (valueIvar) {
            ptrdiff_t offset = ivar_getOffset(valueIvar);
            uint8_t *bytesPtr = (uint8_t *)(__bridge void *)bytes;
            return *(uint64_t *)(bytesPtr + offset);
        }
    }
    return 0;
}

- (uint64_t)toUInt64 {
    return value;
}
- (instancetype)initWithByte:(uint8_t)number {
    self = [super init];
    if (self) {
        value = number;
    }
    return self;
}

- (instancetype)initWithUShort:(uint16_t)number {
    self = [super init];
    if (self) {
        value = number;
    }
    return self;
}

- (instancetype)initWithUInt:(uint32_t)number {
    self = [super init];
    if (self) {
        value = number;
    }
    return self;
}

- (instancetype)initWithULong:(uint64_t)number {
    self = [super init];
    if (self) {
        value = number;
    }
    return self;
}

- (NSData *)getBytes {
    NSUInteger byteCount = [self getByteCount];
    uint8_t *bytes = malloc(byteCount);
    [self getBytes:bytes];
    NSData *data = [NSData dataWithBytes:bytes length:byteCount];
    free(bytes);
    return data;
}

- (NSUInteger)getByteCount {
    if (value <= UINT8_MAX) {
        return 1;
    } else if (value <= UINT16_MAX) {
        return 2;
    } else if (value <= UINT32_MAX) {
        return 4;
    } else {
        return 8;
    }
}

- (void)getBytes:(uint8_t *)buffer {
    switch ([self getByteCount]) {
        case 1:
            buffer[0] = (uint8_t)value;
            break;
        case 2:
            *(uint16_t *)buffer = CFSwapInt16HostToBig((uint16_t)value);
            break;
        case 4:
            *(uint32_t *)buffer = CFSwapInt32HostToBig((uint32_t)value);
            break;
        case 8:
            *(uint64_t *)buffer = CFSwapInt64HostToBig(value);
            break;
        default:
            @throw [NSException exceptionWithName:@"InvalidOperationException" reason:@"" userInfo:nil];
            break;
    }
}

- (BOOL)isEqual:(id)other {
    if (other == self)
        return YES;
    if (!other || ![other isKindOfClass:[UID class]])
        return NO;
    return ((UID *)other)->value == value;
}

- (NSUInteger)hash {
    return (NSUInteger)(value ^ (value >> 32));
}

- (NSString *)description {
    return [NSString stringWithFormat:@"%llu (UID)", value];
}


- (void)toXml:(NSMutableString *)xml level:(int)level {
    [self indent:xml level:level];
    [xml appendString:@"<dict>\n"];

    [self indent:xml level:level + 1];
    [xml appendString:@"<key>CF$UID</key>\n"];

    [self indent:xml level:level + 1];
    [xml appendFormat:@"<integer>%llu</integer>\n", value];

    [self indent:xml level:level];
    [xml appendString:@"</dict>"];
}

- (void)indent:(NSMutableString *)xml level:(int)level {
    for (int i = 0; i < level; i++) {
        [xml appendString:@"\t"];
    }
}



@end
