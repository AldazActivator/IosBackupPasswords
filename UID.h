//
//  NSObject+UID.h
//  FindMyPET
//
//  Created by iAldaz on 14/05/24.
//

#import <Foundation/Foundation.h>

@interface UID : NSObject {
    uint64_t value;
}

// Initializers
- (instancetype)initWithBytes:(id)bytes;
- (instancetype)initWithByte:(uint8_t)number;
- (instancetype)initWithUShort:(uint16_t)number;
- (instancetype)initWithUInt:(uint32_t)number;
- (instancetype)initWithULong:(uint64_t)number;

// Methods
- (NSData *)getBytes;
- (NSUInteger)getByteCount;
- (void)getBytes:(uint8_t *)buffer;
- (void)toXml:(NSMutableString *)xml level:(int)level;
//- (void)toBinary:(id)outPlist; // Ajustado según sea necesario
//- (void)toASCII:(NSMutableString *)ascii level:(int)level;
//- (void)toASCIIGnuStep:(NSMutableString *)ascii level:(int)level;

// Overrides
- (BOOL)isEqual:(id)other;
- (NSUInteger)hash;
- (NSString *)description;
- (uint64_t)toUInt64;


@end
